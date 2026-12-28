"""Render a protected Linux NFS export or apply a reviewed write policy."""

import argparse
import os
import re
import shlex
import stat
import subprocess
from dataclasses import dataclass
from ipaddress import collapse_addresses, ip_network
from pathlib import Path


EXPORTS_DIRECTORY = Path("/etc/exports.d")
COMMON_OPTIONS = ("sync", "root_squash", "mountpoint", "no_subtree_check")
TABLE_DEFAULTS = {"wdelay", "hide", "secure", "no_all_squash"}
MAX_FRAGMENT_BYTES = 65536
PATH_ESCAPE = re.compile(rb"\\([0-3][0-7]{2})")


@dataclass(frozen=True)
class ExportMount:
    device: str
    root: Path
    point: Path


def unescape_path(value):
    return os.fsdecode(PATH_ESCAPE.sub(lambda match: bytes((int(match[1], 8),)), value))


def export_path(value):
    path = Path(value)
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", value) or path == Path("/"):
        raise argparse.ArgumentTypeError("Use a literal absolute export path below root")
    try:
        canonical = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if value != str(canonical) or not canonical.is_dir():
        raise argparse.ArgumentTypeError("Use an existing canonical directory without symlinks")
    return canonical


def client_network(value):
    if not re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?", value):
        raise argparse.ArgumentTypeError("Use a literal client IP address or CIDR network")
    try:
        network = ip_network(value, strict=True)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not network.prefixlen:
        raise argparse.ArgumentTypeError("Limit the export to approved client addresses or networks")
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return str(network)


def render_export(path, clients, *, security, freeze_writes=False, write_clients=()):
    clients = tuple(dict.fromkeys(clients))
    if freeze_writes and write_clients:
        raise ValueError("A write freeze cannot include writable clients")
    if write_clients:
        writers = {client: ip_network(client) for client in dict.fromkeys(client_network(value) for value in write_clients)}
        allowed = {client: ip_network(client) for client in clients}
        coverage = {
            version: tuple(collapse_addresses(network for network in allowed.values() if network.version == version))
            for version in (4, 6)
        }
        for client, network in writers.items():
            if not any(network.subnet_of(parent) for parent in coverage[network.version]):
                raise ValueError(f"Writable client {client} is outside the approved client networks")
        # Linux exports prefer single hosts to networks and prefer the first entry
        # within one type. Omit read-only entries wholly covered by a writer.
        entries = [(client, "rw") for client in writers]
        entries.extend((client, "ro") for client, network in allowed.items()
                       if not any(network.version == writer.version and network.subnet_of(writer)
                                  for writer in writers.values()))
    else:
        entries = [(client, "ro" if freeze_writes else "rw") for client in clients]
    common = ",".join(COMMON_OPTIONS)
    rules = " ".join(f"{client}(sec={security},{access},{common})" for client, access in entries)
    return f"{path} {rules}"


def export_client_rules(fields):
    rules = {}
    for field in fields:
        match = re.fullmatch(r"([^()]+)\(([^()]+)\)", field)
        if not match:
            raise ValueError("Expected a literal NFS client with explicit options")
        client = client_network(match[1])
        options = match[2].split(",")
        if client in rules or len(options) != len(set(options)):
            raise ValueError("Expected unique NFS client selectors and options")
        rules[client] = set(options)
    return rules


def installed_fragment(path, fragment, *, mode="freeze"):
    if (fragment.parent != EXPORTS_DIRECTORY
            or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.exports", fragment.name)
            or EXPORTS_DIRECTORY.resolve(strict=True) != EXPORTS_DIRECTORY):
        raise ValueError("Select a named .exports file in /etc/exports.d")
    directory = EXPORTS_DIRECTORY.stat()
    if directory.st_uid != 0 or directory.st_mode & 0o022:
        raise ValueError("The exports directory requires root ownership and root-only write access")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(fragment, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022
                or metadata.st_nlink != 1):
            raise ValueError("The fragment requires a root-owned regular file with root-only write access")
        data = stream.read(MAX_FRAGMENT_BYTES + 1)
    if len(data) > MAX_FRAGMENT_BYTES:
        raise ValueError("The fragment is too large")
    lines = [line.split("#", 1)[0].split() for line in data.decode("utf-8").splitlines()]
    entries = [line for line in lines if line]
    if len(entries) != 1 or entries[0][0] != str(path) or len(entries[0]) < 2:
        raise ValueError("The fragment must contain one entry for the selected export")
    clients = export_client_rules(entries[0][1:])
    for security in ("krb5p", "sys"):
        base = {f"sec={security}", *COMMON_OPTIONS}
        if not all(options in (base | {"ro"}, base | {"rw"}) for options in clients.values()):
            continue
        writers = tuple(client for client, options in clients.items() if "rw" in options)
        if mode == "restore" and not writers:
            raise ValueError("The installed restore fragment must identify at least one approved writer")
        if mode == "freeze" and writers:
            break
        if readers_shadow_writers(clients):
            raise ValueError("The installed fragment places an overlapping read-only network before its writer")
        return clients, security, writers
    expected = "read-only policy" if mode == "freeze" else "writer policy"
    raise ValueError(f"Expected a generated {expected} fragment with one security flavor")


def readers_shadow_writers(rules):
    networks = ((ip_network(client), options) for client, options in rules.items() if "/" in client)
    readers = []
    for network, options in networks:
        if "ro" in options:
            readers.append(network)
        elif any(network.version == reader.version and network.overlaps(reader) for reader in readers):
            return True
    return False


def nfs_command(tool, *arguments):
    return subprocess.run((tool, *arguments), capture_output=True, text=True, check=True,
                          timeout=15, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}).stdout


def live_exports(path):
    selected = {}
    unrelated = {}
    for line in nfs_command("/usr/sbin/exportfs", "-s").splitlines():
        fields = shlex.split(line, posix=False)
        if not fields:
            continue
        name = fields[0]
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1]
        name = unescape_path(os.fsencode(name))
        if name == str(path):
            rules = export_client_rules(fields[1:])
            if selected.keys() & rules.keys():
                raise ValueError("The live export table repeats a client selector for this export")
            selected.update(rules)
        else:
            unrelated.setdefault(name, []).append(fields[1:])
    return selected, unrelated


def export_mounts(lines):
    mounts = {}
    for line in lines:
        left, separator, _ = line.partition(b" - ")
        fields = left.split()
        if not separator or len(fields) < 6:
            raise ValueError("Cannot verify the NFS server mount layout")
        mounts[int(fields[0])] = ExportMount(
            fields[2].decode("ascii"), Path(unescape_path(fields[3])), Path(unescape_path(fields[4]))
        )
    return mounts


def export_location(path, mounts):
    # Linux reports the selected mount on the opened directory, even for
    # stacked mounts where the visible path alone cannot identify its root.
    descriptor = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = Path(f"/proc/self/fdinfo/{descriptor}").read_bytes()
        match = re.search(rb"^mnt_id:\s*([0-9]+)$", info, re.MULTILINE)
        mount = mounts.get(int(match[1])) if match else None
        if mount is None or not path.is_relative_to(mount.point):
            raise ValueError(f"Cannot verify the backing mount for NFS export {path}")
        return mount, mount.root / path.relative_to(mount.point)
    finally:
        os.close(descriptor)


def require_isolated_export(path, unrelated):
    mounts = export_mounts(Path("/proc/self/mountinfo").read_bytes().splitlines())
    protected_mount, protected_root = export_location(path, mounts)
    if protected_mount.point != path:
        raise ValueError("The protected NFS export must remain a dedicated mountpoint")

    def overlaps(mount, root):
        return mount.device == protected_mount.device and (
            root.is_relative_to(protected_root) or protected_root.is_relative_to(root)
        )

    for name, entries in unrelated.items():
        writers = []
        for entry in entries:
            for field in entry:
                match = re.fullmatch(r".*\(([^()]*)\)", field)
                if not match:
                    raise ValueError(f"Cannot verify the live NFS options for {name}")
                options = set(match[1].split(","))
                if "rw" in options:
                    writers.append(options)
        if not writers:
            continue
        if not Path(name).is_absolute():
            raise ValueError(f"Cannot verify the writable NFS export path {name!r}")
        other = Path(name).resolve(strict=True)
        mount, root = export_location(other, mounts)
        if (overlaps(mount, root)
                or (any("crossmnt" in options for options in writers)
                    and any(child.point.is_relative_to(other) and overlaps(child, child.root)
                            for child in mounts.values()))):
            raise ValueError(f"Writable NFS export overlaps the protected export: {other}")


def export_target(client, path):
    address, slash, prefix = client.partition("/")
    if ":" in address:
        address = f"[{address}]"
    return f"{address}{slash}{prefix}:{path}"


def update_export_clients(path, security, access, clients):
    options = ",".join((f"sec={security}", access, *COMMON_OPTIONS))
    nfs_command("/usr/sbin/exportfs", "-i", "-o", options, *(export_target(client, path) for client in clients))


def apply_export_policy(path, fragment, *, mode="freeze"):
    if os.geteuid() != 0:
        raise PermissionError("Run as root on the NFS server")
    nfs_command("/usr/bin/mountpoint", "-q", "--", str(path))
    installed, security, writers = installed_fragment(path, fragment, mode=mode)
    active, unrelated = live_exports(path)
    if active.keys() != installed.keys():
        raise ValueError("The installed fragment must name exactly the currently exported client selectors")
    base = {f"sec={security}", *COMMON_OPTIONS, *TABLE_DEFAULTS}
    frozen = base | {"ro"}
    if any(options not in (frozen, base | {"rw"}) for options in active.values()):
        raise ValueError("The live export has a different security flavor or options outside the generated profile")

    require_isolated_export(path, unrelated)
    desired = {client: options | TABLE_DEFAULTS for client, options in installed.items()}
    demoted = tuple(client for client in active if "rw" in active[client] and "ro" in desired[client])
    if mode == "revoke":
        if any("ro" in active[client] for client in writers):
            raise ValueError("Write revocation cannot promote a read-only client selector")
        writer_networks = [ip_network(client) for client in writers if "/" in client]
        for client in desired:
            if "/" not in client or "rw" in desired[client]:
                continue
            reader = ip_network(client)
            if any(reader.version == writer.version and reader.subnet_of(writer) for writer in writer_networks):
                raise ValueError("A retained writer network covers an entire read-only network")
        if demoted:
            if readers_shadow_writers(active):
                raise ValueError("Resolve the existing NFS client precedence before revoking writers")
            update_export_clients(path, security, "ro", demoted)
            active, other_exports = live_exports(path)
            if active != desired or unrelated != other_exports:
                raise ValueError("The live export table did not confirm the requested demotions")
        # exportfs prepends addressed entries. After restricting access, restore
        # writer-first order if an overlapping reader now precedes a writer.
        if readers_shadow_writers(active):
            update_export_clients(path, security, "rw", writers)
    elif mode == "restore":
        if demoted:
            raise ValueError("Freeze the export before restoring a policy that removes existing write access")
        if active != desired or readers_shadow_writers(active):
            update_export_clients(path, security, "rw", writers)
    elif active != desired:
        update_export_clients(path, security, "ro", installed)
    current, other_exports = live_exports(path)
    if current != desired or readers_shadow_writers(current):
        raise ValueError("The live export table did not confirm the installed policy and client precedence")
    if unrelated != other_exports:
        raise ValueError("Other live export entries changed during activation")
    require_isolated_export(path, other_exports)
    if installed_fragment(path, fragment, mode=mode) != (installed, security, writers):
        raise ValueError("The installed export fragment changed during activation")
    if mode == "revoke":
        return len(demoted)
    return len(writers) if mode == "restore" else len(installed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=export_path)
    parser.add_argument("--allow-client", action="append", type=client_network,
                        help="permit this client IP address or CIDR network")
    parser.add_argument("--security", choices=("krb5p", "sys"),
                        help="authentication flavor required for this export (default: krb5p)")
    writer_mode = parser.add_mutually_exclusive_group()
    writer_mode.add_argument("--write-client", action="append", default=[], type=client_network,
                             help="allow writes from this approved address or network; all other approved clients are read-only")
    writer_mode.add_argument("--freeze-writes", action="store_true",
                             help="make this export read-only for all listed clients")
    writer_mode.add_argument("--activate-freeze", type=Path, metavar="FRAGMENT",
                             help="apply a reviewed, installed freeze to this existing export only")
    writer_mode.add_argument("--restore-writes", type=Path, metavar="FRAGMENT",
                             help="restore the writers in a reviewed, installed fragment for this export only")
    writer_mode.add_argument("--revoke-writes", type=Path, metavar="FRAGMENT",
                             help="apply reviewed read-only changes to selected clients of this export")
    options = parser.parse_args()
    try:
        fragment = options.activate_freeze or options.restore_writes or options.revoke_writes
        if fragment is not None:
            if options.allow_client or options.security is not None:
                raise ValueError("Policy changes use the client selectors and security flavor in the installed fragment")
            mode = "freeze"
            if options.restore_writes is not None:
                mode = "restore"
            elif options.revoke_writes is not None:
                mode = "revoke"
            count = apply_export_policy(options.directory, fragment, mode=mode)
            if mode == "revoke":
                print(f"Verified write revocation on {options.directory}. {count} client selectors changed to read-only.")
            elif mode == "restore":
                print(f"Verified restored writes for {count} approved client selectors on {options.directory}.")
            else:
                print(f"Verified a read-only export for {count} client selectors on {options.directory}.")
        else:
            if not options.allow_client:
                raise ValueError("Rendering requires --allow-client")
            print(render_export(options.directory, options.allow_client, security=options.security or "krb5p",
                                freeze_writes=options.freeze_writes, write_clients=options.write_client))
    except (OSError, ValueError, argparse.ArgumentTypeError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
