"""Render a protected Linux NFS export, freeze writes, or restore its reviewed writer policy."""

import argparse
import os
import re
import stat
import subprocess
from ipaddress import collapse_addresses, ip_network
from pathlib import Path


EXPORTS_DIRECTORY = Path("/etc/exports.d")
COMMON_OPTIONS = ("sync", "root_squash", "mountpoint", "no_subtree_check")
TABLE_DEFAULTS = {"wdelay", "hide", "secure", "no_all_squash"}
MAX_FRAGMENT_BYTES = 65536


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


def installed_fragment(path, fragment, *, restore=False):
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
        if restore:
            if not writers:
                raise ValueError("The installed restore fragment must identify at least one approved writer")
            if readers_shadow_writers(clients):
                raise ValueError("The installed fragment places an overlapping read-only network before its writer")
        elif writers:
            break
        return clients, security, writers
    expected = "writer policy" if restore else "read-only policy"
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
        fields = line.split()
        if not fields:
            continue
        if fields[0] == str(path):
            rules = export_client_rules(fields[1:])
            if selected.keys() & rules.keys():
                raise ValueError("The live export table repeats a client selector for this export")
            selected.update(rules)
        else:
            unrelated.setdefault(fields[0], []).append(fields[1:])
    return selected, unrelated


def export_target(client, path):
    address, slash, prefix = client.partition("/")
    if ":" in address:
        address = f"[{address}]"
    return f"{address}{slash}{prefix}:{path}"


def apply_export_policy(path, fragment, *, restore=False):
    if os.geteuid() != 0:
        raise PermissionError("Run as root on the NFS server")
    nfs_command("/usr/bin/mountpoint", "-q", "--", str(path))
    installed, security, writers = installed_fragment(path, fragment, restore=restore)
    active, unrelated = live_exports(path)
    if active.keys() != installed.keys():
        raise ValueError("The installed fragment must name exactly the currently exported client selectors")
    base = {f"sec={security}", *COMMON_OPTIONS, *TABLE_DEFAULTS}
    frozen = base | {"ro"}
    if any(options not in (frozen, base | {"rw"}) for options in active.values()):
        raise ValueError("The live export has a different security flavor or options outside the generated profile")

    desired = {client: options | TABLE_DEFAULTS for client, options in installed.items()}
    if restore and any("rw" in options and "ro" in desired[client] for client, options in active.items()):
        raise ValueError("Freeze the export before restoring a policy that removes existing write access")
    if active != desired or (restore and readers_shadow_writers(active)):
        # exportfs -i writes the addressed entries before the rest of the live table.
        # During restore, address the approved writers together so networks retain the
        # generated writer-first precedence while all other clients remain read-only.
        targets = writers if restore else installed
        access = "rw" if restore else "ro"
        options = ",".join((f"sec={security}", access, *COMMON_OPTIONS))
        nfs_command("/usr/sbin/exportfs", "-i", "-o", options, *(export_target(client, path) for client in targets))
    current, other_exports = live_exports(path)
    if current != desired or (restore and readers_shadow_writers(current)):
        raise ValueError("The live export table did not confirm the installed policy and client precedence")
    if unrelated != other_exports:
        raise ValueError("Other live export entries changed during activation")
    if installed_fragment(path, fragment, restore=restore) != (installed, security, writers):
        raise ValueError("The installed export fragment changed during activation")
    return len(writers) if restore else len(installed)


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
    options = parser.parse_args()
    try:
        fragment = options.activate_freeze or options.restore_writes
        if fragment is not None:
            if options.allow_client or options.security is not None:
                raise ValueError("Activation and restore use the client selectors and security flavor in the installed fragment")
            restore = options.restore_writes is not None
            count = apply_export_policy(options.directory, fragment, restore=restore)
            if restore:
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
