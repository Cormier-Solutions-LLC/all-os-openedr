"""Render or activate authorization for an OpenEDR-managed Samba share."""

import argparse
import grp
import json
import os
import pwd
from ipaddress import ip_network
import re
import subprocess
import time
from pathlib import Path

from .mount_layout import backing_regions, export_mounts, regions_overlap
from .nfs_exports import optional_export_table, writable_export_regions
from .share_activation import share_activation_lock


MUTATION_OPERATIONS = "create_file mkdirat renameat unlinkat linkat ftruncate pwrite pwrite_send pwrite_recv"
SMB_CONFIG = Path("/etc/samba/smb.conf")
SMBD = Path("/usr/sbin/smbd")


def share_name(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value):
        raise argparse.ArgumentTypeError("Use a lowercase share name with letters, digits, hyphens or underscores")
    if value in {"global", "homes", "printers"}:
        raise argparse.ArgumentTypeError("Choose a dedicated share name")
    return value


def export_directory(value):
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("Use an absolute Samba export directory")
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not path.is_dir() or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(path)):
        raise argparse.ArgumentTypeError("Use an existing directory below root with a literal Samba path")
    return path


def local_group(value):
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,63}", value):
        raise argparse.ArgumentTypeError("Use a literal local Unix group name")
    try:
        group = grp.getgrnam(value)
    except KeyError as error:
        raise argparse.ArgumentTypeError(f"Group does not exist: {value}") from error
    if group.gr_gid == 0:
        raise argparse.ArgumentTypeError("Use a dedicated non-root group")
    return group


def account_name(value):
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,63}", value):
        raise argparse.ArgumentTypeError("Use a literal local Unix account name")
    return value


def client_rule(value):
    if not re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9]+)?", value):
        raise ValueError("Use a literal client IP address or CIDR network")
    network = ip_network(value, strict=True)
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    if network.version == 6:
        raise ValueError("List IPv6 client addresses individually")
    return f"{network.network_address}/{network.netmask}"


def selected_writers(names, group):
    users = tuple(dict.fromkeys(account_name(name) for name in names))
    for name in users:
        try:
            account = pwd.getpwnam(name)
        except KeyError as error:
            raise ValueError(f"Writer account does not exist: {name}") from error
        if account.pw_uid == 0 or group.gr_gid not in os.getgrouplist(name, account.pw_gid):
            raise ValueError(f"Writer {name} must be a non-root member of {group.gr_name}")
    return users


def render_share(name, path, readers, writers, denied_users=(), *, allowed_clients=(), allowed_writers=(), freeze_writes=False):
    if readers.gr_gid == writers.gr_gid:
        raise ValueError("Configure distinct reader and writer groups")
    if freeze_writes and allowed_writers:
        raise ValueError("A write freeze cannot include allowed writers")
    writer_list = ()
    if not freeze_writes:
        writer_list = selected_writers(allowed_writers, writers) if allowed_writers else (f"@{writers.gr_name}",)
    settings = [
        f"[{name}]",
        f"    path = {path}",
        "    guest ok = no",
        "    read only = yes",
        f"    valid users = @{readers.gr_name} @{writers.gr_name}",
    ]
    if denied_users:
        settings.append(f"    invalid users = {' '.join(dict.fromkeys(denied_users))}")
    clients = dict.fromkeys(client_rule(value) for value in allowed_clients)
    if clients:
        settings.extend((f"    hosts allow = {' '.join(clients)}", "    hosts deny = ALL"))
    settings.extend((
        "    write list =" + (" " + " ".join(writer_list) if writer_list else ""),
        "    admin users =",
        "    force user =",
        "    force group =",
        "    follow symlinks = no",
        "    wide links = no",
        "    server smb encrypt = required",
        "    vfs objects = full_audit",
        "    full_audit:prefix = openedr-smb-v1|%S|%I|%u",
        "    full_audit:success = none",
        f"    full_audit:failure = {MUTATION_OPERATIONS}",
        "    full_audit:facility = LOCAL6",
        "    full_audit:priority = NOTICE",
    ))
    return "\n".join(settings)


def samba_command(tool, *arguments):
    return subprocess.run((f"/usr/bin/{tool}", *arguments), capture_output=True, text=True,
                          check=True, timeout=5, env={"PATH": "/usr/bin", "LC_ALL": "C"}).stdout


def share_backing_regions(value, mounts):
    path = Path(value)
    if not path.is_absolute() or "%" in value:
        raise ValueError("Expected a literal absolute Samba share path")
    return backing_regions(path.resolve(strict=True), mounts, cross_mounts=True)


def reject_samba_overlap(protected, mounts, sections, *, excluded=None, protected_kind="share"):
    if "global" not in sections:
        raise ValueError("Cannot verify Samba global settings")
    defaults = sections["global"]
    for service, settings in sections.items():
        if service in {"global", "ipc$", excluded}:
            continue
        effective = defaults | settings
        if effective.get("available", "").casefold() == "no":
            continue
        writable = (effective.get("read only", "yes").casefold() != "yes"
                    or effective.get("printable", "").casefold() == "yes"
                    or effective.get("write list") or effective.get("admin users"))
        if not writable:
            continue
        if effective.get("wide links", "").casefold() == "yes":
            raise ValueError(f"Cannot verify the backing path of a writable Samba share with wide links: {service}")
        try:
            other = share_backing_regions(effective.get("path", ""), mounts)
        except (OSError, RuntimeError, ValueError) as error:
            raise ValueError(f"Cannot verify the backing path of writable Samba share {service}: {error}") from error
        if regions_overlap(protected, other):
            raise ValueError(f"Writable Samba share overlaps the protected {protected_kind}: {service}")


def verify_share_backing(name, sections):
    targets = sections["global"] | sections[name]
    mounts = export_mounts(Path("/proc/self/mountinfo").read_bytes().splitlines())
    try:
        protected = share_backing_regions(targets.get("path", ""), mounts)
    except (OSError, RuntimeError, ValueError) as error:
        raise ValueError(f"Cannot verify the backing path of protected Samba share {name}: {error}") from error
    reject_samba_overlap(protected, mounts, sections, excluded=name)
    for other, regions in writable_export_regions(optional_export_table(), mounts):
        if regions_overlap(protected, regions):
            raise ValueError(f"Writable NFS export overlaps the protected Samba share: {other}")


def samba_configuration():
    sections = {}
    settings = {}
    for line in samba_command("testparm", "-s", "-v", str(SMB_CONFIG)).splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            settings = sections.setdefault(line[1:-1].casefold(), {})
        else:
            key, separator, value = line.partition("=")
            if separator:
                settings[key.strip().casefold()] = value.strip()
    return sections


def verify_share_policy(name, *, mode="freeze"):
    sections = samba_configuration()
    if name not in sections or "global" not in sections:
        raise ValueError(f"Samba has no configured share named {name}")
    effective = sections["global"] | sections[name]
    if (effective.get("server role") != "standalone server"
            or effective.get("vfs objects") != "full_audit"
            or effective.get("full_audit:prefix") != "openedr-smb-v1|%S|%I|%u"):
        raise ValueError(f"Expected a dedicated OpenEDR share on a standalone Samba server: {name}")
    if (effective.get("read only", "").casefold() != "yes"
            or effective.get("guest ok", "").casefold() != "no" or effective.get("server smb encrypt") != "required"
            or any(effective.get(key) != "" for key in ("admin users", "force user", "force group"))):
        raise ValueError(f"Expected an encrypted, authenticated Samba share with read-only access by default: {name}")
    if mode == "restore":
        # The renderer places the writer group second in valid users and emits
        # either that group or an explicit list of its current members.
        groups = re.split(r"[\s,]+", sections[name].get("valid users", "").strip())
        entries = sections[name].get("write list", "")
        if len(groups) != 2 or not all(group.startswith("@") for group in groups) or not entries:
            raise ValueError(f"Expected explicit reader and writer groups and a nonempty write list: {name}")
        try:
            readers, writers = (local_group(group[1:]) for group in groups)
            if readers.gr_gid == writers.gr_gid:
                raise ValueError("Configure distinct reader and writer groups")
            if entries != groups[1]:
                selected_writers(re.split(r"[\s,]+", entries), writers)
        except argparse.ArgumentTypeError as error:
            raise ValueError(str(error)) from error
    elif mode == "clients":
        if sections["global"].get("hosts allow") or sections["global"].get("hosts deny"):
            raise ValueError("Server-wide Samba host rules can override the share restrictions")
        entries = sections[name].get("hosts allow", "")
        if not entries or sections[name].get("hosts deny", "").casefold() != "all":
            raise ValueError(f"Expected a share-specific Samba source allowlist and hosts deny = ALL: {name}")
        for entry in re.split(r"[\s,]+", entries):
            try:
                network = ip_network(entry, strict=True)
                if entry != client_rule(network.with_prefixlen):
                    raise ValueError("Unexpected Samba address format")
            except ValueError as error:
                raise ValueError(f"Expected a literal address or rendered IPv4 network in hosts allow: {entry}") from error
    elif mode == "denials":
        entries = sections[name].get("invalid users", "").strip()
        if not entries:
            raise ValueError(f"Expected a share-specific invalid users list: {name}")
        try:
            for user in re.split(r"[\s,]+", entries):
                account_name(user)
        except argparse.ArgumentTypeError as error:
            raise ValueError(str(error)) from error
    elif effective.get("write list") != "":
        raise ValueError(f"Expected an empty write list for the Samba freeze: {name}")
    verify_share_backing(name, sections)
    return effective


def connected_trees(name, *, denied=()):
    # The full JSON report includes both connections and their authenticated sessions.
    arguments = ("--json",) if denied else ("--json", "--shares")
    status = json.loads(samba_command("smbstatus", *arguments))
    try:
        if status["smb_conf"] != str(SMB_CONFIG):
            raise ValueError("Samba status reported a different configuration")
        trees = set()
        sessions = status["sessions"] if denied else {}
        for tree in status["tcons"].values():
            if tree["service"].casefold() != name:
                continue
            session_id = tree["session_id"]
            if denied:
                username = sessions[session_id]["username"]
                if not isinstance(username, str) or not username:
                    raise ValueError("Samba did not report an account for the share connection")
                if username.casefold() not in denied:
                    continue
            trees.add((tree["server_id"]["unique_id"], session_id, tree["tcon_id"], tree["connected_at"]))
        return trees
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("Samba did not report usable share connection identities") from error


def verify_smbd_running():
    if "PONG" not in samba_command("smbcontrol", "-t", "2", "smbd", "ping"):
        raise ValueError("The Samba file server did not answer its control socket")


def activate_share_policy(name, *, mode):
    if os.geteuid() != 0:
        raise PermissionError("Run as root on the standalone Samba server")
    desired = verify_share_policy(name, mode=mode)
    denied = frozenset(re.split(r"[\s,]+", desired["invalid users"].casefold())) if mode == "denials" else ()
    verify_smbd_running()
    previous = connected_trees(name, denied=denied)
    samba_command("smbcontrol", "smbd", "reload-config")
    previous.update(connected_trees(name, denied=denied))
    operation = "close-denied-share" if denied else "close-share"
    samba_command("smbcontrol", "smbd", operation, name)
    deadline = time.monotonic() + 5
    while True:
        active = connected_trees(name, denied=denied)
        remaining = active if denied else active & previous
        if not remaining:
            break
        if time.monotonic() >= deadline:
            raise ValueError(f"Existing connections remain on {name}; policy activation could not be confirmed")
        time.sleep(0.2)
    verify_smbd_running()
    if verify_share_policy(name, mode=mode) != desired:
        raise ValueError(f"The installed Samba policy changed during activation: {name}")
    return len(previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--share", required=True, type=share_name)
    parser.add_argument("--directory", type=export_directory)
    parser.add_argument("--readers-group", type=local_group)
    parser.add_argument("--writers-group", type=local_group)
    parser.add_argument("--deny-user", action="append", default=[], type=account_name,
                        help="deny a local account on this share, including members of the writer group")
    parser.add_argument("--allow-client", action="append", default=[], metavar="IP_OR_CIDR",
                        help="permit this source address or IPv4 network to access the share")
    writer_mode = parser.add_mutually_exclusive_group()
    writer_mode.add_argument("--allow-writer", action="append", default=[], type=account_name,
                             help="allow this local writer-group member to write; other members keep read access")
    writer_mode.add_argument("--freeze-writes", action="store_true",
                             help="make this share read-only for both authorized groups")
    writer_mode.add_argument("--activate-freeze", dest="activation", action="store_const", const="freeze",
                             help="reload an installed freeze and confirm that the named share's prior connections close")
    writer_mode.add_argument("--restore-writes", dest="activation", action="store_const", const="restore",
                             help="activate the installed writer policy and confirm that the named share's prior connections close")
    writer_mode.add_argument("--activate-client-restrictions", dest="activation", action="store_const", const="clients",
                             help="activate an installed source allowlist and confirm prior share connections close")
    writer_mode.add_argument("--activate-denials", dest="activation", action="store_const", const="denials",
                             help="activate the installed account denials and confirm that denied connections close")
    options = parser.parse_args()
    try:
        render_fields = (options.directory, options.readers_group, options.writers_group)
        if options.activation:
            action, policy = {
                "freeze": ("activate-freeze", "write freeze"),
                "restore": ("restore-writes", "writer policy"),
                "denials": ("activate-denials", "account denials"),
                "clients": ("activate-client-restrictions", "client restrictions"),
            }[options.activation]
            if any(render_fields) or options.deny_user or options.allow_client:
                raise ValueError(f"--{action} requires only --share and reads the installed Samba configuration")
            with share_activation_lock():
                closed = activate_share_policy(options.share, mode=options.activation)
            print(f"{options.share}: installed {policy} activated; {closed} prior connections closed.")
        else:
            if not all(render_fields):
                raise ValueError("Rendering requires --directory, --readers-group, and --writers-group")
            print(render_share(options.share, options.directory, options.readers_group, options.writers_group,
                               options.deny_user, allowed_clients=options.allow_client, allowed_writers=options.allow_writer,
                               freeze_writes=options.freeze_writes))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
