"""Render a standalone Samba share with explicit writer authorization."""

import argparse
import grp
from ipaddress import ip_network
import re
from pathlib import Path


MUTATION_OPERATIONS = "create_file mkdirat renameat unlinkat linkat ftruncate pwrite pwrite_send pwrite_recv"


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


def render_share(name, path, readers, writers, denied_users=(), *, allowed_clients=(), freeze_writes=False):
    if readers.gr_gid == writers.gr_gid:
        raise ValueError("Configure distinct reader and writer groups")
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
        "    write list =" if freeze_writes else f"    write list = @{writers.gr_name}",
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--share", required=True, type=share_name)
    parser.add_argument("--directory", required=True, type=export_directory)
    parser.add_argument("--readers-group", required=True, type=local_group)
    parser.add_argument("--writers-group", required=True, type=local_group)
    parser.add_argument("--deny-user", action="append", default=[], type=account_name,
                        help="deny a local account on this share, including members of the writer group")
    parser.add_argument("--allow-client", action="append", default=[], metavar="IP_OR_CIDR",
                        help="permit this source address or IPv4 network to access the share")
    parser.add_argument("--freeze-writes", action="store_true",
                        help="make this share read-only for both authorized groups")
    options = parser.parse_args()
    try:
        print(render_share(options.share, options.directory, options.readers_group, options.writers_group,
                           options.deny_user, allowed_clients=options.allow_client, freeze_writes=options.freeze_writes))
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
