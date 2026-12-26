"""Render a standalone Samba share with explicit writer authorization."""

import argparse
import grp
import os
import pwd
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
    writer_mode = parser.add_mutually_exclusive_group()
    writer_mode.add_argument("--allow-writer", action="append", default=[], type=account_name,
                             help="allow this local writer-group member to write; other members keep read access")
    writer_mode.add_argument("--freeze-writes", action="store_true",
                             help="make this share read-only for both authorized groups")
    options = parser.parse_args()
    try:
        print(render_share(options.share, options.directory, options.readers_group, options.writers_group,
                           options.deny_user, allowed_clients=options.allow_client, allowed_writers=options.allow_writer,
                           freeze_writes=options.freeze_writes))
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
