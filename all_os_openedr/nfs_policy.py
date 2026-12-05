"""Render a protected Linux NFS export with an optional write freeze."""

import argparse
import re
from ipaddress import ip_network
from pathlib import Path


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


def render_export(path, clients, *, security, freeze_writes=False):
    access = "ro" if freeze_writes else "rw"
    options = f"sec={security},{access},sync,root_squash,mountpoint,no_subtree_check"
    entries = " ".join(f"{client}({options})" for client in dict.fromkeys(clients))
    return f"{path} {entries}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=export_path)
    parser.add_argument("--allow-client", required=True, action="append", type=client_network,
                        help="permit this client IP address or CIDR network")
    parser.add_argument("--security", choices=("krb5p", "sys"), default="krb5p",
                        help="authentication flavor required for this export (default: krb5p)")
    parser.add_argument("--freeze-writes", action="store_true",
                        help="make this export read-only for all listed clients")
    options = parser.parse_args()
    print(render_export(options.directory, options.allow_client, security=options.security,
                        freeze_writes=options.freeze_writes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
