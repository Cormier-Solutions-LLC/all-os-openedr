"""Render a protected Linux NFS export with an optional write freeze."""

import argparse
import re
from ipaddress import collapse_addresses, ip_network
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
    rules = " ".join(f"{client}(sec={security},{access},sync,root_squash,mountpoint,no_subtree_check)"
                     for client, access in entries)
    return f"{path} {rules}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=export_path)
    parser.add_argument("--allow-client", required=True, action="append", type=client_network,
                        help="permit this client IP address or CIDR network")
    parser.add_argument("--security", choices=("krb5p", "sys"), default="krb5p",
                        help="authentication flavor required for this export (default: krb5p)")
    writer_mode = parser.add_mutually_exclusive_group()
    writer_mode.add_argument("--write-client", action="append", default=[], type=client_network,
                             help="allow writes from this approved address or network; all other approved clients are read-only")
    writer_mode.add_argument("--freeze-writes", action="store_true",
                             help="make this export read-only for all listed clients")
    options = parser.parse_args()
    try:
        print(render_export(options.directory, options.allow_client, security=options.security,
                            freeze_writes=options.freeze_writes, write_clients=options.write_client))
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
