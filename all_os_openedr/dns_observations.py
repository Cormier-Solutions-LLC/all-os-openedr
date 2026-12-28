"""Collect process-attributed outbound DNS questions on Linux."""

import ipaddress
from pathlib import Path

from .network_trace import NetworkTrace, run_sensor


PROGRAM = "/usr/share/all-os-openedr/network/dns-observations.bt"
OUTPUT = Path("/var/log/all-os-openedr-dns/events.jsonl")
QUESTION_TYPES = {1: "A", 28: "AAAA"}
DNS_PORT = 53
DNS_HEADER_BYTES = 12
DNS_QUESTION_PREFIX_BYTES = DNS_HEADER_BYTES + 255 + 4
NAME_BYTES = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")


def dns_name(wire):
    if not 1 <= len(wire) <= 255:
        raise ValueError("Invalid DNS name length")
    labels = []
    offset = 0
    while offset < len(wire):
        size = wire[offset]
        offset += 1
        if size == 0 and offset == len(wire):
            return ".".join(labels) or "."
        if not 1 <= size <= 63 or offset + size >= len(wire):
            break
        label = wire[offset:offset + size].lower()
        labels.append("".join(chr(byte) if byte in NAME_BYTES else f"\\{byte:03d}" for byte in label))
        offset += size
    raise ValueError("Invalid uncompressed DNS question name")


def tcp_question(prefix):
    flags = int.from_bytes(prefix[2:4], "big")
    if flags & 0xf800 or prefix[4:6] != b"\0\1":
        return None
    offset = DNS_HEADER_BYTES
    while offset < len(prefix):
        length = prefix[offset]
        offset += 1
        if length == 0:
            if offset + 4 > len(prefix):
                break
            question = QUESTION_TYPES.get(int.from_bytes(prefix[offset:offset + 2], "big"))
            if question and prefix[offset + 2:offset + 4] == b"\0\1":
                return {"openedr_dns_name": dns_name(bytes(prefix[DNS_HEADER_BYTES:offset])),
                        "openedr_dns_type": question}
            return None
        if length > 63:
            break
        offset += length
    raise ValueError("Invalid DNS-over-TCP question")


class DNSRequests:
    """Read length-prefixed client messages without retaining their trailing records."""

    def __init__(self):
        self.prefix = bytearray()
        self.remaining = 0
        self.decoded = False

    def feed(self, incoming, data):
        if incoming:
            return
        data = memoryview(data)
        while data:
            if not self.remaining:
                consumed = min(len(data), 2 - len(self.prefix))
                self.prefix.extend(data[:consumed])
                data = data[consumed:]
                if len(self.prefix) < 2:
                    return
                self.remaining = int.from_bytes(self.prefix, "big")
                self.prefix.clear()
                if self.remaining < DNS_HEADER_BYTES:
                    raise ValueError("Invalid DNS-over-TCP frame length")
            consumed = min(len(data), self.remaining)
            keep = min(consumed, DNS_QUESTION_PREFIX_BYTES - len(self.prefix))
            self.prefix.extend(data[:keep])
            data = data[consumed:]
            self.remaining -= consumed
            if not self.decoded and (not self.remaining or len(self.prefix) == DNS_QUESTION_PREFIX_BYTES):
                self.decoded = True
                fields = tcp_question(self.prefix)
                if fields is not None:
                    yield fields
            if not self.remaining:
                self.prefix.clear()
                self.decoded = False

    def skip(self, incoming, count):
        if incoming:
            return
        if not self.decoded or count > self.remaining:
            raise ValueError("DNS-over-TCP capture missed a frame boundary or question")
        self.remaining -= count
        if not self.remaining:
            self.prefix.clear()
            self.decoded = False


class DNSTrace(NetworkTrace):
    protocol = "dns"

    def parse(self, data):
        if data == "nonlinear\n":
            return self.gap("nonlinear_question")
        stamp, cpu, pid, born, uid, netns, port, source, target, qtype, comm, name = data.rstrip("\n").split("\t")
        stamp, cpu, pid, born, uid, netns, port, qtype = map(int, (stamp, cpu, pid, born, uid, netns, port, qtype))
        local, resolver = ipaddress.ip_address(source), ipaddress.ip_address(target)
        question_type = QUESTION_TYPES.get(qtype)
        if cpu < 0 or not 1 <= port <= 65535 or local.version != resolver.version or question_type is None:
            raise ValueError("Invalid DNS question fields")
        return {
            **self.event("network.dns_query", f"{stamp}:{cpu}:{pid}"),
            **self.actor(stamp, netns, pid, uid, born, bytes.fromhex(comm)),
            "openedr_network_direction": "outbound",
            "openedr_network_transport": "udp",
            "openedr_network_ip_version": local.version,
            "openedr_network_local_ip": str(local),
            "openedr_network_local_port": port,
            "openedr_network_remote_ip": str(resolver),
            "openedr_network_remote_port": DNS_PORT,
            "openedr_dns_name": dns_name(bytes.fromhex(name)),
            "openedr_dns_type": question_type,
        }


def main():
    return run_sensor(DNSTrace, PROGRAM, OUTPUT, {"BPFTRACE_MAX_STRLEN": "320"})


if __name__ == "__main__":
    raise SystemExit(main())
