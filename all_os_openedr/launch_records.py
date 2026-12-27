"""Persist managed containment decisions through one bounded, root-owned writer."""

from contextlib import suppress
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import struct
import sys

from .containment_records import CONTAINMENT_EVENTS
from .evidence_log import exclusive_log, rotate_evidence


SOCKET = "/run/all-os-openedr-launch-records.sock"
LOG = Path("/var/log/all-os-openedr-containment/launches.jsonl")
LOG_BYTES = 16 * 1024 * 1024
LOG_BACKUPS = 3
RECORD_BYTES = 8192
PEER = struct.Struct("=iII")
EVENTS = (
    "executable.broker_audit_probe", "executable.launch_requested",
    *CONTAINMENT_EVENTS,
)


def peer_uid(connection):
    return PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))[1]


def submit(record):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        connection.settimeout(3)
        connection.connect(SOCKET)
        if peer_uid(connection) != 0 or connection.send(record) != len(record) or connection.recv(2) != b"1":
            raise OSError("The containment launch record could not be stored")


def append_record(path, record):
    if not record.endswith(b"\n") or b"\n" in record[:-1] or len(record) > RECORD_BYTES:
        raise ValueError("Expected one complete containment launch record")
    event = json.loads(record)
    if (not isinstance(event, dict) or event.get("openedr_source") != "all-os-openedr"
            or event.get("openedr_event") not in EVENTS):
        raise ValueError("Unexpected containment launch record")
    with exclusive_log(path):
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(path, flags, 0o640)
        try:
            metadata = os.fstat(fd)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                    or metadata.st_nlink != 1 or metadata.st_mode & 0o022):
                raise OSError("The containment launch log requires a root-owned regular file")
            if metadata.st_size + len(record) > LOG_BYTES:
                os.fsync(fd)
                rotate_evidence(path, len(record), LOG_BYTES, LOG_BACKUPS)
                replacement = os.open(path, flags | os.O_EXCL, 0o640)
                os.close(fd)
                fd = replacement
                metadata = os.fstat(fd)
            if os.write(fd, record) != len(record):
                os.ftruncate(fd, metadata.st_size)
                raise OSError("Short write to the containment launch log")
            os.fsync(fd)
            # Persist the file name and any rotation before acknowledging admission.
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            os.close(fd)


def serve(listener, broker_uid):
    while True:
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(1)
            try:
                if peer_uid(connection) != broker_uid:
                    continue
                append_record(LOG, connection.recv(RECORD_BYTES + 1))
            except (OSError, ValueError, RecursionError) as error:
                print(f"Containment audit write failed: {error}", file=sys.stderr, flush=True)
                continue
            with suppress(OSError):
                connection.send(b"1")


def main():
    if os.geteuid() != 0 or os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        return 1
    with socket.socket(fileno=3) as listener:
        if listener.family != socket.AF_UNIX or listener.type != socket.SOCK_SEQPACKET:
            return 1
        serve(listener, pwd.getpwnam("openedr-broker").pw_uid)
    return 0
