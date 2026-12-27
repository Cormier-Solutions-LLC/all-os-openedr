"""Local inspection and cancellation shared by the console and containment broker."""

import json
import os
import re
import socket
import stat
import struct
from contextlib import contextmanager, suppress
from pathlib import Path


CONTROL_DIRECTORY = Path("/run/all-os-openedr-containment-control")
PEER_CREDENTIALS = struct.Struct("iII")
STOP = b"S"
STOPPED = b"1"
INFO = b"I"
INFO_LIMIT = 2048
LIVE_ANCHOR = b"E"
LIVE_ANCHOR_LIMIT = 4096
DIGESTS = b"D"
# A Python module archive can contain up to 256 members plus its own digest.
DIGESTS_LIMIT = 18 * 1024


class OperatorStopped(Exception):
    """The local administrator requested that this containment launch stop."""


def peer_uid(channel):
    return PEER_CREDENTIALS.unpack(
        channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size)
    )[1]


def private_control_directory(metadata, uid):
    return uid != 0 and metadata.st_uid == uid and stat.S_ISDIR(metadata.st_mode) and not metadata.st_mode & 0o077


def private_control_socket(metadata, uid):
    return uid != 0 and metadata.st_uid == uid and stat.S_ISSOCK(metadata.st_mode) and not metadata.st_mode & 0o077


def read_control_record(launch_id, command, limit):
    import pwd

    if not re.fullmatch(r"[0-9a-f]{32}", launch_id):
        raise ValueError("invalid_launch_id")
    broker_uid = pwd.getpwnam("openedr-broker").pw_uid
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(2)
        try:
            channel.connect(str(CONTROL_DIRECTORY / launch_id))
        except (FileNotFoundError, ConnectionRefusedError):
            raise ValueError("launch_not_running") from None
        if broker_uid == 0 or peer_uid(channel) != broker_uid:
            raise ValueError("unexpected_containment_broker")
        channel.sendall(command)
        with channel.makefile("rb") as stream:
            payload = stream.readline(limit + 1)
    if not 0 < len(payload) <= limit or not payload.endswith(b"\n"):
        raise ValueError("launch_details_unavailable")
    try:
        return json.loads(payload)
    except (ValueError, RecursionError):
        raise ValueError("invalid_launch_details") from None


class StopControl:
    def __init__(self, listener, describe, live_anchor, digests):
        self.listener = listener
        self.describe = describe
        self.live_anchor = live_anchor
        self.digests = digests
        self.request = None

    def check(self):
        if self.request is None:
            try:
                request, _ = self.listener.accept()
            except (BlockingIOError, ConnectionAbortedError):
                return
            try:
                authorized = peer_uid(request) == 0
            except OSError:
                authorized = False
            if not authorized:
                request.close()
                return
            request.setblocking(False)
            self.request = request
        try:
            command = self.request.recv(1)
        except BlockingIOError:
            return
        except ConnectionResetError:
            command = b""
        if command == STOP:
            raise OperatorStopped
        if command == INFO:
            self.send_record(self.describe(), INFO_LIMIT)
        elif command == LIVE_ANCHOR:
            self.send_record(self.live_anchor(), LIVE_ANCHOR_LIMIT)
        elif command == DIGESTS:
            self.send_record(self.digests, DIGESTS_LIMIT)
        self.close()

    def send_record(self, record, limit):
        payload = json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n"
        if len(payload) <= limit:
            with suppress(OSError):
                self.request.sendall(payload)

    def acknowledge(self):
        with suppress(OSError):
            self.request.sendall(STOPPED)

    def close(self):
        if self.request is not None:
            self.request.close()
            self.request = None


@contextmanager
def stop_control(launch_id, describe, live_anchor, digests):
    path = CONTROL_DIRECTORY / launch_id
    uid = os.geteuid()
    try:
        private = private_control_directory(CONTROL_DIRECTORY.lstat(), uid)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) if private else None
    except OSError:
        listener = None
    if listener is None:
        yield None
        return
    with listener:
        try:
            listener.bind(str(path))
        except OSError:
            yield None
            return
        control = StopControl(listener, describe, live_anchor, digests)
        try:
            try:
                listener.listen(1)
                listener.setblocking(False)
            except OSError:
                yield None
                return
            try:
                private = private_control_socket(path.lstat(), uid)
            except OSError:
                private = False
            if not private:
                yield None
                return
            yield control
        finally:
            control.close()
            with suppress(OSError):
                path.unlink(missing_ok=True)
