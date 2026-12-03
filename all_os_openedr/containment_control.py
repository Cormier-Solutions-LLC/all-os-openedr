"""Local cancellation shared by the endpoint console and containment broker."""

import socket
import struct
from contextlib import contextmanager, suppress
from pathlib import Path


CONTROL_DIRECTORY = Path("/run/all-os-openedr-containment-control")
PEER_CREDENTIALS = struct.Struct("iII")
STOP = b"S"
STOPPED = b"1"


class OperatorStopped(Exception):
    """The local administrator requested that this containment launch stop."""


def peer_uid(channel):
    return PEER_CREDENTIALS.unpack(
        channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size)
    )[1]


class StopControl:
    def __init__(self, listener):
        self.listener = listener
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
        self.close()

    def acknowledge(self):
        with suppress(OSError):
            self.request.sendall(STOPPED)

    def close(self):
        if self.request is not None:
            self.request.close()
            self.request = None


@contextmanager
def stop_control(launch_id):
    path = CONTROL_DIRECTORY / launch_id
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(str(path))
        except OSError:
            yield None
            return
        control = StopControl(listener)
        try:
            try:
                listener.listen(1)
                listener.setblocking(False)
            except OSError:
                yield None
                return
            yield control
        finally:
            control.close()
            with suppress(OSError):
                path.unlink(missing_ok=True)
