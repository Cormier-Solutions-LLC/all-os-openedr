"""Start one broker-owned compositor for a contained Wayland client."""

import os
import re
import select
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


DISPLAY_NAME = re.compile(r"wayland-[a-zA-Z0-9_-]{1,63}")
PEER = struct.Struct("=iII")
WAYLAND_MESSAGE = struct.Struct("=III")
START_TIMEOUT = 5


@contextmanager
def connect_host_display():
    runtime = Path(f"/run/user/{os.getuid()}")
    display = runtime / os.environ.get("WAYLAND_DISPLAY", "wayland-0")
    if display.parent != runtime or not DISPLAY_NAME.fullmatch(display.name):
        raise ValueError("Expected a local Wayland session display")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(str(display))
        connection.settimeout(None)
        yield connection.fileno()


def validate_host_display(fd, uid):
    connection = socket.socket(fileno=fd)
    try:
        address = connection.getpeername()
        path = Path(address) if isinstance(address, str) and address else None
        if (connection.family != socket.AF_UNIX or connection.type != socket.SOCK_STREAM
                or path is None or path.parent != Path(f"/run/user/{uid}")
                or not DISPLAY_NAME.fullmatch(path.name)
                or PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))[1] != uid):
            raise ValueError("Expected a connection to the caller's local Wayland session")
    finally:
        connection.detach()


def wait_for_display(connection):
    # Consume wl_display.sync's callback and delete_id before handing the
    # ready connection to libwayland in the sandbox.
    size = WAYLAND_MESSAGE.size
    connection.settimeout(START_TIMEOUT)
    connection.sendall(WAYLAND_MESSAGE.pack(1, size << 16, 2))
    deadline = time.monotonic() + START_TIMEOUT
    response = bytearray()
    while len(response) < 2 * size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Nested display did not become ready")
        connection.settimeout(remaining)
        chunk = connection.recv(2 * size - len(response))
        if not chunk:
            raise ValueError("Nested display closed before startup")
        response.extend(chunk)
    first, second = WAYLAND_MESSAGE.iter_unpack(response)
    if first[:2] != (2, size << 16) or second != (1, (size << 16) | 1, 2):
        raise ValueError("Unexpected nested display response")
    connection.settimeout(None)


@contextmanager
def connect_display(host, cancelled):
    # Only Weston gets the host connection. The application gets a fresh
    # anonymous socket pair with this Weston instance as its only server.
    with tempfile.TemporaryDirectory(prefix="openedr-display-", dir="/tmp") as runtime:
        connection, server = socket.socketpair()
        with connection, server:
            environment = {"HOME": runtime, "PATH": "/usr/bin", "XDG_RUNTIME_DIR": runtime,
                           "WAYLAND_SOCKET": str(host), "WAYLAND_SERVER_SOCKET": str(server.fileno())}
            command = ["/usr/bin/weston", "--backend=wayland", "--renderer=pixman", "--shell=kiosk",
                       "--no-config", "--idle-time=0"]
            with subprocess.Popen(command, env=environment, pass_fds=(host, server.fileno()), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as compositor:
                server.close()
                try:
                    wait_for_display(connection)
                    poller = select.poll()
                    poller.register(connection, select.POLLRDHUP | select.POLLHUP | select.POLLERR)
                    yield connection.fileno(), lambda: cancelled() or bool(poller.poll(0))
                finally:
                    connection.close()
                    if compositor.poll() is None:
                        compositor.terminate()
                        try:
                            compositor.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            compositor.kill()
