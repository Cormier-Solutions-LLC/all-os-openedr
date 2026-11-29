"""Connect one contained Wayland client to a private Weston window."""

import os
import re
import select
import socket
import stat
import struct
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path


PEER = struct.Struct("=iII")
WAYLAND_MESSAGE = struct.Struct("=III")
START_TIMEOUT = 5


def peer_identity(connection):
    return PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))[:2]


def validate_display(fd, pid, uid):
    connection = socket.socket(fileno=fd)
    try:
        # The socket pair belongs to the process that requested the launch. A
        # connection to a listening compositor or a different request is invalid.
        if (connection.family != socket.AF_UNIX or connection.type != socket.SOCK_STREAM
                or connection.getsockname() != "" or connection.getpeername() != ""
                or peer_identity(connection) != (pid, uid)):
            raise ValueError("Expected a connection to the caller's nested display")
    finally:
        connection.detach()
    poller = select.poll()
    poller.register(fd, select.POLLRDHUP | select.POLLHUP | select.POLLERR)
    return poller


def wait_for_display(connection):
    # wl_display.sync creates callback object 2. Consume its done event and
    # wl_display.delete_id before libwayland starts on the same connection.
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
def connect_display():
    display = os.environ.get("DISPLAY", "")
    if not re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", display):
        raise ValueError("Graphical containment requires a local X11 session")
    uid = os.getuid()
    runtime = Path(f"/run/user/{uid}")
    info = runtime.lstat()
    if uid == 0 or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError("Graphical containment requires a private login runtime directory")
    environment = {"DISPLAY": display, "HOME": str(Path.home()), "PATH": "/usr/bin", "XDG_RUNTIME_DIR": str(runtime)}
    if "XAUTHORITY" in os.environ:
        environment["XAUTHORITY"] = os.environ["XAUTHORITY"]
    connection, server = socket.socketpair()
    with connection, server:
        environment["WAYLAND_SERVER_SOCKET"] = str(server.fileno())
        command = ["/usr/bin/weston", "--backend=x11", "--renderer=pixman", "--shell=kiosk",
                   "--no-config", "--idle-time=0"]
        with subprocess.Popen(command, env=environment, pass_fds=(server.fileno(),), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as compositor:
            server.close()
            try:
                wait_for_display(connection)
                yield connection
            finally:
                connection.close()
                if compositor.poll() is None:
                    compositor.terminate()
                    try:
                        compositor.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        compositor.kill()
