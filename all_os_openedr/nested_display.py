"""Start a private display for a contained graphical client."""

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

from .apparmor_policy import trusted_file


DISPLAY_NAME = re.compile(r"wayland-[a-zA-Z0-9_-]{1,63}")
PEER = struct.Struct("=iII")
WAYLAND_MESSAGE = struct.Struct("=III")
START_TIMEOUT = 5
WAYLAND_START_TIMEOUT = 12
XWAYLAND = Path("/usr/bin/Xwayland")
X11_SETUP = struct.Struct("<BxHHHHxx")
X11_REPLY = struct.Struct("<BBHHH")
X11_AUTHORIZATION = b"MIT-MAGIC-COOKIE-1"


class DisplayDisconnected(Exception):
    """The private graphical backend stopped during a launch."""


def display_cancelled(cancelled, disconnected):
    if cancelled():
        return True
    if disconnected():
        raise DisplayDisconnected
    return False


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


def read_startup_reply(connection, size, *, timeout=START_TIMEOUT):
    deadline = time.monotonic() + timeout
    response = bytearray()
    while len(response) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Nested display did not become ready")
        connection.settimeout(remaining)
        chunk = connection.recv(size - len(response))
        if not chunk:
            raise ValueError("Nested display closed before startup")
        response.extend(chunk)
    return response


def wait_for_display(connection):
    # Consume wl_display.sync's callback and delete_id before handing the
    # ready connection to libwayland in the sandbox.
    size = WAYLAND_MESSAGE.size
    connection.settimeout(START_TIMEOUT)
    connection.sendall(WAYLAND_MESSAGE.pack(1, size << 16, 2))
    response = read_startup_reply(connection, 2 * size, timeout=WAYLAND_START_TIMEOUT)
    first, second = WAYLAND_MESSAGE.iter_unpack(response)
    if first[:2] != (2, size << 16) or second != (1, (size << 16) | 1, 2):
        raise ValueError("Unexpected nested display response")
    connection.settimeout(None)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()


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
                    yield connection.fileno(), lambda: display_cancelled(cancelled, lambda: poller.poll(0))
                finally:
                    connection.close()
                    stop_process(compositor)


def write_xauthority(path):
    cookie = os.urandom(16)
    # FamilyWild permits the same credential on the private socket's sandbox path.
    fields = (b"", b"0", X11_AUTHORIZATION, cookie)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600), "wb") as authority:
        authority.write(b"\xff\xff")
        for field in fields:
            authority.write(struct.pack(">H", len(field)))
            authority.write(field)
    return cookie


def wait_for_x11(path, cookie):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(START_TIMEOUT)
        connection.connect(path)
        authorization = X11_AUTHORIZATION + b"\0" * (-len(X11_AUTHORIZATION) % 4)
        connection.sendall(X11_SETUP.pack(ord("l"), 11, 0, len(X11_AUTHORIZATION), len(cookie))
                           + authorization + cookie)
        response = X11_REPLY.unpack(read_startup_reply(connection, X11_REPLY.size))
        if response[0] != 1 or response[2] != 11:
            raise ValueError("Private X11 display did not accept a client")


@contextmanager
def connect_x11(host, cancelled):
    # Xwayland receives only the nested Wayland stream and one broker-owned listener.
    trusted_file(XWAYLAND)
    with connect_display(host, cancelled) as (wayland, display_gone), \
            tempfile.TemporaryDirectory(prefix="openedr-x11-", dir="/tmp") as runtime, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        path = f"{runtime}/X0"
        authority = f"{runtime}/Xauthority"
        cookie = write_xauthority(authority)
        listener.bind(path)
        listener.listen()
        fd = listener.fileno()
        environment = {"HOME": runtime, "PATH": "/usr/bin", "XDG_RUNTIME_DIR": runtime,
                       "WAYLAND_SOCKET": str(wayland)}
        command = [XWAYLAND, ":0", "-auth", authority, "-listenfd", str(fd), "-nolock", "-nolisten", "tcp",
                   "-nolisten", "local", "-nolisten", "unix", "-noreset", "-shm",
                   "-extension", "MIT-SHM", "-extension", "GLX", "-extension", "DRI3"]
        with subprocess.Popen(command, env=environment, pass_fds=(wayland, fd), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
            listener.close()
            try:
                wait_for_x11(path, cookie)
                yield path, authority, lambda: display_cancelled(display_gone, lambda: server.poll() is not None)
            finally:
                stop_process(server)
