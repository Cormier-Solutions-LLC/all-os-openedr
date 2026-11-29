"""Start one broker-owned compositor for a contained Wayland client."""

import re
import select
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


LOCAL_DISPLAY = re.compile(r":(0|[1-9][0-9]{0,4})(?:\.[0-9]{1,2})?")
XAUTH_LIMIT = 16 * 1024
XAUTH_NAME = b"MIT-MAGIC-COOKIE-1"
COOKIE_SIZE = 16
XAUTH_LOCAL = 256
XAUTH_WILD = 65535
U16 = struct.Struct("!H")
WAYLAND_MESSAGE = struct.Struct("=III")
START_TIMEOUT = 5


def display_number(display):
    match = LOCAL_DISPLAY.fullmatch(display) if isinstance(display, str) else None
    if match is None:
        raise ValueError("Graphical containment requires a local X11 display")
    return match[1].encode("ascii")


def xauthority_cookie(data, number):
    def field():
        nonlocal offset
        size, = U16.unpack_from(data, offset)
        offset += U16.size
        end = offset + size
        if end > len(data):
            raise ValueError("Truncated Xauthority entry")
        value = data[offset:end]
        offset = end
        return value

    offset = 0
    wildcard = None
    host = socket.gethostname().encode()
    try:
        while offset < len(data):
            family, = U16.unpack_from(data, offset)
            offset += U16.size
            address, display, protocol, cookie = field(), field(), field(), field()
            if display != number or protocol != XAUTH_NAME or len(cookie) != COOKIE_SIZE:
                continue
            if family == XAUTH_LOCAL and address == host:
                return cookie
            if family == XAUTH_WILD and wildcard is None:
                wildcard = cookie
    except struct.error as exc:
        raise ValueError("Truncated Xauthority entry") from exc
    if wildcard is None:
        raise ValueError("No local X11 cookie for this display")
    return wildcard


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
def connect_display(display, cookie, cancelled):
    number = display_number(display)
    with tempfile.TemporaryDirectory(prefix="openedr-display-", dir="/tmp") as directory:
        authority = Path(directory) / "Xauthority"
        record = U16.pack(XAUTH_WILD)
        for value in (b"", number, XAUTH_NAME, cookie):
            record += U16.pack(len(value)) + value
        authority.write_bytes(record)
        connection, server = socket.socketpair()
        with connection, server:
            # The Pixman X11 backend uses a same-UID SysV SHM segment. Mesa's
            # software EGL path works across the dedicated broker and desktop UIDs.
            environment = {"DISPLAY": display, "HOME": directory, "PATH": "/usr/bin",
                           "XDG_RUNTIME_DIR": directory, "XAUTHORITY": str(authority),
                           "WAYLAND_SERVER_SOCKET": str(server.fileno()),
                           "LIBGL_ALWAYS_SOFTWARE": "1", "LP_NUM_THREADS": "2"}
            command = ["/usr/bin/weston", "--backend=x11", "--renderer=gl", "--shell=kiosk",
                       "--no-config", "--idle-time=0"]
            with subprocess.Popen(command, env=environment, pass_fds=(server.fileno(),), stdin=subprocess.DEVNULL,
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
