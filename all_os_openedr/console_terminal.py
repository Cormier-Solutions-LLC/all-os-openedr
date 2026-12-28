"""Bridge an enrolled terminal to a private sandbox pseudoterminal."""

import codecs
import errno
import os
import select
import signal
import socket
import termios
import threading
import time
import tty
from contextlib import ExitStack, contextmanager, suppress


TERMINAL_READY = b"T"
MAX_DIMENSION = 1000
BUFFER_LIMIT = 16 * 1024
TERMINAL_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM)
TEXT_STYLES = {0, 1, 2, 3, 4, 22, 23, 24, 39, 49, *range(30, 38), *range(40, 48), *range(90, 98), *range(100, 108)}


class TerminalInterrupted(Exception):
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def terminal_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, info.st_rdev


def valid_dimensions(rows, columns):
    return all(type(value) is int and 1 <= value <= MAX_DIMENSION for value in (rows, columns))


def terminal_dimensions(fd):
    rows, columns = termios.tcgetwinsize(fd)
    return min(rows or 24, MAX_DIMENSION), min(columns or 80, MAX_DIMENSION)


@contextmanager
def open_caller_terminal(input_fd, output_fd):
    if not (os.isatty(input_fd) and os.isatty(output_fd) and terminal_identity(input_fd) == terminal_identity(output_fd)):
        raise ValueError("The contained console requires input and output on the same terminal")
    fd = os.open(os.ttyname(input_fd), os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        if terminal_identity(fd) != terminal_identity(input_fd):
            raise ValueError("The console terminal changed")
        try:
            if os.tcgetpgrp(fd) != os.getpgrp():
                raise ValueError("The contained console requires a foreground terminal")
        except OSError as error:
            if error.errno != errno.ENOTTY:
                raise
        yield fd
    finally:
        os.close(fd)


@contextmanager
def private_terminal(dimensions, publish):
    master, slave = os.openpty()
    try:
        try:
            tty.setraw(slave)
            termios.tcsetwinsize(slave, dimensions)
            publish(master)
        finally:
            os.close(master)
        yield slave, slave, slave
    finally:
        os.close(slave)


def copy_private_terminal(master, channel, stop):
    """Relay bytes while the broker retains both ends of its private PTY."""
    os.set_blocking(master, False)
    os.set_blocking(channel, False)
    pending = {master: bytearray(), channel: bytearray()}
    master_open = True
    try:
        while not stop.is_set() and (master_open or pending[channel]):
            readable = [fd for fd, target in ((master, channel), (channel, master))
                        if master_open and len(pending[target]) < BUFFER_LIMIT]
            writable = [fd for fd, data in pending.items() if data]
            waiting, ready, _ = select.select(readable, writable, (), 0.1)
            for fd in waiting:
                try:
                    data = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                except OSError as error:
                    if fd != master or error.errno != errno.EIO:
                        raise
                    data = b""
                if fd == master and not data:
                    master_open = False
                    pending[master].clear()
                elif not data:
                    return
                else:
                    pending[channel if fd == master else master].extend(data)
            for fd in ready:
                if pending[fd]:
                    with suppress(BlockingIOError):
                        del pending[fd][:os.write(fd, pending[fd])]
    except OSError:
        # The caller can close either stream while a write is in flight.
        return


@contextmanager
def socket_terminal(dimensions, socket_fd):
    with socket.socket(fileno=os.dup(socket_fd)) as channel:
        if channel.family != socket.AF_UNIX or channel.type != socket.SOCK_STREAM:
            raise ValueError("Expected a local connected console stream")
        channel.getpeername()
        master, slave = os.openpty()
        stop = threading.Event()
        worker = threading.Thread(target=copy_private_terminal, args=(master, channel.fileno(), stop))
        try:
            termios.tcsetwinsize(slave, dimensions)
            worker.start()
            yield slave, slave, slave
        finally:
            os.close(slave)
            if worker.ident is not None:
                worker.join(2)
                stop.set()
                worker.join()
            os.close(master)


class TerminalOutput:
    """Keep readline formatting while removing terminal control strings from untrusted output."""

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.state = "text"
        self.parameters = ""
        self.columns = 80

    def control(self, code):
        values = [int(value or "0") for value in self.parameters.split(";")]
        if code == "m" and all(value in TEXT_STYLES for value in values):
            return f"\x1b[{self.parameters}m"
        if len(values) == 1:
            value = values[0]
            if (code in "CDG" and value <= self.columns) or (code == "K" and value <= 2):
                return f"\x1b[{self.parameters}{code}"
            if code == "J" and value == 0:
                # Readline clears from its cursor. Keep that operation on the current line.
                return "\x1b[0K"
        return ""

    def feed(self, data, *, final=False):
        output = []
        for char in self.decoder.decode(data, final=final):
            if self.state == "text":
                if char == "\x1b":
                    self.state = "escape"
                elif char.isprintable() or char in "\r\n\t\b":
                    output.append(char)
            elif self.state == "escape":
                if char == "[":
                    self.parameters = ""
                    self.state = "csi"
                elif char in "]P^_X":
                    self.state = "string"
                elif " " <= char <= "/":
                    self.state = "escape_intermediate"
                else:
                    self.state = "text"
            elif self.state == "escape_intermediate":
                if char == "\x1b":
                    self.state = "escape"
                elif not " " <= char <= "/":
                    self.state = "text"
            elif self.state in {"csi", "skip_csi"}:
                if "@" <= char <= "~":
                    if self.state == "csi":
                        output.append(self.control(char))
                    self.state = "text"
                elif self.state == "csi" and char in "0123456789;" and len(self.parameters) < 20:
                    self.parameters += char
                else:
                    self.state = "skip_csi"
            elif char in {"\x07", "\x9c"} or (self.state == "string_escape" and char == "\\"):
                self.state = "text"
            else:
                self.state = "string_escape" if char == "\x1b" else "string"
        return "".join(output).encode("utf-8")


def relay_terminal(terminal, master, *, output_limit, timeout, resize=True):
    """Relay bounded bytes without exposing the caller's terminal descriptor to the sandbox."""
    def interrupt(signum, _frame):
        raise TerminalInterrupted(signum)

    attributes = termios.tcgetattr(terminal)

    def suspend(*_):
        try:
            foreground = os.tcgetpgrp(terminal)
        except OSError as error:
            if error.errno != errno.ENOTTY:
                raise
            return
        if foreground != os.getpgrp():
            return
        termios.tcsetattr(terminal, termios.TCSANOW, attributes)
        os.kill(os.getpid(), signal.SIGSTOP)
        while os.tcgetpgrp(terminal) != os.getpgrp():
            os.kill(os.getpid(), signal.SIGSTOP)
        tty.setraw(terminal, termios.TCSANOW)

    with ExitStack() as restore:
        for signum in TERMINAL_SIGNALS:
            previous = signal.signal(signum, interrupt)
            restore.callback(signal.signal, signum, previous)
        previous = signal.signal(signal.SIGTSTP, suspend)
        restore.callback(signal.signal, signal.SIGTSTP, previous)
        restore.callback(termios.tcsetattr, terminal, termios.TCSANOW, attributes)
        tty.setraw(terminal, termios.TCSANOW)
        try:
            return copy_terminal(terminal, master, output_limit, timeout, suspend, resize=resize)
        finally:
            with suppress(OSError):
                os.write(terminal, b"\x1b[0m")


def copy_terminal(terminal, master, output_limit, timeout, suspend, *, resize=True):
    os.set_blocking(master, False)
    poll = select.poll()
    poll.register(master, 0)
    poll.register(terminal, 0)
    to_master = bytearray()
    to_terminal = bytearray()
    master_open = True
    dimensions = None
    output = TerminalOutput()
    deadline = time.monotonic() + timeout
    while master_open or to_terminal:
        if time.monotonic() >= deadline:
            raise TimeoutError("The console terminal stopped responding")
        if master_open:
            current = terminal_dimensions(terminal)
            if current != dimensions:
                if resize:
                    termios.tcsetwinsize(master, current)
                dimensions = current
                output.columns = current[1]
            poll.modify(master, (select.POLLIN if len(to_terminal) < BUFFER_LIMIT else 0)
                        | (select.POLLOUT if to_master else 0))
        poll.modify(terminal, (select.POLLIN if master_open and len(to_master) < BUFFER_LIMIT else 0)
                    | (select.POLLOUT if to_terminal else 0))
        for fd, events in poll.poll(100):
            if fd == terminal:
                if events & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                    raise OSError("The caller terminal closed")
                if events & select.POLLIN:
                    with suppress(BlockingIOError):
                        data = os.read(terminal, 4096)
                        if not data:
                            raise OSError("The caller terminal closed")
                        if b"\x1a" in data:
                            suspend()
                            data = data.replace(b"\x1a", b"")
                        to_master.extend(data)
                if events & select.POLLOUT:
                    with suppress(BlockingIOError):
                        del to_terminal[:os.write(terminal, to_terminal)]
                continue
            if events & (select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL):
                if len(to_terminal) < BUFFER_LIMIT:
                    try:
                        data = os.read(master, min(4096, output_limit + 1))
                    except BlockingIOError:
                        continue
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        data = b""
                    output_limit -= len(data)
                    if output_limit < 0:
                        return False
                    to_terminal.extend(output.feed(data, final=not data))
                    if not data:
                        master_open = False
                        poll.unregister(master)
                        continue
            if events & select.POLLOUT:
                with suppress(BlockingIOError):
                    del to_master[:os.write(master, to_master)]
    return True
