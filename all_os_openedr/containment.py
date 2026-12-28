"""Apply the local verdict before launching a managed Debian program."""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import io
import json
import os
import platform
import pwd
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from contextlib import ExitStack, suppress
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .apparmor_policy import JAVA_RUNTIME_EXECUTABLE, WORKSPACE_STANDALONE, trusted_file
from .containment_control import OperatorStopped, stop_control
from .containment_records import CREATE_EVENT, DECISION_EVENT, LIVE_ANCHOR_FIELDS, public_fields
from .executable import (
    DEFAULT_SANDBOX_TMP_SIZE, MAX_EXECUTABLE_SIZE, SHA256, SIGNED_CATALOG, SIGNED_CATALOG_EXPECTED,
    file_version, inspect_descriptor, is_type_2_appimage, read_catalog,
    read_catalog_payload, read_local_blocks, shared_catalog_target,
)
from .file_provenance import visible_text
from .ima_policy import IMA_ATTRIBUTE, IMA_SHA256_PREFIX, select_filesystem
from .nested_display import DisplayDisconnected, connect_display, connect_x11
from .python_module import verify_workspace_module, verify_zipapp


BUBBLEWRAP = "/usr/bin/bwrap"
PROGRAM = "/run/openedr/program"
PROJECT_DIRECTORY = "/run/openedr/project"
DOCUMENT = "/run/openedr/document"
REFERENCE_DOCUMENT = "/run/openedr/reference"
EXPORT_DIRECTORY = "/run/openedr"
EXPORT_NAME = "export"
EXPORT = f"{EXPORT_DIRECTORY}/{EXPORT_NAME}"
LAUNCH_FAILED = 125
MEMFD_NOEXEC = getattr(os, "MFD_NOEXEC_SEAL", 0x0008)  # Linux 6.3+.
IMMUTABLE_SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
STATUS_LIMIT = 4096
DEBIAN_AMD64_LIBRARIES = Path("/usr/lib/x86_64-linux-gnu")
LIBRARY_NAME = re.compile(r"lib[A-Za-z0-9_+.-]*\.so(?:\.[0-9]+)*")
GLIBC_AMD64 = (
    ("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"),
    ("/usr/lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
    ("/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6"),
)
BASH_AMD64 = (
    ("/usr/bin/bash", "/bin/bash"),
    ("/usr/lib/x86_64-linux-gnu/libtinfo.so.6", "/lib/x86_64-linux-gnu/libtinfo.so.6"),
)
BASE_RUNTIME_NAMES = {Path(source).name for source, _ in (*GLIBC_AMD64, *BASH_AMD64)}
# These binaries from Debian 13 amd64 coreutils use the existing glibc runtime.
SHELL_TOOLS = tuple(Path("/usr/bin") / name for name in ("cat", "sort", "wc"))
PYTHON_EXECUTABLE = Path("/usr/bin/python3.13")
PYTHON_STDLIB = Path("/usr/lib/python3.13")
PYTHON_LIBRARIES = (
    str(DEBIAN_AMD64_LIBRARIES / "libexpat.so.1"),
    str(DEBIAN_AMD64_LIBRARIES / "libz.so.1"),
)
JAVA_EXECUTABLE = Path(JAVA_RUNTIME_EXECUTABLE)
JAVA_HOME = JAVA_EXECUTABLE.parent.parent
JAVA_CONFIGURATION = Path("/etc/java-21-openjdk")
JAVA_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / name) for name in
                       ("libgcc_s.so.1", "libstdc++.so.6", "libz.so.1"))
PHP_EXECUTABLE = Path("/usr/bin/php8.4")
PHP_UTC_ZONE = Path("/usr/share/zoneinfo/Etc/UTC")
# Debian PHP CLI with -n uses the ELF dependencies below and the base glibc runtime.
# The optional readline module and its libedit dependencies are not loaded.
PHP_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / name) for name in (
    "libxml2.so.2", "libssl.so.3", "libcrypto.so.3", "libpcre2-8.so.0", "libz.so.1",
    "libsodium.so.23", "libargon2.so.1", "liblzma.so.5", "libzstd.so.1",
))
FISH_EXECUTABLE = Path("/usr/bin/fish")
FISH_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / name) for name in
                       ("libpcre2-8.so.0", "libpcre2-32.so.0", "libgcc_s.so.1"))
FISH_CONSOLE_SOURCE = b"""import fcntl
import os
import termios

if os.getsid(0) != os.getpid():
    os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
fish = "/usr/bin/fish"
prompt = "function fish_prompt; printf '%s' '[OpenEDR] fish> '; end; set -g fish_greeting"
os.execv(fish, [fish, "--no-config", "--private", "--interactive", "--init-command", prompt])
"""
ZSH_EXECUTABLE = Path("/usr/bin/zsh")
ZSH_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / name) for name in ("libcap.so.2", "libtinfo.so.6"))
ZSH_CONSOLE_SOURCE = b"""import fcntl
import os
import termios

if os.getsid(0) != os.getpid():
    os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
os.environ["PS1"] = "[OpenEDR] zsh%# "
os.execv("/usr/bin/zsh", ["/usr/bin/zsh", "-f", "-i", "--no-zle", "--no-monitor"])
"""
PERL_EXECUTABLE = Path("/usr/bin/perl")
PERL_BASE = DEBIAN_AMD64_LIBRARIES / "perl-base"
PERL_LIBCRYPT = str(DEBIAN_AMD64_LIBRARIES / "libcrypt.so.1")
RUBY_EXECUTABLE = Path("/usr/bin/ruby3.3")
RUBY_CONSOLE_SOURCE = b"""Process.setsid unless Process.getsid(0) == Process.pid
# Linux TIOCSCTTY, with no permission to steal an existing terminal.
STDIN.ioctl(0x540e, 0)
require 'irb'
IRB.setup(nil, argv: %w[-f --nomultiline --nosingleline --no-pager --nocolorize --simple-prompt])
IRB.conf[:SAVE_HISTORY] = nil
IRB.conf[:USE_AUTOCOMPLETE] = false
IRB.conf[:IGNORE_EOF] = false
STDOUT.sync = true
puts '[OpenEDR] Ruby console'
IRB::Irb.new.run
"""
RUBY_MODULES = (Path("/usr/lib/ruby/3.3.0"), DEBIAN_AMD64_LIBRARIES / "ruby/3.3.0")
RUBY_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / library) for library in (
    "libruby-3.3.so.3.3", "libz.so.1", "libgmp.so.10", "libcrypt.so.1",
    "libcrypto.so.3", "libssl.so.3", "libffi.so.8", "libyaml-0.so.2", "libzstd.so.1",
))
NODE_EXECUTABLE = Path("/usr/bin/node")
NODE_LIBRARIES = tuple(str(DEBIAN_AMD64_LIBRARIES / name) for name in (
    "libnode.so.115", "libz.so.1", "libuv.so.1", "libbrotlidec.so.1", "libbrotlienc.so.1",
    "libcares.so.2", "libnghttp2.so.14", "libcrypto.so.3", "libssl.so.3", "libicui18n.so.76",
    "libicuuc.so.76", "libstdc++.so.6", "libgcc_s.so.1", "libbrotlicommon.so.1", "libzstd.so.1",
    "libicudata.so.76",
))
NODE_BUILTINS = tuple(Path("/usr/share/nodejs") / name for name in (
    "cjs-module-lexer/lexer.js", "cjs-module-lexer/dist/lexer.js", "undici/undici-fetch.js",
    "acorn/dist/acorn.js", "acorn-walk/dist/walk.js", "minimatch/dist/cjs/index.bundle.js",
))
SCRIPT_PATHS = {
    b"/bin/sh": "dash",
    b"/usr/bin/sh": "dash",
    b"/bin/dash": "dash",
    b"/usr/bin/dash": "dash",
    b"/bin/bash": "bash",
    b"/usr/bin/bash": "bash",
    b"/bin/php": "php",
    b"/usr/bin/php": "php",
    b"/bin/php8.4": "php",
    b"/usr/bin/php8.4": "php",
    b"/bin/fish": "fish",
    b"/usr/bin/fish": "fish",
    b"/bin/zsh": "zsh",
    b"/usr/bin/zsh": "zsh",
    b"/bin/python3": "python3.13",
    b"/usr/bin/python3": "python3.13",
    b"/bin/python3.13": "python3.13",
    b"/usr/bin/python3.13": "python3.13",
    b"/usr/bin/perl": "perl",
    b"/bin/perl": "perl",
    b"/bin/ruby": "ruby",
    b"/usr/bin/ruby": "ruby",
    b"/bin/ruby3.3": "ruby",
    b"/usr/bin/ruby3.3": "ruby",
    b"/bin/node": "node",
    b"/usr/bin/node": "node",
    b"/bin/nodejs": "node",
    b"/usr/bin/nodejs": "node",
}
SCRIPT_NAMES = {
    b"sh": "dash", b"dash": "dash", b"bash": "bash", b"python3": "python3.13", b"python3.13": "python3.13",
    b"node": "node", b"nodejs": "node", b"perl": "perl", b"ruby": "ruby", b"ruby3.3": "ruby", b"zsh": "zsh",
    b"fish": "fish", b"php": "php", b"php8.4": "php",
}
SCRIPT_OPTIONS = {
    "dash": (b"-e", b"-u", b"-eu", b"-ue"),
    "bash": (b"-e", b"-u", b"-eu", b"-ue"),
    "zsh": (b"-e", b"-u", b"-eu", b"-ue"),
    "fish": (b"-N", b"--no-config"),
    "php": (b"-n",),
    "python3.13": (b"-u",),
    "perl": (b"-w",),
    "ruby": (),
    "node": (),
}


def write_filter(target, *, local_sockets=False):
    import seccomp

    policy = seccomp.SyscallFilter(seccomp.ALLOW)
    denied = seccomp.ERRNO(errno.EPERM)
    policy.add_rule(denied, "socketpair", seccomp.Arg(0, seccomp.NE, socket.AF_UNIX))
    if local_sockets:
        policy.add_rule(denied, "socket", seccomp.Arg(0, seccomp.NE, socket.AF_UNIX))
    else:
        policy.add_rule(denied, "socket")
    for name in (
        "io_uring_setup", "ptrace", "process_vm_readv", "process_vm_writev",
        "pidfd_open", "pidfd_getfd", "process_madvise", "process_mrelease", "bpf", "perf_event_open",
        "add_key", "request_key", "keyctl",
    ):
        policy.add_rule(denied, name)
    policy.export_bpf(target)
    target.seek(0)


def namespace_status(status, code):
    status.seek(0)
    try:
        records = [json.loads(line) for line in status.read(STATUS_LIMIT).splitlines()]
    except (UnicodeError, ValueError):
        return None
    if len(records) != 2 or not all(isinstance(record, dict) for record in records):
        return None
    pid = records[0].get("child-pid")
    if type(pid) is int and pid > 0 and records[1] == {"exit-code": code}:
        return pid
    return None


def sandbox_identity(data):
    line, newline, _ = data.partition(b"\n")
    if not newline:
        return None
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict):
        return None
    pid = record.get("child-pid")
    if type(pid) is not int or not 0 < pid < 2**31:
        return None
    identity = {"openedr_containment_pid": pid}
    namespace = record.get("pid-namespace")
    if type(namespace) is int and 0 < namespace < 2**63:
        identity["openedr_containment_pid_namespace"] = namespace
    return identity


class ClientDisconnected(Exception):
    """The local client ended an interactive launch session."""


class AuditUnavailable(Exception):
    """The containment audit destination rejected a record."""


class LaunchAuthorizationRejected(Exception):
    """Local policy no longer authorizes the pending startup."""


def gated_child_handle(identity, monitor_pid):
    if identity is None:
        return None
    pid = identity["openedr_containment_pid"]
    with suppress(ProcessLookupError, FileNotFoundError):
        child = os.pidfd_open(pid)
        retained = False
        try:
            status = Path(f"/proc/{pid}/status").read_bytes().splitlines()
            retained = f"PPid:\t{monitor_pid}".encode() in status
            if retained:
                return child
        finally:
            if not retained:
                os.close(child)
    return None


def run_backend(command, descriptors, status_fd, timeout, on_created, *, streams=None, cancelled=None,
                startup_gate=None, check_startup=None):
    audit_failed = threading.Event()
    audit_finished = threading.Event()

    def observe(identity):
        try:
            on_created(identity)
        except AuditUnavailable:
            audit_failed.set()
        except OSError:
            # A client notification can fail independently of the audit record.
            pass
        audit_finished.set()

    observer = None
    stdin, stdout, *diagnostics = streams if streams is not None else (subprocess.DEVNULL, subprocess.DEVNULL)
    stderr = diagnostics[0] if diagnostics else stdout
    try:
        if cancelled is not None and cancelled():
            raise ClientDisconnected
        spawn_ns = time.monotonic_ns()
        with subprocess.Popen(
            command, stdin=stdin, stdout=stdout, stderr=stderr,
            pass_fds=descriptors, env={"PATH": "/usr/bin"},
        ) as process:
            deadline = time.monotonic() + timeout
            identity = None
            child = None
            try:
                while process.poll() is None:
                    if cancelled is not None and cancelled():
                        raise ClientDisconnected
                    identity = sandbox_identity(os.pread(status_fd, STATUS_LIMIT, 0))
                    if identity is not None:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    time.sleep(min(0.05, remaining))
                if identity is None:
                    # A short-lived child can write the status and exit between reads.
                    identity = sandbox_identity(os.pread(status_fd, STATUS_LIMIT, 0))
                if identity is not None:
                    if startup_gate is not None:
                        child = gated_child_handle(identity, process.pid)
                        if child is None:
                            raise ProcessLookupError(errno.ESRCH, "Cannot track the sandbox startup child")
                    identity.update({
                        "openedr_containment_monitor_pid": process.pid,
                        "openedr_containment_fork_after_ns": spawn_ns,
                        "openedr_containment_fork_before_ns": time.monotonic_ns(),
                    })
                    worker = threading.Thread(target=observe, args=(identity,))
                    worker.start()
                    observer = worker
                while process.poll() is None:
                    if cancelled is not None and cancelled():
                        raise ClientDisconnected
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    if audit_finished.is_set():
                        if audit_failed.is_set():
                            raise AuditUnavailable
                        if startup_gate is not None:
                            if check_startup is not None:
                                check_startup()
                                check_startup = None
                                continue
                            startup_gate.sendall(b"\x01")
                            startup_gate = None
                    time.sleep(min(0.05, remaining))
                # A local stop arriving after exit cannot change the completed result.
                with suppress(OperatorStopped):
                    if cancelled is not None and cancelled():
                        raise ClientDisconnected
                returncode = process.returncode
            finally:
                try:
                    if startup_gate is not None:
                        if child is None and process.poll() is None:
                            gated = sandbox_identity(os.pread(status_fd, STATUS_LIMIT, 0))
                            child = gated_child_handle(gated, process.pid)
                        # An exited monitor can leave its child on --block-fd,
                        # still holding the client's streams open.
                        if child is not None:
                            with suppress(ProcessLookupError, subprocess.TimeoutExpired):
                                signal.pidfd_send_signal(child, signal.SIGKILL)
                                process.wait(timeout=1)
                finally:
                    if child is not None:
                        os.close(child)
                    if process.poll() is None:
                        process.kill()
    finally:
        # The subprocess is gone before waiting for the audit sink. Preserve record order.
        if observer is not None:
            observer.join()
    if audit_failed.is_set():
        raise AuditUnavailable
    return returncode


def script_runtime(snapshot):
    snapshot.seek(0)
    line = snapshot.readline(256)
    if not line.startswith(b"#!") or not line.endswith(b"\n") or any(
        value < 32 and value not in (9, 10) for value in line
    ):
        return None
    fields = line[2:-1].split()
    if not fields:
        return None
    interpreter, *options = fields
    if interpreter in (b"/usr/bin/env", b"/bin/env"):
        if len(options) >= 2 and options[0] == b"-S":
            interpreter, *options = options[1:]
        elif len(options) == 1:
            interpreter, options = options[0], []
        else:
            return None
        runtime = SCRIPT_NAMES.get(interpreter)
    else:
        runtime = SCRIPT_PATHS.get(interpreter)
    if runtime is None or len(options) > 1 or any(option not in SCRIPT_OPTIONS[runtime] for option in options):
        return None
    return runtime, tuple(option.decode("ascii") for option in options)


def python_zipapp_start(snapshot, *, explicit):
    fd = snapshot.fileno()
    if explicit and os.pread(fd, 4, 0) == b"PK\x03\x04":
        return 0
    runtime = script_runtime(snapshot)
    if runtime is not None and runtime[0] == "python3.13":
        start = snapshot.tell()
        if os.pread(fd, 4, start) == b"PK\x03\x04":
            return start
    return None


def valid_runtime_libraries(values, *, limit=16):
    return (isinstance(values, list) and len(values) <= limit
            and all(isinstance(value, str) and len(value) <= 255
                    and value == str(DEBIAN_AMD64_LIBRARIES / Path(value).name)
                    and LIBRARY_NAME.fullmatch(Path(value).name)
                    and Path(value).name not in BASE_RUNTIME_NAMES for value in values)
            and len(set(values)) == len(values))


def runtime_library_bindings(libraries):
    if platform.machine() != "x86_64":
        raise ValueError("Additional libraries require Debian amd64")
    directory = DEBIAN_AMD64_LIBRARIES
    if directory.resolve(strict=True) != directory:
        raise ValueError("The runtime library directory must be canonical")
    trusted_file(directory)
    bindings = []
    for requested in libraries:
        path = Path(requested)
        source = path.resolve(strict=True)
        if (path.lstat().st_uid != 0 or source.parent != directory
                or not LIBRARY_NAME.fullmatch(source.name) or not source.is_file()):
            raise ValueError("The runtime library must be a root-owned Debian shared object")
        trusted_file(source)
        bindings.extend(("--ro-bind", str(source), requested))
    return bindings


def shell_tool_bindings():
    bindings = []
    for path in SHELL_TOOLS:
        trusted_file(path)
        mode = path.stat().st_mode
        if (path.resolve(strict=True) != path or not stat.S_ISREG(mode) or not mode & 0o111
                or mode & 0o6000 or "security.capability" in os.listxattr(path)):
            raise ValueError("Shell tools require canonical Debian executables without extra privileges")
        with path.open("rb") as executable:
            if executable.read(4) != b"\x7fELF":
                raise ValueError("Shell tools require Debian ELF executables")
        bindings.extend(("--ro-bind", str(path), str(path)))
    return bindings


def python_runtime_bindings():
    for path in (PYTHON_EXECUTABLE, PYTHON_STDLIB):
        if path.resolve(strict=True) != path:
            raise ValueError("The Debian Python runtime must use canonical paths")
        trusted_file(path)
    if not PYTHON_EXECUTABLE.is_file() or not PYTHON_STDLIB.is_dir():
        raise ValueError("The Debian Python runtime requires an interpreter and standard library")
    return ["--ro-bind", str(PYTHON_EXECUTABLE), str(PYTHON_EXECUTABLE),
            "--ro-bind", str(PYTHON_STDLIB), str(PYTHON_STDLIB)]


def java_runtime_bindings():
    bindings = []
    for path in (JAVA_EXECUTABLE, JAVA_HOME / "lib", JAVA_HOME / "conf", JAVA_CONFIGURATION):
        trusted_file(path)
        if path.resolve(strict=True) != path:
            raise ValueError(f"The Debian Java runtime requires a canonical path: {path}")
        if path == JAVA_EXECUTABLE:
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError("The Debian Java launcher must be executable")
        else:
            if not path.is_dir():
                raise ValueError(f"The Debian Java runtime requires a directory: {path}")
            for member in path.rglob("*"):
                metadata = member.lstat()
                if metadata.st_uid != 0 or (not stat.S_ISLNK(metadata.st_mode) and metadata.st_mode & 0o022):
                    raise ValueError(f"Expected a root-controlled Java runtime member: {member}")
                if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)
                        or stat.S_ISLNK(metadata.st_mode)):
                    raise ValueError(f"Unexpected Java runtime member type: {member}")
        bindings.extend(("--ro-bind", str(path), str(path)))
    return [*bindings, *runtime_library_bindings(JAVA_LIBRARIES)]


def php_runtime_bindings():
    trusted_file(PHP_EXECUTABLE.parent)
    trusted_file(PHP_EXECUTABLE)
    if (PHP_EXECUTABLE.resolve(strict=True) != PHP_EXECUTABLE or not PHP_EXECUTABLE.is_file()
            or not os.access(PHP_EXECUTABLE, os.X_OK)):
        raise ValueError("The Debian PHP CLI requires its canonical executable")
    binary = str(PHP_EXECUTABLE)
    trusted_file(PHP_UTC_ZONE)
    if PHP_UTC_ZONE.resolve(strict=True) != PHP_UTC_ZONE or not PHP_UTC_ZONE.is_file():
        raise ValueError("The Debian PHP CLI requires the packaged UTC timezone")
    timezone = str(PHP_UTC_ZONE)
    return [
        "--ro-bind", binary, binary, *runtime_library_bindings(PHP_LIBRARIES),
        "--ro-bind", timezone, timezone, "--symlink", "Etc/UTC", "/usr/share/zoneinfo/UTC",
    ]


def fish_runtime_bindings():
    if FISH_EXECUTABLE.resolve(strict=True) != FISH_EXECUTABLE or not FISH_EXECUTABLE.is_file():
        raise ValueError("The Debian Fish runtime requires a canonical executable")
    trusted_file(FISH_EXECUTABLE)
    if not os.access(FISH_EXECUTABLE, os.X_OK):
        raise ValueError("The Debian Fish interpreter must be executable")
    return ["--ro-bind", str(FISH_EXECUTABLE), str(FISH_EXECUTABLE), *runtime_library_bindings(FISH_LIBRARIES)]


def zsh_runtime_bindings():
    if ZSH_EXECUTABLE.resolve(strict=True) != ZSH_EXECUTABLE or not ZSH_EXECUTABLE.is_file():
        raise ValueError("The Debian Zsh runtime requires a canonical executable")
    trusted_file(ZSH_EXECUTABLE)
    if not os.access(ZSH_EXECUTABLE, os.X_OK):
        raise ValueError("The Debian Zsh interpreter must be executable")
    return ["--ro-bind", str(ZSH_EXECUTABLE), str(ZSH_EXECUTABLE), *runtime_library_bindings(ZSH_LIBRARIES)]


def node_runtime_bindings():
    if not os.access(NODE_EXECUTABLE, os.X_OK):
        raise ValueError("The Debian Node.js interpreter must be executable")
    bindings = []
    # Debian builds Node with these built-ins stored in individual package files.
    for path in (NODE_EXECUTABLE, *NODE_BUILTINS):
        if path.resolve(strict=True) != path or not path.is_file() or not os.access(path, os.R_OK):
            raise ValueError(f"The Debian Node.js runtime requires a canonical regular file: {path}")
        trusted_file(path)
        bindings.extend(("--ro-bind", str(path), str(path)))
    return [*bindings, *runtime_library_bindings(NODE_LIBRARIES)]


def perl_runtime_bindings():
    if platform.machine() != "x86_64":
        raise ValueError("The base Debian Perl runtime requires amd64")
    for path in (PERL_EXECUTABLE, PERL_BASE):
        if path.resolve(strict=True) != path:
            raise ValueError("The Debian Perl runtime must use canonical paths")
        trusted_file(path)
    if not PERL_EXECUTABLE.is_file() or not os.access(PERL_EXECUTABLE, os.X_OK) or not PERL_BASE.is_dir():
        raise ValueError("The Debian Perl runtime requires an interpreter and base modules")

    def walk_error(error):
        raise error

    for folder, directories, files in os.walk(PERL_BASE, onerror=walk_error):
        for name in (*directories, *files):
            module = Path(folder) / name
            metadata = module.lstat()
            if (metadata.st_uid != 0 or metadata.st_mode & 0o022
                    or not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode))):
                raise ValueError(f"Expected a root-controlled Debian Perl base file: {module}")
    return ["--ro-bind", str(PERL_EXECUTABLE), str(PERL_EXECUTABLE),
            "--ro-bind", str(PERL_BASE), str(PERL_BASE), *runtime_library_bindings((PERL_LIBCRYPT,))]


def ruby_runtime_bindings():
    if not RUBY_EXECUTABLE.is_file() or not os.access(RUBY_EXECUTABLE, os.X_OK):
        raise ValueError("The Debian Ruby interpreter must be executable")
    bindings = []
    for path in (RUBY_EXECUTABLE, *RUBY_MODULES):
        if path.resolve(strict=True) != path:
            raise ValueError(f"The Debian Ruby runtime requires a canonical path: {path}")
        trusted_file(path)
        bindings.extend(("--ro-bind", str(path), str(path)))
    def walk_error(error):
        raise error

    for path in RUBY_MODULES:
        if not path.is_dir():
            raise ValueError(f"The Debian Ruby standard library is missing: {path}")
        for folder, directories, files in os.walk(path, onerror=walk_error):
            for name in (*directories, *files):
                member = Path(folder) / name
                metadata = member.lstat()
                symlink = stat.S_ISLNK(metadata.st_mode)
                if metadata.st_uid != 0 or (not symlink and metadata.st_mode & 0o022):
                    raise ValueError(f"Expected a root-controlled Debian Ruby library member: {member}")
                if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode) or symlink):
                    raise ValueError(f"Unexpected Ruby library member type: {member}")
    return [*bindings, *runtime_library_bindings(RUBY_LIBRARIES)]


def sealed_inline_entrypoint(entrypoint, fd, switch, name):
    # Pass the sealed source as one native interpreter argument, without changing stdin.
    bootstrap = (f'exec 3<{PROGRAM} || exit {LAUNCH_FAILED}; '
                 'LC_ALL=C; IFS= read -r -d "" source <&3 || :; exec 3<&-; '
                 f'test "${{#source}}" = "$1" || exit {LAUNCH_FAILED}; '
                 f'mode=$2; shift 2; exec {shlex.join(entrypoint)} '
                 '"$mode" "$source" -- "$@"')
    return ["/bin/bash", "--noprofile", "--norc", "-c", bootstrap, name, str(os.fstat(fd).st_size), switch]


def sandbox(snapshot, arguments, timeout, script, on_created, *, streams=None, documents=(), export=None, cancelled=None,
            libraries=(), display=None, x11=False, check_startup=None, shell_tools=False,
            appimage_tmp_size=DEFAULT_SANDBOX_TMP_SIZE):
    bindings = []
    python = script is not None and script[0] == "python3.13"
    perl = script is not None and script[0] == "perl"
    node = script is not None and script[0] == "node"
    ruby = script is not None and script[0] == "ruby"
    fish = script is not None and script[0] == "fish"
    php = script is not None and script[0] == "php"
    zsh = script is not None and script[0] == "zsh"
    java = script is not None and script[0] == "java"
    zsh_console = zsh and script[1] == ("console",)
    fish_console = fish and script[1] == ("console",)
    if python or zsh_console or fish_console:
        try:
            bindings = python_runtime_bindings()
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "python_runtime_unavailable", None
        libraries = dict.fromkeys((*PYTHON_LIBRARIES, *libraries))
    if node:
        try:
            bindings = node_runtime_bindings()
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "node_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in NODE_LIBRARIES)
    if perl:
        try:
            bindings = perl_runtime_bindings()
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "perl_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library != PERL_LIBCRYPT)
    if ruby:
        try:
            bindings = ruby_runtime_bindings()
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "ruby_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in RUBY_LIBRARIES)
    if php:
        try:
            bindings.extend(php_runtime_bindings())
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "php_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in PHP_LIBRARIES)
    if fish:
        try:
            bindings.extend(fish_runtime_bindings())
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "fish_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in FISH_LIBRARIES)
    if zsh:
        try:
            bindings.extend(zsh_runtime_bindings())
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "zsh_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in ZSH_LIBRARIES)
    if java:
        try:
            bindings.extend(java_runtime_bindings())
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "java_runtime_unavailable", None
        libraries = tuple(library for library in libraries if library not in JAVA_LIBRARIES)
    if libraries:
        try:
            bindings.extend(runtime_library_bindings(libraries))
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED, "runtime_library_unavailable", None
    snapshot.flush()
    snapshot.seek(0)
    fd = snapshot.fileno()
    if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & IMMUTABLE_SEALS != IMMUTABLE_SEALS:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, IMMUTABLE_SEALS)
    status_fd = os.memfd_create("openedr-sandbox-status", os.MFD_CLOEXEC | MEMFD_NOEXEC)
    with ExitStack() as session, os.fdopen(status_fd, "rb") as status, os.fdopen(
        os.memfd_create("openedr-sandbox-filter", os.MFD_CLOEXEC | MEMFD_NOEXEC), "w+b",
    ) as filter_file:
        try:
            write_filter(filter_file, local_sockets=x11 and display is not None)
        except ImportError:
            return LAUNCH_FAILED, "sandbox_filter_unavailable", None
        filter_fd = filter_file.fileno()
        runtime = GLIBC_AMD64 if platform.machine() == "x86_64" else ()
        shell_setup = []
        permissions = "0555"
        program = PROGRAM
        working_directory = "/tmp"
        project_files = None
        node_console = node and script[1] == ("console",)
        entrypoint = [program]
        tmp_size = DEFAULT_SANDBOX_TMP_SIZE
        if script is None and is_type_2_appimage(fd):
            tmp_size = appimage_tmp_size
            # The Type 2 runtime can unpack its own sealed image without FUSE
            # or /proc/self/exe. All extraction happens in the private tmpfs.
            shell_setup = ["--setenv", "APPIMAGE_EXTRACT_AND_RUN", "1",
                           "--setenv", "TARGET_APPIMAGE", program, "--setenv", "TMPDIR", "/tmp"]
        source_stdin = script is not None and script[1][:1] == ("stdin",)
        if python:
            permissions = "0444"
            entrypoint = [str(PYTHON_EXECUTABLE), "-I", "-S", "-B", "-u"]
            if script[1] == ("command",):
                bootstrap = f"exec(compile(open({PROGRAM!r}, 'rb').read().decode('utf-8'), '<string>', 'exec'))"
                entrypoint.extend(("-c", bootstrap))
            elif script[1][:1] == ("console",):
                bootstrap = f"exec(compile(open({PROGRAM!r}, 'rb').read(), '<openedr-console>', 'exec'))"
                entrypoint.extend(("-q", "-i", "-c", bootstrap, script[1][1]))
            elif script[1][:1] == ("module",):
                bootstrap = (f"import runpy, sys; sys.path.insert(0, {PROGRAM!r}); "
                             "runpy.run_module(sys.argv.pop(1), run_name='__main__', alter_sys=True)")
                entrypoint.extend(("-c", bootstrap, script[1][1]))
            elif script[1] == ("source-file",):
                bootstrap = (
                    "import sys as _sys\n"
                    "from importlib.machinery import SourceFileLoader as _SourceFileLoader\n"
                    f"__file__ = _sys.argv[0] = {PROGRAM!r}\n"
                    "__loader__ = _SourceFileLoader('__main__', __file__)\n"
                    "__package__ = __spec__ = __cached__ = None\n"
                    "del _sys, _SourceFileLoader\n"
                    "exec(compile(open(__file__, 'rb').read(), __file__, 'exec'))"
                )
                entrypoint.extend(("-c", bootstrap))
            elif source_stdin:
                if script[1][1]:
                    entrypoint.append(script[1][1])
            else:
                entrypoint.extend(("--", PROGRAM))
        elif perl:
            permissions = "0444"
            entrypoint = [str(PERL_EXECUTABLE), "-f"]
            if script[1][:1] == ("command",):
                runtime += BASH_AMD64
                entrypoint = sealed_inline_entrypoint(entrypoint, fd, "-" + script[1][1], "openedr-perl")
            elif source_stdin:
                if script[1][1]:
                    entrypoint.append(script[1][1])
            else:
                entrypoint.extend((*script[1], "--", PROGRAM))
        elif ruby:
            permissions = "0444"
            entrypoint = [str(RUBY_EXECUTABLE), "--disable=gems,rubyopt"]
            if script[1] == ("command",):
                runtime += BASH_AMD64
                entrypoint = sealed_inline_entrypoint(entrypoint, fd, "-e", "openedr-ruby")
            elif script[1][:1] == ("project",):
                _, entry, project_files = script[1]
                working_directory = PROJECT_DIRECTORY
                entrypoint.extend(("--", f"{PROJECT_DIRECTORY}/{entry}"))
            elif source_stdin:
                if script[1][1]:
                    entrypoint.append(script[1][1])
            else:
                if script[1] == ("console",):
                    entrypoint.append("-EUTF-8:UTF-8")
                entrypoint.extend(("--", PROGRAM))
        elif node:
            permissions = "0444"
            entrypoint = [str(NODE_EXECUTABLE), "--jitless", "--no-expose-wasm", "--no-addons",
                          "--no-global-search-paths"]
            if node_console:
                shell_setup = ["--setenv", "TERM", "xterm", "--setenv", "NODE_REPL_HISTORY", ""]
                entrypoint.append("--interactive")
            elif script[1][:1] == ("project",):
                _, entry, project_files = script[1]
                working_directory = PROJECT_DIRECTORY
                entrypoint.extend(("--", f"{PROJECT_DIRECTORY}/{entry}"))
            elif script[1][:1] == ("command",):
                runtime += BASH_AMD64
                flag = {"eval": "--eval", "print": "--print"}[script[1][1]]
                input_type = "--input-type=" + script[1][2]
                entrypoint = sealed_inline_entrypoint([*entrypoint, input_type], fd, flag, "openedr-node")
            elif source_stdin:
                entrypoint.append("--input-type=" + script[1][2])
                if script[1][1]:
                    entrypoint.append(script[1][1])
            else:
                if script[1] == ("esm-file",):
                    program = PROGRAM + ".mjs"
                entrypoint.extend(("--", program))
        elif java:
            permissions = "0444"
            program = PROGRAM + ".jar"
            shell_setup = ["--setenv", "LD_LIBRARY_PATH", str(JAVA_HOME / "lib")]
            entrypoint = [
                str(JAVA_EXECUTABLE), "-Xint", "-Xmx128m", "-XX:+UseSerialGC", "-XX:ActiveProcessorCount=1",
                "-XX:-UsePerfData", "-Djava.io.tmpdir=/tmp", "-Duser.home=/tmp", "-Djava.awt.headless=true",
                "-jar", program,
            ]
        elif php:
            permissions = "0444"
            entrypoint = [str(PHP_EXECUTABLE), "-n"]
            if script[1] == ("command",):
                runtime += BASH_AMD64
                entrypoint = sealed_inline_entrypoint(entrypoint, fd, "-r", "openedr-php")
            elif source_stdin:
                entrypoint.append("--")
            else:
                entrypoint.extend(("-f", PROGRAM, "--"))
        elif fish:
            permissions = "0444"
            entrypoint = [str(FISH_EXECUTABLE), "--no-config", "--private"]
            if fish_console:
                shell_setup = ["--setenv", "TERM", "dumb"]
                entrypoint = [str(PYTHON_EXECUTABLE), "-I", "-S", "-B", "-u", PROGRAM]
            elif script[1] == ("command",):
                runtime += BASH_AMD64
                entrypoint = sealed_inline_entrypoint(entrypoint, fd, "--command", "openedr-fish")
            elif not source_stdin:
                entrypoint.extend(("--", PROGRAM))
        elif zsh:
            permissions = "0444"
            if zsh_console:
                shell_setup = ["--setenv", "TERM", "dumb"]
                entrypoint = [str(PYTHON_EXECUTABLE), "-I", "-S", "-B", "-u", PROGRAM]
            elif script[1] == ("command",):
                runtime += BASH_AMD64
                bootstrap = (f'exec 3<{PROGRAM} || exit {LAUNCH_FAILED}; '
                             'IFS= read -r -d "" source <&3 || :; exec 3<&-; '
                             f'exec {ZSH_EXECUTABLE} -f -c -- "$source" "$@"')
                entrypoint = ["/bin/bash", "--noprofile", "--norc", "-c", bootstrap, "openedr-zsh"]
            elif source_stdin:
                runtime += BASH_AMD64
                bootstrap = f'name=$1; shift; exec -a "$name" {ZSH_EXECUTABLE} -f -s -- "$@"'
                entrypoint = ["/bin/bash", "--noprofile", "--norc", "-c", bootstrap, "openedr-zsh", script[1][1]]
            else:
                entrypoint = [str(ZSH_EXECUTABLE), "-f", *script[1], "--", PROGRAM]
        elif script is not None:
            shell, options = script
            permissions = "0444"
            runtime += (("/usr/bin/dash", "/bin/dash"),)
            if shell_tools:
                try:
                    bindings.extend(shell_tool_bindings())
                except (OSError, ValueError, RuntimeError):
                    return LAUNCH_FAILED, "shell_tools_unavailable", None
            shell_setup = ["--setenv", "PATH", "/bin:/usr/bin" if shell_tools else "/bin",
                           "--symlink", "dash", "/bin/sh"]
            startup = []
            command_source = options == ("command",)
            if shell == "bash" or command_source or source_stdin:
                runtime += BASH_AMD64
                startup = ["--noprofile", "--norc"]
            if command_source:
                # Read the sealed bytes inside the sandbox, preserving trailing newlines and stdin.
                bootstrap = (f'exec 3<{PROGRAM} || exit {LAUNCH_FAILED}; '
                             'IFS= read -r -d "" source <&3 || :; exec 3<&-; '
                             'shell=$1; shift; exec "$shell" -c -- "$source" "$@"')
                entrypoint = ["/bin/bash", *startup, "-c", bootstrap, "openedr-shell", f"/bin/{shell}"]
            elif source_stdin:
                bootstrap = 'shell=$1; name=$2; shift 2; exec -a "$name" "$shell" -s -- "$@"'
                entrypoint = ["/bin/bash", *startup, "-c", bootstrap, "openedr-shell", f"/bin/{shell}", options[1]]
            else:
                entrypoint = [f"/bin/{shell}", *startup, *options, "--", PROGRAM]
        for source, destination in runtime:
            path = Path(source)
            trusted_file(path)
            if not path.is_file():
                raise ValueError("The sandbox requires a regular runtime file")
            bindings.extend(("--ro-bind", source, destination))
        descriptors = (fd, status_fd, filter_fd)
        program_binding = ["--perms", permissions, "--ro-bind-data", str(fd), program]
        if project_files is not None:
            descriptors = (status_fd, filter_fd)
            parents = {parent for path in project_files for parent in PurePosixPath(path).parents}
            program_binding = [argument for parent in sorted(parents)
                               for argument in ("--dir", (PurePosixPath(PROJECT_DIRECTORY) / parent).as_posix())]
            for path, data in project_files.items():
                member_fd = os.memfd_create("openedr-project-member", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MEMFD_NOEXEC)
                member = session.enter_context(os.fdopen(member_fd, "w+b"))
                member.write(data)
                member.flush()
                member.seek(0)
                fcntl.fcntl(member_fd, fcntl.F_ADD_SEALS, IMMUTABLE_SEALS)
                descriptors += (member_fd,)
                program_binding.extend(("--perms", "0444", "--ro-bind-data", str(member_fd), f"{PROJECT_DIRECTORY}/{path}"))
        elif node_console:
            descriptors = (status_fd, filter_fd)
            program_binding = []
        elif source_stdin:
            outputs = streams[1:] if streams is not None else (subprocess.DEVNULL,)
            streams = (fd, *outputs)
            descriptors = (status_fd, filter_fd)
            program_binding = []
        for document, destination in zip(documents, (DOCUMENT, REFERENCE_DOCUMENT)):
            bindings.extend(("--perms", "0444", "--ro-bind-data", str(document), destination))
            descriptors += (document,)
            arguments = (*arguments, destination)
        export_binding = []
        if export is not None:
            export_binding = ["--bind", export, EXPORT_DIRECTORY]
            arguments = (*arguments, EXPORT)
        if display is not None and x11:
            # The new network namespace hides host abstract sockets. This mount
            # is the only socket path from outside the sandbox.
            try:
                socket_path, authority, cancelled = session.enter_context(connect_x11(display, cancelled))
            except (OSError, ValueError):
                return LAUNCH_FAILED, "graphical_display_unavailable", None
            bindings.extend(("--ro-bind", socket_path, "/tmp/.X11-unix/X0", "--setenv", "DISPLAY", ":0",
                             "--ro-bind", authority, "/tmp/.Xauthority", "--setenv", "XAUTHORITY", "/tmp/.Xauthority"))
        elif display is not None:
            # Bubblewrap preserves standard input across exec. The application gets
            # only this connected Wayland stream, with no display or session mounts.
            try:
                descriptor, cancelled = session.enter_context(connect_display(display, cancelled))
            except (OSError, ValueError):
                return LAUNCH_FAILED, "graphical_display_unavailable", None
            streams = (descriptor, subprocess.DEVNULL)
            bindings.extend(("--setenv", "WAYLAND_SOCKET", "0", "--perms", "0700", "--dir", "/tmp/runtime",
                             "--setenv", "XDG_RUNTIME_DIR", "/tmp/runtime"))
        # Bubblewrap releases --block-fd on either data or EOF. A datagram
        # socket does not produce EOF if the broker dies before granting startup.
        release, gate = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        session.enter_context(release)
        session.enter_context(gate)
        gate_fd = gate.fileno()
        command = [
            BUBBLEWRAP, "--unshare-user", "--disable-userns", "--unshare-pid", "--unshare-net",
            "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--new-session", "--die-with-parent",
            "--cap-drop", "ALL", "--clearenv", "--setenv", "HOME", "/tmp", "--chdir", working_directory,
            "--size", str(tmp_size), "--perms", "01777", "--tmpfs", "/tmp", "--dev", "/dev",
            *export_binding, *program_binding, *bindings, *shell_setup,
            "--remount-ro", "/", "--seccomp", str(filter_fd), "--json-status-fd", str(status_fd),
            "--block-fd", str(gate_fd),
            "--", *entrypoint, *arguments,
        ]
        try:
            code = run_backend(command, (*descriptors, gate_fd), status_fd, timeout, on_created,
                               streams=streams, cancelled=cancelled, startup_gate=release, check_startup=check_startup)
        except ClientDisconnected:
            return LAUNCH_FAILED, "client_disconnected", None
        except DisplayDisconnected:
            return LAUNCH_FAILED, "graphical_display_disconnected", None
        except subprocess.TimeoutExpired:
            return LAUNCH_FAILED, "sandbox_timeout", None
        except AuditUnavailable:
            return LAUNCH_FAILED, "audit_unavailable", None
        except LaunchAuthorizationRejected as error:
            return LAUNCH_FAILED, str(error), None
        except OSError:
            return LAUNCH_FAILED, "sandbox_backend_unavailable", None
        pid = namespace_status(status, code)
        if pid is None:
            return LAUNCH_FAILED, "sandbox_failed", None
        return code, "isolated", pid


def trusted_location(path, metadata):
    try:
        trusted_file(path)
        current = path.stat()
    except (OSError, ValueError):
        return False
    return (
        metadata.st_uid == 0 and not metadata.st_mode & 0o022
        and (metadata.st_dev, metadata.st_ino) == (current.st_dev, current.st_ino)
        and file_version(metadata) == file_version(current)
    )


def has_volume_approval(fd, digest):
    try:
        approval = os.getxattr(fd, IMA_ATTRIBUTE)
    except OSError:
        return False
    return approval == IMA_SHA256_PREFIX + bytes.fromhex(digest)


def write_record(event, *, sink=None):
    observed = {
        **event,
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
    }
    if observed.get("openedr_event") == DECISION_EVENT:
        observed["openedr_kernel_monotonic_ns"] = time.monotonic_ns()
    record = json.dumps(observed, separators=(",", ":")) + "\n"
    if sink is None:
        sys.stderr.write(record)
        sys.stderr.flush()
    else:
        sink(record.encode("utf8"))
    return observed


def emit(event, decision, reason, *, sink=None, **details):
    write_record({
        **event,
        "openedr_containment_decision": decision,
        "openedr_containment_reason": reason,
        **details,
    }, sink=sink)


def read_launch_catalog(path, *, target=None, standalone=False):
    try:
        catalog = Path(path)
        if target is None and catalog != SIGNED_CATALOG:
            catalog = catalog.resolve(strict=True)
        shared = catalog == SIGNED_CATALOG
        if shared and target is None:
            target = shared_catalog_target()
        trusted_file(catalog)
        digest, verdicts = read_catalog(catalog, target=target, allow_unscoped_policy=not (standalone or shared))
        if digest is not None and shared and target is not None:
            if read_catalog_payload(SIGNED_CATALOG_EXPECTED) != (digest + "\n").encode("ascii"):
                return None, {}
        return digest, verdicts
    except (OSError, RuntimeError, ValueError):
        return None, {}


def load_launch_catalog(path, event, report, *, target=None, standalone=False):
    catalog_id, verdicts = read_launch_catalog(path, target=target, standalone=standalone)
    if catalog_id is None:
        report(event, "blocked", "catalog_unavailable")
        return None
    event["openedr_executable_catalog_sha256"] = catalog_id
    try:
        local_id, blocked = read_local_blocks()
    except (OSError, ValueError):
        report(event, "blocked", "local_blocks_unavailable")
        return None
    if local_id is not None:
        event["openedr_executable_local_blocks_sha256"] = local_id
    return verdicts | dict.fromkeys(blocked, "untrusted")


def verify_startup_catalog(path, expected, *, local_expected=None, target=None, standalone=False):
    current, _ = read_launch_catalog(path, target=target, standalone=standalone)
    if current is None:
        raise LaunchAuthorizationRejected("catalog_unavailable")
    if current != expected:
        raise LaunchAuthorizationRejected("catalog_changed")
    try:
        local_id, _ = read_local_blocks()
    except (OSError, ValueError) as error:
        raise LaunchAuthorizationRejected("local_blocks_unavailable") from error
    if local_id != local_expected:
        raise LaunchAuthorizationRejected("local_blocks_changed")


def check_verdict(event, verdicts, report, *, path=None):
    digest = event.get("openedr_executable_sha256")
    kind = event.get("openedr_executable_format")
    if digest is None or kind not in ("elf", "script"):
        report(event, "blocked", "unsupported_program")
        return False
    if path is not None and kind == "elf" and not os.access(path, os.X_OK):
        report(event, "blocked", "file_not_executable")
        return False
    verdict = verdicts.get(digest, "unknown")
    event["openedr_executable_verdict"] = verdict
    if verdict == "untrusted":
        report(event, "blocked", "catalog_denied")
        return False
    return True


def contain_snapshot(snapshot, options, event, report, *, delegated, streams=None, documents=(), export=None,
                     cancelled=None, libraries=(), display=None, member_digests=(), python_source_only=False):
    x11 = getattr(options, "x11", False)
    if x11 and (display is None or event["openedr_executable_format"] != "elf"):
        report(event, "blocked", "unsupported_x11_application")
        return LAUNCH_FAILED
    script = None
    if event["openedr_executable_format"] == "script":
        if platform.machine() == "x86_64":
            operand = getattr(options, "script_operand", None)
            if operand is None:
                script = script_runtime(snapshot)
            else:
                script_input = getattr(options, "script_input", ())
                script = (operand, script_input)
                if (operand in ("perl", "ruby", "zsh", "fish", "php") and script_input[:1] != ("command",)
                        and os.pread(snapshot.fileno(), 5, 0).startswith((b"#!", b"\xef\xbb\xbf#!"))):
                    # Check the declared interpreter against the selected runtime.
                    recorded = script_runtime(snapshot)
                    if recorded is None or recorded[0] != operand:
                        script = None
                    elif not script_input and operand != "zsh":
                        script = recorded
        if script is None:
            report(event, "blocked", "unsupported_interpreter")
            return LAUNCH_FAILED
        event["openedr_containment_interpreter"] = script[0]
        if script[0] == "python3.13" and not options.allow_python:
            report(event, "blocked", "interpreter_not_allowed")
            return LAUNCH_FAILED
        if script[0] == "python3.13" and python_source_only and script[1] in ((), ("-u",)):
            # Keep Python's automatic archive loader exclusive to inputs the broker verified as archives.
            script = ("python3.13", ("source-file",))
        if script[0] == "node" and not getattr(options, "allow_node", False):
            report(event, "blocked", "interpreter_not_allowed")
            return LAUNCH_FAILED
        if script[0] in ("perl", "ruby", "zsh", "java", "fish", "php") and not getattr(options, f"allow_{script[0]}", False):
            report(event, "blocked", "interpreter_not_allowed")
            return LAUNCH_FAILED
    shell_tools = script is not None and script[0] in ("dash", "bash") and getattr(options, "allow_shell_tools", False)
    if shell_tools:
        event["openedr_containment_shell_tools"] = True
    creation = {}
    live_anchor = None

    def on_created(identity):
        nonlocal live_anchor
        creation.update(identity)
        record = {**event, **identity, "openedr_event": CREATE_EVENT, "openedr_event_id": uuid.uuid4().hex}
        try:
            acknowledged = write_record(record, sink=getattr(options, "audit_sink", None))
        except OSError as error:
            raise AuditUnavailable from error
        if delegated:
            live_anchor = public_fields(acknowledged, LIVE_ANCHOR_FIELDS)
        announce_ready = getattr(options, "announce_ready", None)
        if announce_ready is not None:
            announce_ready()

    with ExitStack() as resources:
        if hasattr(options, "console_streams"):
            streams = resources.enter_context(options.console_streams())
        control = None
        launch_id = event.get("openedr_containment_launch_id")
        if delegated and launch_id and "openedr_requester_uid" in event:
            def describe():
                return {
                    "launch_id": launch_id,
                    "requester_uid": event["openedr_requester_uid"],
                    "application": event["openedr_containment_application"],
                    "sha256": event["openedr_executable_sha256"],
                    "verdict": event["openedr_executable_verdict"],
                    "interpreter": event.get("openedr_containment_interpreter"),
                    "python_module": event.get("openedr_python_module"),
                    "sandbox_pid": creation.get("openedr_containment_pid"),
                }

            digests = sorted({event["openedr_executable_sha256"], *member_digests})
            control = resources.enter_context(stop_control(launch_id, describe, lambda: live_anchor, digests))
            if control is None:
                report(event, "blocked", "control_unavailable")
                return LAUNCH_FAILED

        def check_cancelled():
            if control is not None:
                control.check()
            return cancelled is not None and cancelled()

        def check_startup():
            verify_startup_catalog(options.catalog, event["openedr_executable_catalog_sha256"],
                                   local_expected=event.get("openedr_executable_local_blocks_sha256"),
                                   target=getattr(options, "catalog_target", None), standalone=not delegated)
            check_launch_policy = getattr(options, "check_launch_policy", None)
            if check_launch_policy is not None:
                check_launch_policy()

        try:
            exit_code, outcome, pid = sandbox(snapshot, options.arguments, options.timeout, script, on_created,
                                              streams=streams, documents=documents, export=export,
                                              cancelled=check_cancelled if control is not None else cancelled,
                                              libraries=libraries, display=display, x11=x11,
                                              check_startup=check_startup, shell_tools=shell_tools,
                                              appimage_tmp_size=getattr(options, "appimage_tmp_size",
                                                                        DEFAULT_SANDBOX_TMP_SIZE))
        except OperatorStopped:
            report(event, "blocked", "operator_stopped", **creation, openedr_containment_exit_code=LAUNCH_FAILED)
            control.acknowledge()
            return LAUNCH_FAILED
    details = {**creation, "openedr_containment_exit_code": exit_code}
    if pid is not None:
        details["openedr_containment_pid"] = pid
        if event["openedr_executable_verdict"] == "unknown":
            reason = "catalog_unknown"
        elif getattr(options, "contain_only", False):
            reason = "containment_required"
        elif delegated:
            reason = "delegated_launch"
        else:
            reason = "script_requires_isolation" if script is not None else "unmanaged_location"
        report(event, "isolated", reason, **details)
    else:
        report(event, "blocked", outcome, **details)
    return exit_code


def launch_download(snapshot, options, event, *, reporter, streams=None, documents=(), export=None, cancelled=None,
                    libraries=(), display=None):
    fd = snapshot.fileno()
    if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & IMMUTABLE_SEALS != IMMUTABLE_SEALS:
        reporter(event, "blocked", "invalid_download")
        return LAUNCH_FAILED
    verdicts = load_launch_catalog(options.catalog, event, reporter, target=getattr(options, "catalog_target", None))
    if verdicts is None:
        return LAUNCH_FAILED
    evidence = inspect_descriptor(fd, appimage_limit=getattr(options, "appimage_limit", MAX_EXECUTABLE_SIZE))
    for field in ("openedr_executable_path", "openedr_executable_device", "openedr_executable_inode"):
        evidence.pop(field, None)
    event.update(evidence)
    script_input = getattr(options, "script_input", ())
    operand = getattr(options, "script_operand", None)
    archive_start = None
    if not script_input and (operand == "python3.13"
                             or operand is None and evidence.get("openedr_executable_format") == "script"):
        archive_start = python_zipapp_start(snapshot, explicit=operand is not None)
    if operand is not None:
        module_archive = script_input[:1] in {("module",), ("project",)}
        prefix = os.pread(fd, 80, 0)
        if operand == "java":
            valid_program = prefix.startswith(b"PK\x03\x04")
        else:
            valid_program = (module_archive or archive_start is not None
                             or (evidence.get("openedr_executable_format") != "elf" and b"\0" not in prefix))
        if not valid_program:
            reporter(event, "blocked", "unsupported_program")
            return LAUNCH_FAILED
        event["openedr_executable_format"] = "script"
    if not check_verdict(event, verdicts, reporter):
        return LAUNCH_FAILED
    member_digests = set()
    if script_input[:1] == ("module",) or archive_start is not None:
        policy_field = "openedr_python_module"
        try:
            if archive_start is None:
                members = verify_workspace_module(snapshot, script_input[1])
            else:
                policy_field = "openedr_python_archive"
                members = verify_zipapp(snapshot, archive_start)
        except (OSError, ValueError):
            reporter(event, "blocked", "invalid_download")
            return LAUNCH_FAILED
        for path, digest in members.items():
            member_digests.add(digest)
            if verdicts.get(digest) == "untrusted":
                event["openedr_executable_verdict"] = "untrusted"
                reporter(event, "blocked", "catalog_denied", **{
                    f"{policy_field}_denied_member": path, f"{policy_field}_denied_sha256": digest,
                })
                return LAUNCH_FAILED
    if script_input[:1] == ("project",):
        runtime = options.script_operand
        entry_source = script_input[2][script_input[1]]
        if runtime == "ruby":
            has_shebang = entry_source.startswith((b"#!", b"\xef\xbb\xbf#!"))
            if (b"\0" in entry_source or entry_source.startswith(b"\x7fELF")
                    or has_shebang and script_runtime(io.BytesIO(entry_source)) != ("ruby", ())):
                reporter(event, "blocked", "unsupported_program")
                return LAUNCH_FAILED
        for path, data in script_input[2].items():
            digest = hashlib.sha256(data).hexdigest()
            member_digests.add(digest)
            if verdicts.get(digest) == "untrusted":
                event["openedr_executable_verdict"] = "untrusted"
                reporter(event, "blocked", "catalog_denied", **{
                    f"openedr_{runtime}_project_denied_member": path,
                    f"openedr_{runtime}_project_denied_sha256": digest,
                })
                return LAUNCH_FAILED
    return contain_snapshot(snapshot, options, event, reporter, delegated=True, streams=streams, documents=documents,
                            export=export, cancelled=cancelled, libraries=libraries, display=display,
                            member_digests=member_digests, python_source_only=archive_start is None)


def launch(options, event, *, delegated=False, reporter=None, streams=None, documents=(), export=None, cancelled=None,
           libraries=(), display=None):
    report = reporter or emit
    volume_device = None
    contain_only = getattr(options, "contain_only", False)
    staged = delegated or contain_only
    if staged and options.execution_volume is None:
        report(event, "blocked", "execution_volume_unavailable")
        return LAUNCH_FAILED
    if options.execution_volume is not None:
        mount, expected = options.execution_volume
        event["openedr_executable_volume_uuid"] = expected
        try:
            root, device, identity = select_filesystem(mount, require_filesystem_root=contain_only)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            report(event, "blocked", "execution_volume_unavailable")
            return LAUNCH_FAILED
        if str(identity) != expected:
            report(event, "blocked", "execution_volume_mismatch")
            return LAUNCH_FAILED
        volume_device = device
    verdicts = load_launch_catalog(options.catalog, event, report, target=getattr(options, "catalog_target", None),
                                  standalone=not delegated)
    if verdicts is None:
        return LAUNCH_FAILED
    expected_catalog = getattr(options, "expected_native_catalog", None)
    if expected_catalog is not None and event["openedr_executable_catalog_sha256"] != expected_catalog:
        report(event, "blocked", "catalog_changed")
        return LAUNCH_FAILED
    path = Path(options.program).resolve(strict=True)
    if volume_device is not None and not path.is_relative_to(root):
        report(event, "blocked", "execution_volume_mismatch")
        return LAUNCH_FAILED
    if staged and (path != options.program or not path.is_file() or not trusted_location(path, path.stat())):
        report(event, "blocked", "unmanaged_location")
        return LAUNCH_FAILED
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        fd = source.fileno()
        metadata = os.fstat(fd)
        if volume_device is not None and metadata.st_dev != volume_device:
            report(event, "blocked", "execution_volume_mismatch")
            return LAUNCH_FAILED
        if staged and not trusted_location(path, metadata):
            report(event, "blocked", "unmanaged_location")
            return LAUNCH_FAILED
        noexec = bool(os.fstatvfs(fd).f_flag & os.ST_NOEXEC)
        # access(X_OK) also tests the mount. On a noexec volume the root
        # owner's execute bit identifies a staged file eligible for copying.
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID)
                or (noexec and not (contain_only and metadata.st_mode & stat.S_IXUSR))):
            report(event, "blocked", "file_not_executable")
            return LAUNCH_FAILED
        copy_fd = os.memfd_create("openedr-program", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MEMFD_NOEXEC)
        with os.fdopen(copy_fd, "w+b") as snapshot:
            event.update(inspect_descriptor(fd, snapshot=snapshot))
            expected_digest = getattr(options, "expected_native_digest", None)
            if expected_digest is not None and event.get("openedr_executable_sha256") != expected_digest:
                report(event, "blocked", "native_file_changed")
                return LAUNCH_FAILED
            if not check_verdict(event, verdicts, report, path=None if noexec else path):
                return LAUNCH_FAILED
            if getattr(options, "require_trusted", False) and event["openedr_executable_verdict"] != "trusted":
                report(event, "blocked", "viewer_not_approved")
                return LAUNCH_FAILED
            if (not staged and not documents and export is None and display is None
                    and event["openedr_executable_format"] == "elf"
                    and event["openedr_executable_verdict"] == "trusted"
                    and trusted_location(path, metadata)
                    and file_version(metadata) == file_version(os.fstat(fd))):
                if volume_device is not None and not has_volume_approval(fd, event["openedr_executable_sha256"]):
                    report(event, "blocked", "ima_approval_missing")
                    return LAUNCH_FAILED
                report(event, "approved", "catalog_trusted")
                try:
                    verify_startup_catalog(options.catalog, event["openedr_executable_catalog_sha256"],
                                           local_expected=event.get("openedr_executable_local_blocks_sha256"),
                                           target=getattr(options, "catalog_target", None), standalone=True)
                    if expected_digest is not None:
                        from .launch_broker import read_policy

                        if Path("/proc/self/attr/current").read_text().strip() != f"{WORKSPACE_STANDALONE} (enforce)":
                            raise LaunchAuthorizationRejected("native_profile_unavailable")
                        _, _, catalog, _, downloads = read_policy()
                        uid = os.getuid()
                        installed = downloads.get("desktop_native", {}).get(str(uid), {}).get(expected_digest)
                        if (installed != str(path) or catalog != str(options.catalog)
                                or uid in downloads.get("pending_uids", ())):
                            raise LaunchAuthorizationRejected("launch_policy_changed")
                    if not trusted_location(path, metadata) or file_version(os.fstat(fd)) != file_version(metadata):
                        raise LaunchAuthorizationRejected("native_file_changed")
                except LaunchAuthorizationRejected as error:
                    report({**event, "openedr_event_id": uuid.uuid4().hex}, "blocked", str(error))
                    return LAUNCH_FAILED
                environment = os.environ
                if expected_digest is not None:
                    account = pwd.getpwuid(os.getuid())
                    environment = {key: os.environ[key] for key in (
                        "LANG", "LC_ALL", "LC_CTYPE", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
                    ) if key in os.environ}
                    environment.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name,
                                       PATH="/usr/bin:/bin", XDG_RUNTIME_DIR=f"/run/user/{account.pw_uid}",
                                       XDG_SESSION_TYPE="wayland")
                try:
                    os.execve(fd, [str(path), *options.arguments], environment)
                except OSError:
                    report({**event, "openedr_event_id": uuid.uuid4().hex}, "blocked", "native_exec_failed")
                    return LAUNCH_FAILED
            if getattr(options, "require_native", False):
                report(event, "blocked", "native_approval_required")
                return LAUNCH_FAILED
            return contain_snapshot(snapshot, options, event, report, delegated=delegated, streams=streams,
                                    documents=documents, export=export, cancelled=cancelled, libraries=libraries,
                                    display=display)


def launch_event(program=None):
    launch_id = uuid.uuid4().hex
    event = {
        "openedr_source": "all-os-openedr",
        "openedr_schema": 1,
        "openedr_event": "executable.launch_decision",
        "openedr_event_id": launch_id,
        "openedr_containment_launch_id": launch_id,
        "openedr_host": socket.gethostname(),
        "openedr_boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "openedr_pid": os.getpid(),
        "openedr_uid": os.getuid(),
    }
    if program is not None:
        event["openedr_executable_path"] = visible_text(os.fsencode(program))
    return event


def prevent_privilege_gain():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    if prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", required=True, help="administrator-owned SHA-256 verdict catalog")
    parser.add_argument("--execution-volume", nargs=2, metavar=("MOUNT", "UUID"),
                        help="bind launches to a dedicated ext4 execution volume and require IMA approval for native execution")
    launch_mode = parser.add_mutually_exclusive_group()
    launch_mode.add_argument("--contain-only", action="store_true",
                             help="require containment for a staged program, including on a noexec execution volume")
    launch_mode.add_argument("--require-native", action="store_true",
                             help="require native approval for an administrator-controlled ELF")
    parser.add_argument("--expected-native-digest", help=argparse.SUPPRESS)
    parser.add_argument("--expected-native-catalog", help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=int, metavar="SECONDS", default=30)
    parser.add_argument("--allow-python", action="store_true", help="allow contained Debian Python 3.13 scripts")
    parser.add_argument("--allow-node", action="store_true", help="allow contained Debian Node.js scripts")
    parser.add_argument("--allow-ruby", action="store_true", help="allow contained Debian Ruby scripts")
    parser.add_argument("--allow-php", action="store_true", help="allow contained Debian PHP CLI scripts")
    parser.add_argument("--allow-fish", action="store_true", help="allow contained Debian Fish scripts")
    parser.add_argument("--allow-zsh", action="store_true", help="allow contained Debian Zsh scripts")
    parser.add_argument("--allow-perl", action="store_true", help="allow contained Debian base Perl scripts")
    parser.add_argument("--allow-shell-tools", action="store_true", help="allow cat, sort, and wc inside contained shell scripts")
    parser.add_argument("program", type=Path)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        parser.error("Run under a dedicated unprivileged account")
    if not options.program.is_absolute() or not Path(options.catalog).is_absolute():
        parser.error("Use absolute paths for the program and catalog")
    if options.expected_native_digest is not None or options.expected_native_catalog is not None:
        if not (options.require_native and SHA256.fullmatch(options.expected_native_digest or "")
                and SHA256.fullmatch(options.expected_native_catalog or "")):
            parser.error("A desktop approval requires paired SHA-256 identities and native-only mode")
    if options.contain_only and options.execution_volume is None:
        parser.error("--contain-only requires --execution-volume")
    if options.execution_volume is not None:
        mount, identity = options.execution_volume
        if not Path(mount).is_absolute():
            parser.error("Use an absolute mount path for the execution volume")
        try:
            options.execution_volume = mount, str(uuid.UUID(identity))
        except ValueError:
            parser.error("Supply the execution volume's filesystem UUID")
    if not 1 <= options.timeout <= 300:
        parser.error("Use a timeout between 1 and 300 seconds")
    event = launch_event(options.program)
    try:
        prevent_privilege_gain()
    except (AttributeError, OSError):
        emit(event, "blocked", "no_new_privileges_unavailable")
        return LAUNCH_FAILED
    try:
        return launch(options, event)
    except (OSError, RuntimeError, ValueError):
        emit(event, "blocked", "launch_failed")
        return LAUNCH_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
