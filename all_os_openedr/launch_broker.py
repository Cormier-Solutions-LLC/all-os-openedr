"""Allow a local user to request an administrator-enrolled sandbox launch."""

import argparse
import array
import codecs
import ctypes
import errno
import fcntl
import grp
import hashlib
import json
import os
import pwd
import queue
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import syslog
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from types import SimpleNamespace

from .apparmor_policy import trusted_file
from .containment_control import stop_control
from .containment_records import EXPORT_DENIED_EVENT
from .console_terminal import (
    TERMINAL_READY, TerminalInterrupted, open_caller_terminal, private_terminal, relay_terminal, terminal_dimensions,
    socket_terminal, valid_dimensions,
)
from .containment import (
    AuditUnavailable, EXPORT_NAME, IMMUTABLE_SEALS, LAUNCH_FAILED, MEMFD_NOEXEC, PYTHON_EXECUTABLE, emit, launch,
    LaunchAuthorizationRejected, launch_download, launch_event,
    read_launch_catalog, sandbox, script_runtime, trusted_location, valid_runtime_libraries, verify_startup_catalog, write_record,
    FISH_CONSOLE_SOURCE, RUBY_CONSOLE_SOURCE, ZSH_CONSOLE_SOURCE,
)
from .download_intake import (
    check_call, clear_ambient, file_identity, intake_mount_flags, intake_snapshot, intake_source, open_beneath, open_terminal_selection,
    relative_intake_path,
)
from .executable import (
    DEFAULT_SANDBOX_TMP_SIZE, MAX_APPIMAGE_SIZE, MAX_APPIMAGE_TMP_SIZE, MAX_EXECUTABLE_SIZE, MIB,
    AppImageSizeLimit, POLICY_TARGET, SHA256, check_executable_size, file_version, inspect_descriptor, is_type_2_appimage,
    read_local_blocks,
)
from .file_provenance import fd_field, visible_text
from .ima_policy import select_filesystem
from .ima_probe import check_ima
from .launch_records import peer_uid, submit
from .nested_display import connect_host_display, validate_host_display
from .node_project import PROJECT_FORMATS, PROJECT_LIMIT, capture_project, read_project
from .python_module import MODULE_LIMIT, valid_module_name, workspace_module_archive
from .sandbox_audit import start_audit_session


SOCKET_PATH = "/run/all-os-openedr-launch.sock"
INTAKE_SOCKET_PATH = "/run/all-os-openedr-intake.sock"
POLICY_PATH = Path("/etc/all-os-openedr-launch.json")
INTAKE_CATALOG_PATH = Path("/etc/all-os-openedr-intake-verdicts.json")
TERMINAL_SCOPE_PATH = Path("/etc/all-os-openedr-terminal-uids.json")
MANAGED_BASH = "/usr/bin/all-os-openedr-bash"
MANAGED_BASH_PATHS = (MANAGED_BASH, "/bin/all-os-openedr-bash")
EXPORT_DIRECTORY = "/run/all-os-openedr-export"
APPLICATION = re.compile(r"[a-z][a-z0-9-]{0,63}")
FILE_IDENTITY = re.compile(r"[0-9a-f]{64}")
MAX_MESSAGE = 4096
MAX_POLICY = 65536
MAX_ARGUMENTS = 16
MAX_ARGUMENT_BYTES = 256
MAX_WORKSPACES = 16
LAUNCH_TIMEOUT = 30
COMMAND_SOURCE_LIMIT = 128 * 1024 - 1  # One Linux argument also includes its terminating NUL.
SHELL_COMMANDS = {"--run-bash-command": "bash", "--run-dash-command": "dash", "--run-zsh-command": "zsh",
                  "--run-fish-command": "fish", "--run-php-command": "php"}
SHELL_STDIN = {"--run-bash-stdin": "bash", "--run-dash-stdin": "dash", "--run-zsh-stdin": "zsh",
               "--run-fish-stdin": "fish", "--run-php-stdin": "php"}
STDIN_SOURCE_LIMIT = 1024 * 1024
STDIN_SOURCE_TIMEOUT = 10
CONSOLE_TIMEOUT = 120
PYTHON_CONSOLE_SOURCE = (
    b"import sys\n"
    b"from _sitebuiltins import Quitter\n"
    b"sys.argv[:2] = [sys.argv[1]]\n"
    b"quit, exit = Quitter('quit', 'Ctrl-D'), Quitter('exit', 'Ctrl-D')\n"
    b"sys.ps1 = '[OpenEDR] >>> '\n"
)
NODE_CONSOLE_SOURCE = b"OpenEDR Node.js interactive console v1\n"
MAX_GRAPHICAL_SESSION = 600
OUTPUT_LIMIT = 256 * 1024
DOCUMENT_LIMIT = 8 * 1024 * 1024
DOCUMENT_LENGTH = struct.Struct("!I")
DOWNLOAD_TIMEOUT = 15
INTAKE_NOT_ENROLLED = 3
ORDINARY_GRAPHICAL_DOWNLOAD = 4
ORDINARY_DESKTOP_SCRIPT = 5
DESKTOP_DESCRIPTOR_REFUSED = 6
TERMINAL_UNENROLLED = 7
ORDINARY_BASH_OPERAND = 8
DESKTOP_TEXT_DOCUMENT = 9
DESKTOP_GRAPHICAL_DOCUMENT = 10
PROTECTED_INTAKE_SCRIPT = 11
TERMINAL_NATIVE_ROUTES = {INTAKE_NOT_ENROLLED, TERMINAL_UNENROLLED}
TERMINAL_DOWNLOAD_ROUTES = {0: "--intake-only", ORDINARY_GRAPHICAL_DOWNLOAD: "--ordinary-download",
                            ORDINARY_DESKTOP_SCRIPT: "--ordinary-script", ORDINARY_BASH_OPERAND: "--ordinary-script"}
TERMINAL_FILE_ROUTES = {*TERMINAL_DOWNLOAD_ROUTES, *TERMINAL_NATIVE_ROUTES}
PEER = struct.Struct("=iII")
IO_READY = {"ready_for_io": True}
VIEWER_READY = b"R"
IO_OPTIONS = ("interactive", "document", "export", "graphical")
DOWNLOAD_FILE_OPTIONS = ("document", "export")
INTAKE_DOCUMENT_FORMATS = {".txt": "text", ".pdf": "pdf"}
ORDINARY_ROUTES = {"elf": ORDINARY_GRAPHICAL_DOWNLOAD, "script": ORDINARY_DESKTOP_SCRIPT}
HEALTH_CANARY = b"""import errno
import os
import socket
import sys


def require_denied(operation, close, failure):
    try:
        resource = operation()
    except OSError as error:
        if error.errno == errno.EPERM:
            return
    else:
        close(resource)
    raise SystemExit(failure)


try:
    if any(os.path.lexists(path) for path in ("/etc/passwd", sys.argv[1])):
        raise SystemExit(40)
    if not all(os.statvfs(path).f_flag & os.ST_RDONLY for path in ("/", sys.argv[0])):
        raise SystemExit(40)
except OSError:
    raise SystemExit(40)
with open("/tmp/openedr-health", "x+", encoding="ascii") as scratch:
    scratch.write("probe")
    scratch.seek(0)
    if scratch.read() != "probe":
        raise SystemExit(3)

for family in (socket.AF_INET, socket.AF_INET6):
    require_denied(lambda: socket.socket(family), lambda handle: handle.close(), 38)
require_denied(lambda: os.pidfd_open(os.getpid()), os.close, 39)
raise SystemExit(37)
"""
HEALTH_CANARY_OUTCOMES = {
    37: "ready", 38: "network_isolation_failed", 39: "process_isolation_failed", 40: "filesystem_isolation_failed",
}
HEALTH_RESULTS = frozenset({
    *HEALTH_CANARY_OUTCOMES.values(), "policy_invalid", "catalog_invalid", "execution_volume_unavailable",
    "execution_volume_mismatch",
    "sandbox_backend_unavailable", "sandbox_filter_unavailable", "sandbox_timeout", "sandbox_failed",
    "runtime_unavailable", "canary_failed", "audit_unavailable", "local_blocks_unavailable", "control_unavailable",
    "not_configured", "intake_unavailable", "intake_executable",
})


def receive_message(connection, timeout, *, prefix=b""):
    deadline = time.monotonic() + timeout
    data = bytearray(prefix)
    while len(data) <= MAX_MESSAGE:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Launch message expired")
        connection.settimeout(remaining)
        chunk = connection.recv(MAX_MESSAGE + 1 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            if len(data) > MAX_MESSAGE or data.count(b"\n") != 1 or data[-1] != 10:
                break
            return json.loads(data.decode("utf-8"))
    raise ValueError("Invalid launch message")


def send_message(connection, message):
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(payload) > MAX_MESSAGE:
        raise ValueError("Launch message is too large")
    connection.settimeout(3)
    connection.sendall(payload)


def read_local_file(path, limit):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Expected a regular file within the size limit")
        data = stream.read(limit + 1)
    if data is None or len(data) > limit:
        raise ValueError("File could not be read within the size limit")
    return data


def receive_chunks(connection, size, deadline):
    while size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("File transfer expired")
        connection.settimeout(remaining)
        chunk = connection.recv(min(size, 65536))
        if not chunk:
            raise ValueError("Incomplete file transfer")
        size -= len(chunk)
        yield chunk


@contextmanager
def sealed_snapshot(name, chunks):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MEMFD_NOEXEC)
    with os.fdopen(fd, "w+b") as snapshot:
        for chunk in chunks:
            snapshot.write(chunk)
        snapshot.flush()
        snapshot.seek(0)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, IMMUTABLE_SEALS)
        yield snapshot


def receive_snapshot(connection, *, limit, name, timeout):
    deadline = time.monotonic() + timeout
    header = b"".join(receive_chunks(connection, DOCUMENT_LENGTH.size, deadline))
    size, = DOCUMENT_LENGTH.unpack(header)
    if size > limit:
        raise ValueError("File exceeds the size limit")
    return sealed_snapshot(name, receive_chunks(connection, size, deadline))


def send_snapshot(connection, data, timeout):
    connection.settimeout(timeout)
    connection.sendall(DOCUMENT_LENGTH.pack(len(data)))
    connection.sendall(data)


def read_export(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as result:
        fd = result.fileno()
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("Expected a regular export file with one link")
        if before.st_size > DOCUMENT_LIMIT:
            raise ValueError("Export exceeds the size limit")
        data = os.pread(fd, DOCUMENT_LIMIT + 1, 0)
        if len(data) != before.st_size or file_version(before) != file_version(os.fstat(fd)):
            raise ValueError("Export changed while being read")
        return data


def supports_named_export(directory):
    mount_id = fd_field(directory, "mnt_id").encode("ascii")
    with open("/proc/self/mountinfo", "rb") as mounts:
        for line in mounts:
            if line.partition(b" ")[0] == mount_id:
                _, _, details = line.partition(b" - ")
                fields = details.split()
                return len(fields) == 3 and fields[0] == b"nfs4" and b"vers=4.2" in fields[2].split(b",")
    return False


def save_export(connection, path, size):
    directory = os.open(path.parent, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    staging = None
    try:
        flags = os.O_WRONLY | os.O_CLOEXEC
        try:
            fd = os.open(".", flags | os.O_TMPFILE, 0o600, dir_fd=directory)
        except OSError as error:
            if error.errno != errno.EOPNOTSUPP:
                raise
            # SMB can report synthetic owner and mode values. Limit named staging
            # to the qualified NFS client, where the server supplies those attributes.
            if not supports_named_export(directory):
                raise
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
                raise PermissionError("This export filesystem requires a private directory owned by the requesting user")
            name = f".openedr-export-{uuid.uuid4().hex}"
            fd = os.open(name, flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            staging = name
        with os.fdopen(fd, "wb") as output:
            metadata = os.fstat(fd)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise PermissionError("The export filesystem did not create a private file")
            connection.settimeout(3)
            connection.sendall(b"E")
            for chunk in receive_chunks(connection, size, time.monotonic() + 3):
                output.write(chunk)
            output.flush()
            os.fsync(fd)
            os.link(f"/proc/self/fd/{fd}", path.name, dst_dir_fd=directory, follow_symlinks=True)
    finally:
        try:
            if staging is not None:
                os.unlink(staging, dir_fd=directory)
        finally:
            os.close(directory)


@contextmanager
def receive_descriptors(connection, tag, count):
    descriptors = array.array("i")
    space = socket.CMSG_SPACE(count * descriptors.itemsize)
    connection.settimeout(3)
    data, ancillary, flags, _ = connection.recvmsg(1, space, socket.MSG_CMSG_CLOEXEC)
    try:
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                descriptors.frombytes(value[:len(value) - len(value) % descriptors.itemsize])
        if data != tag or flags & socket.MSG_CTRUNC or len(ancillary) != 1 or len(descriptors) != count:
            raise ValueError("Invalid launch descriptors")
        yield tuple(descriptors)
    finally:
        for fd in descriptors:
            os.close(fd)


def send_descriptors(connection, tag, *fds):
    connection.settimeout(3)
    if connection.sendmsg([tag], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]) != 1:
        raise OSError("Could not send launch descriptors")


@contextmanager
def receive_pipes(connection, *, split_output=False):
    modes = (os.O_RDONLY, os.O_WRONLY, os.O_WRONLY) if split_output else (os.O_RDONLY, os.O_WRONLY)
    with receive_descriptors(connection, b"S" if split_output else b"I", len(modes)) as descriptors:
        identities = []
        for fd, mode in zip(descriptors, modes, strict=True):
            info = os.fstat(fd)
            access = fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_PATH | os.O_ACCMODE)
            if (not stat.S_ISFIFO(info.st_mode) or os.readlink(f"/proc/self/fd/{fd}") != f"pipe:[{info.st_ino}]"
                    or access != mode):
                raise ValueError("Unexpected interactive pipe type or direction")
            identities.append((info.st_dev, info.st_ino))
        if len(set(identities)) != len(descriptors):
            raise ValueError("Expected separate interactive pipes")
        yield descriptors


def valid_uids(uids):
    return isinstance(uids, list) and all(type(uid) is int and 0 < uid < 0xFFFFFFFF for uid in uids)


def valid_arguments(arguments):
    try:
        return (isinstance(arguments, list) and len(arguments) <= MAX_ARGUMENTS
                and all(isinstance(arg, str) and "\0" not in arg and len(arg.encode("utf-8")) <= MAX_ARGUMENT_BYTES
                        for arg in arguments))
    except UnicodeEncodeError:
        return False


def canonical_folder(folder):
    return isinstance(folder, str) and "\0" not in folder and folder.startswith("/") and all(
        part not in ("", ".", "..") for part in folder.split("/")[1:]
    )


def parse_policy(value):
    base = {"schema", "catalog"}
    staged = {"filesystem", "uuid", "applications"}
    download_settings = {"download_uids", "download_libraries", "download_python", "download_python_uids", "download_node_uids",
                         "download_node_project_folders", "download_ruby_project_folders", "download_perl_uids", "download_ruby_uids",
                         "download_shell_tools_uids", "download_zsh_uids", "download_java_uids", "download_fish_uids", "download_php_uids",
                         "download_intakes", "download_pending_uids", "download_withdrawing_uid", "download_native",
                         "download_graphical", "download_graphical_session_seconds", "download_x11_uids",
                         "download_graphical_folders", "download_workspace_folders", "download_desktop_native",
                         *(f"download_{key}_uids" for key in DOWNLOAD_FILE_OPTIONS)}
    if (not isinstance(value, dict) or not base <= value.keys() <= base | staged | download_settings | {"catalog_target"}
            or type(value["schema"]) is not int or value["schema"] != 1):
        raise ValueError("Invalid launch policy schema")
    catalog = value["catalog"]
    if not isinstance(catalog, str) or not Path(catalog).is_absolute() or "\0" in catalog:
        raise ValueError("The catalog path must be absolute")
    download_uids = value.get("download_uids", [])
    if not valid_uids(download_uids):
        raise ValueError("Invalid download caller UIDs")
    download_libraries = value.get("download_libraries", [])
    if not valid_runtime_libraries(download_libraries):
        raise ValueError("Invalid download runtime libraries")
    download_python = value.get("download_python", False)
    if type(download_python) is not bool:
        raise ValueError("Invalid download Python permission")
    download_app = {
        "uids": download_uids, "interactive": True, "arguments": (),
        "libraries": download_libraries, "python": download_python,
    }
    if "catalog_target" in value:
        target = value["catalog_target"]
        if not isinstance(target, str) or not POLICY_TARGET.fullmatch(target):
            raise ValueError("Invalid executable catalog target")
        download_app["catalog_target"] = target
    if "download_python_uids" in value:
        python_uids = value["download_python_uids"]
        if ("download_python" in value or not valid_uids(python_uids)
                or len(set(python_uids)) != len(python_uids) or not set(python_uids) <= set(download_uids)):
            raise ValueError("Python requires a list of enrolled download UIDs or the legacy global permission")
        download_app["python_uids"] = python_uids
    for key, runtime in (("node_uids", "Node.js"), ("perl_uids", "Perl"), ("ruby_uids", "Ruby"), ("zsh_uids", "Zsh"),
                         ("shell_tools_uids", "Shell tools"), ("java_uids", "Java"), ("fish_uids", "Fish"), ("php_uids", "PHP")):
        if f"download_{key}" in value:
            uids = value[f"download_{key}"]
            if not valid_uids(uids) or len(set(uids)) != len(uids) or not set(uids) <= set(download_uids):
                raise ValueError(f"{runtime} requires a list of enrolled download UIDs")
            download_app[key] = uids
    for key in DOWNLOAD_FILE_OPTIONS:
        if f"download_{key}_uids" in value:
            file_uids = value[f"download_{key}_uids"]
            if (not valid_uids(file_uids) or len(set(file_uids)) != len(file_uids)
                    or not set(file_uids) <= set(download_uids)):
                raise ValueError(f"Download {key} requires a list of enrolled download UIDs")
            download_app[f"{key}_uids"] = file_uids
    if "download_graphical" in value:
        if type(value["download_graphical"]) is not bool:
            raise ValueError("Invalid download graphical permission")
        download_app["graphical"] = value["download_graphical"]
    if "download_graphical_session_seconds" in value:
        duration = value["download_graphical_session_seconds"]
        if (not download_app.get("graphical") or type(duration) is not int
                or not LAUNCH_TIMEOUT <= duration <= MAX_GRAPHICAL_SESSION):
            raise ValueError("Invalid graphical download session limit")
        download_app["graphical_session_seconds"] = duration
    if "download_x11_uids" in value:
        x11_uids = value["download_x11_uids"]
        if (not download_app.get("graphical") or not valid_uids(x11_uids)
                or len(set(x11_uids)) != len(x11_uids) or not set(x11_uids) <= set(download_uids)):
            raise ValueError("Default X11 launches require enrolled UIDs and graphical download permission")
        download_app["x11_uids"] = x11_uids
    intakes = value.get("download_intakes", {})
    if not isinstance(intakes, dict) or len(intakes) > 256:
        raise ValueError("Invalid download intake mapping")
    for account, directory in intakes.items():
        if (not isinstance(account, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", account)
                or int(account) not in download_uids
                or not isinstance(directory, str) or "\0" in directory
                or any(part in ("", ".", "..") for part in directory.split("/"))):
            raise ValueError("Each download intake needs an enrolled UID and a relative directory")
    if intakes:
        if not staged <= value.keys():
            raise ValueError("Download intakes require a managed execution volume")
        download_app["intakes"] = intakes
    if "download_native" in value:
        if value["download_native"] is not True or not intakes:
            raise ValueError("Native protection requires managed download intakes")
        download_app["native"] = True
    if "download_pending_uids" in value:
        pending = value["download_pending_uids"]
        if (not valid_uids(pending) or len(set(pending)) != len(pending)
                or any(str(uid) not in intakes for uid in pending)):
            raise ValueError("Pending accounts require an enrolled intake")
        download_app["pending_uids"] = pending
    if "download_withdrawing_uid" in value:
        withdrawing = value["download_withdrawing_uid"]
        if type(withdrawing) is not int or withdrawing not in download_app.get("pending_uids", ()):
            raise ValueError("A withdrawing account must be blocked in the launch policy")
    primary = value.get("download_graphical_folders", {})
    workspaces = value.get("download_workspace_folders", {})
    if not isinstance(primary, dict) or len(primary) > 256 or not isinstance(workspaces, dict) or len(workspaces) > 256:
        raise ValueError("Invalid graphical download folder mapping")
    folders = {}
    for account, folder in primary.items():
        if account not in intakes or not download_app.get("graphical") or not canonical_folder(folder):
            raise ValueError("A graphical download folder needs an enrolled intake UID and a canonical absolute directory")
        folders[account] = [folder]
    for account, paths in workspaces.items():
        if (account not in intakes or not (download_app.get("native") or download_app.get("graphical"))
                or not isinstance(paths, list)
                or not 1 <= len(paths) <= MAX_WORKSPACES or not all(map(canonical_folder, paths))
                or len(set(paths)) != len(paths) or primary.get(account) in paths):
            raise ValueError("Workspace folders require an enrolled native or graphical intake UID and distinct canonical paths")
        folders.setdefault(account, []).extend(paths)
    if folders:
        download_app["folders"] = folders
    if workspaces:
        download_app["workspaces"] = workspaces
    native_desktop = value.get("download_desktop_native", {})
    if not isinstance(native_desktop, dict) or len(native_desktop) > 256:
        raise ValueError("Invalid desktop native approval mapping")
    for account, programs in native_desktop.items():
        if (not download_app.get("graphical") or not download_app.get("native") or account not in intakes
                or not isinstance(programs, dict) or not 1 <= len(programs) <= 32
                or not all(isinstance(digest, str) and SHA256.fullmatch(digest) and canonical_folder(program)
                           for digest, program in programs.items())):
            raise ValueError("Desktop native approvals need a managed account, executable digests and canonical paths")
    if native_desktop:
        download_app["desktop_native"] = native_desktop
    for runtime, project in PROJECT_FORMATS.items():
        projects = value.get(f"download_{runtime}_project_folders", {})
        if not isinstance(projects, dict) or len(projects) > 256:
            raise ValueError(f"Invalid {project.label} project folder mapping")
        for account, paths in projects.items():
            if (account not in workspaces or int(account) not in download_app.get(f"{runtime}_uids", ())
                    or not isinstance(paths, list) or not 1 <= len(paths) <= MAX_WORKSPACES
                    or not all(isinstance(path, str) and path in workspaces[account] for path in paths)
                    or len(set(paths)) != len(paths)):
                raise ValueError(f"{project.label} project roots need an enrolled workspace and interpreter permission")
        if projects:
            download_app[f"{runtime}_projects"] = projects
    if not staged.intersection(value):
        return None, None, catalog, {}, download_app
    if not staged <= value.keys():
        raise ValueError("Incomplete staged application policy")
    filesystem = value["filesystem"]
    if not isinstance(filesystem, str) or not Path(filesystem).is_absolute() or "\0" in filesystem:
        raise ValueError("The filesystem path must be absolute")
    if not isinstance(value["uuid"], str):
        raise ValueError("Invalid execution volume UUID")
    volume = uuid.UUID(value["uuid"])
    if not volume.int:
        raise ValueError("Invalid execution volume UUID")
    applications = value["applications"]
    if not isinstance(applications, dict):
        raise ValueError("Invalid launch policy applications")
    required = {"program", "uids", "arguments"}
    boolean_options = (*IO_OPTIONS, "python", "node", "perl", "ruby", "zsh", "php", "contain_only",
                       "desktop_default", "x11", "shell_tools")
    desktop_defaults = set()
    for name, app in applications.items():
        if (not APPLICATION.fullmatch(name) or not isinstance(app, dict)
                or not required <= app.keys() <= required.union(
                    boolean_options, {"libraries", "intake_document", "viewer_session_seconds", "graphical_session_seconds"},
                )
                or any(type(app.get(key, False)) is not bool for key in boolean_options)):
            raise ValueError("Invalid application policy")
        if not valid_runtime_libraries(app.get("libraries", []), limit=24 if "intake_document" in app else 16):
            raise ValueError("Invalid application runtime libraries")
        program, uids, arguments = app["program"], app["uids"], app["arguments"]
        if (not isinstance(program, str) or "\0" in program or not Path(program).parts
                or Path(program).is_absolute() or ".." in Path(program).parts):
            raise ValueError("Application paths must be relative to the execution volume")
        if not valid_uids(uids):
            raise ValueError("Invalid application caller UIDs")
        if app.get("x11") and not app.get("graphical"):
            raise ValueError("An X11 application needs graphical permission")
        if "intake_document" in app and (app["intake_document"] not in INTAKE_DOCUMENT_FORMATS.values() or not app.get("document")
                                         or not app.get("contain_only") or any(str(uid) not in intakes for uid in uids)):
            raise ValueError("An intake viewer needs containment, a supported document format, and enrolled callers")
        if "viewer_session_seconds" in app:
            duration = app["viewer_session_seconds"]
            if ("intake_document" not in app or not app.get("graphical") or type(duration) is not int
                    or not LAUNCH_TIMEOUT <= duration <= MAX_GRAPHICAL_SESSION):
                raise ValueError("Only a graphical intake viewer can have a 30 to 600 second session")
        if "graphical_session_seconds" in app:
            duration = app["graphical_session_seconds"]
            if ("intake_document" in app or not app.get("graphical") or type(duration) is not int
                    or not LAUNCH_TIMEOUT <= duration <= MAX_GRAPHICAL_SESSION):
                raise ValueError("Only a named graphical application can have a 30 to 600 second graphical session")
        if app.get("desktop_default"):
            if "intake_document" not in app or not (app.get("interactive") or app.get("graphical")):
                raise ValueError("A default desktop viewer needs an intake format and a display mode")
            defaults = {(uid, app["intake_document"]) for uid in uids}
            if desktop_defaults & defaults:
                raise ValueError("Each account can have only one default viewer per document format")
            desktop_defaults.update(defaults)
        if not valid_arguments(arguments):
            raise ValueError("Invalid application arguments")
    return filesystem, str(volume), catalog, applications, download_app


def read_policy():
    trusted_file(POLICY_PATH)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(POLICY_PATH, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Invalid launch policy ownership")
        data = stream.read(MAX_POLICY + 1)
    if len(data) > MAX_POLICY:
        raise ValueError("Launch policy is too large")
    return parse_policy(json.loads(data))


def desktop_native_approval(snapshot, programs, catalog, target):
    source = snapshot.fileno()
    if not programs or is_type_2_appimage(source):
        return None
    selection = inspect_descriptor(source, appimage_limit=0)
    digest = selection.get("openedr_executable_sha256")
    if selection.get("openedr_executable_format") != "elf" or digest not in programs:
        return None
    catalog_digest, verdicts = read_launch_catalog(catalog, target=target)
    if catalog_digest is None or verdicts.get(digest) != "trusted":
        return None
    local_digest, denied = read_local_blocks()
    if digest in denied:
        return None
    path = Path(programs[digest])
    if path.resolve(strict=True) != path:
        raise ValueError("Native approval requires the canonical installed application")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as program:
        metadata = os.fstat(program.fileno())
        evidence = inspect_descriptor(program.fileno(), appimage_limit=0)
        if (evidence.get("openedr_executable_sha256") != digest or not trusted_location(path, metadata)
                or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID) or not os.access(path, os.X_OK)):
            raise ValueError("The installed application changed after registration")
    return digest, catalog_digest, local_digest


def probe_broker(*, intake_only=False):
    try:
        filesystem, volume, catalog, _, downloads = read_policy()
    except (OSError, ValueError, RuntimeError):
        return {"broker": "policy_invalid", "ima": "unknown"}
    intakes = downloads.get("intakes", {})
    if intake_only and not intakes:
        return {"broker": "not_configured", "ima": "unknown"}
    ima = "unknown" if intake_only else "execution_volume_unconfigured"
    if filesystem is not None:
        try:
            root, device, identity = select_filesystem(filesystem, require_filesystem_root=intake_only)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return {"broker": "execution_volume_unavailable", "ima": "execution_volume_unavailable"}
        if str(identity) != volume:
            return {"broker": "execution_volume_mismatch", "ima": "execution_volume_unavailable"}
        if not intake_only:
            try:
                noexec_intake = bool(intakes) and bool(os.statvfs(root).f_flag & os.ST_NOEXEC)
            except OSError:
                return {"broker": "execution_volume_unavailable", "ima": "execution_volume_unavailable"}
            ima = "intake_read_required" if noexec_intake else check_ima(root, device)
        else:
            try:
                if not all(intake_mount_flags(root, device, intake) & os.ST_NOEXEC for intake in intakes.values()):
                    return {"broker": "intake_executable", "ima": ima}
            except (OSError, ValueError, RuntimeError):
                return {"broker": "intake_unavailable", "ima": ima}
    if read_launch_catalog(catalog, target=downloads.get("catalog_target"))[0] is None:
        return {"broker": "catalog_invalid", "ima": ima}
    try:
        read_local_blocks()
    except (OSError, ValueError):
        return {"broker": "local_blocks_unavailable", "ima": ima}
    with stop_control(uuid.uuid4().hex, lambda: None, lambda: None, ()) as control:
        if control is None:
            return {"broker": "control_unavailable", "ima": ima}
    try:
        descriptor = os.memfd_create("openedr-health", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MEMFD_NOEXEC)
        with (os.fdopen(descriptor, "w+b") as snapshot,
              tempfile.TemporaryDirectory(prefix="openedr-health-", dir="/tmp") as marker):
            snapshot.write(HEALTH_CANARY)
            code, reason, pid = sandbox(snapshot, (marker,), 6, ("python3.13", ()), lambda _: None)
    except (OSError, ValueError, RuntimeError):
        return {"broker": "runtime_unavailable", "ima": ima}
    if pid is None:
        broker = reason if reason in HEALTH_RESULTS else "runtime_unavailable"
    else:
        broker = HEALTH_CANARY_OUTCOMES.get(code, "canary_failed") if reason == "isolated" else "canary_failed"
    return {"broker": broker, "ima": ima}


def graphical_intake_directory(uid, policy=None, *, require_graphical=True):
    filesystem, _, _, _, download = read_policy() if policy is None else policy
    intake = download.get("intakes", {}).get(str(uid))
    if (filesystem is not None and intake is not None and (download.get("graphical") or not require_graphical)
            and uid not in download.get("pending_uids", ())):
        return str(Path(filesystem) / intake)
    return None


class LaunchPeerError(ValueError):
    """The socket did not provide verified root peer credentials."""


def require_root_launch_peer(connection):
    try:
        uid = peer_uid(connection)
    except (OSError, struct.error) as error:
        raise LaunchPeerError("OpenEDR launch broker identity check failed") from error
    if uid != 0:
        raise LaunchPeerError("OpenEDR launch broker identity check failed")


def query_graphical_intake():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(1)
        connection.connect(SOCKET_PATH)
        require_root_launch_peer(connection)
        connection.sendall(b'{"graphical_intake":true}\n')
        reply = receive_message(connection, 1)
    if not isinstance(reply, dict) or reply.keys() != {"directory"}:
        raise ValueError("Invalid graphical intake reply")
    directory = reply["directory"]
    if directory is None:
        return None
    if not isinstance(directory, str) or not Path(directory).is_absolute():
        raise ValueError("Invalid graphical intake path")
    return Path(directory)


def query_intake_file_kind(path, identity):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(INTAKE_SOCKET_PATH)
        require_root_launch_peer(connection)
        send_message(connection, {"intake_file_kind": path, "terminal_selection": identity})
        reply = receive_message(connection, 7)
    if not isinstance(reply, dict) or reply.keys() != {"kind"} or reply["kind"] not in ("elf", "script"):
        raise ValueError("Protected intake did not identify a supported executable")
    return reply["kind"]


def intake_file_kind(path, identity, uid):
    if (uid == os.getuid() or not isinstance(identity, str) or not FILE_IDENTITY.fullmatch(identity)
            or not isinstance(path, str)):
        raise ValueError("Invalid protected intake selection")
    policy = read_policy()
    filesystem, volume, _, _, download = policy
    if uid not in download["uids"] or graphical_intake_directory(uid, policy) is None:
        raise ValueError("Caller is not enrolled for graphical intake")
    intake = download["intakes"][str(uid)]
    with intake_source(filesystem, volume, intake, path, uid) as (stream, metadata):
        if file_identity(metadata) != identity:
            raise ValueError("Protected intake selection changed")
        header = stream.read(32)
        if file_identity(os.fstat(stream.fileno())) != identity:
            raise ValueError("Protected intake selection changed")
        if header.startswith(b"#!"):
            return "script"
        if graphical_elf(header):
            return "elf"
    raise ValueError("Unsupported protected intake executable")


@contextmanager
def open_graphical_download(folder, relative):
    libc = ctypes.CDLL(None, use_errno=True)
    root = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        directory = open_beneath(libc, root, os.fsencode(folder[1:]), same_mount=False)
    finally:
        os.close(root)
    try:
        fd = open_beneath(libc, directory, relative)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("The selected download must be a regular file")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
            with os.fdopen(os.open(f"/proc/self/fd/{fd}", flags), "rb") as stream:
                yield directory, stream
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def graphical_elf(header):
    if len(header) < 28 or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] not in (1, 2):
        return False
    order = "little" if header[5] == 1 else "big"
    kind = int.from_bytes(header[16:18], order)
    entry_end = 28 if header[4] == 1 else 32
    # A position-independent executable uses ET_DYN and has an entry point.
    return len(header) >= entry_end and kind in (2, 3) and int.from_bytes(header[24:entry_end], order) != 0


def desktop_download_route(header, fd):
    if header.startswith(b"#!") and os.access(f"/proc/self/fd/{fd}", os.X_OK, effective_ids=True):
        return ORDINARY_DESKTOP_SCRIPT
    if graphical_elf(header):
        return ORDINARY_GRAPHICAL_DOWNLOAD
    return INTAKE_NOT_ENROLLED


def valid_shell_text(contents):
    if not contents or len(contents) > STDIN_SOURCE_LIMIT or contents.startswith((b"#!", b"\x7fELF")):
        return False
    try:
        text = contents.decode("utf-8")
    except UnicodeError:
        return False
    return all(character.isprintable() or character in "\t\r\n" for character in text)


def plain_shell_program(stream, prefix):
    if not os.access(f"/proc/self/fd/{stream.fileno()}", os.X_OK, effective_ids=True):
        return False
    return valid_shell_text(prefix + stream.read(STDIN_SOURCE_LIMIT + 1 - len(prefix)))


def ordinary_folder(folders, path):
    for folder in sorted(folders, key=len, reverse=True):
        try:
            return folder, relative_intake_path(folder, ".", path)
        except ValueError:
            continue
    return None


def enrollment_artifacts_exist(paths):
    for path in paths:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def terminal_scope_excludes(uid):
    trusted_file(TERMINAL_SCOPE_PATH)
    before = POLICY_PATH.lstat()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(TERMINAL_SCOPE_PATH, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Invalid terminal scope ownership")
        contents = stream.read(MAX_POLICY + 1)
    if len(contents) > MAX_POLICY:
        raise ValueError("The terminal scope is too large")
    data = json.loads(contents)
    if (not isinstance(data, dict) or data.keys() != {"policy", "uids"}
            or data["policy"] != file_identity(before) or not valid_uids(data["uids"])
            or data["policy"] != file_identity(POLICY_PATH.lstat())):
        raise ValueError("The terminal scope does not match the local launch policy")
    return uid not in data["uids"]


def terminal_nonmember(uid, group):
    account = pwd.getpwuid(uid)
    return account.pw_gid != group.gr_gid and account.pw_name not in group.gr_mem


def match_graphical_intake(path, *, ordinary=False, scripts=False, descriptor=False, activation_path=None, terminal=False,
                           bash_operand=False, documents=False, shell_fallback=False, file_manager=False):
    try:
        launch_group = grp.getgrnam("openedr-launch")
    except KeyError:
        markers = (POLICY_PATH, INTAKE_CATALOG_PATH, TERMINAL_SCOPE_PATH) if terminal else (POLICY_PATH,) if ordinary else ()
        try:
            if not enrollment_artifacts_exist(markers):
                return TERMINAL_UNENROLLED if terminal else INTAKE_NOT_ENROLLED
        except OSError:
            pass
        return LAUNCH_FAILED
    except OSError:
        return LAUNCH_FAILED
    member = launch_group.gr_gid in {os.getegid(), *os.getgroups()}
    if not member and not terminal:
        return INTAKE_NOT_ENROLLED
    try:
        uid = os.getuid()
        if ordinary:
            policy = read_policy()
            downloads = policy[-1]
            if uid in downloads.get("pending_uids", ()):
                return LAUNCH_FAILED if terminal else INTAKE_NOT_ENROLLED
            if terminal and uid not in downloads["uids"]:
                return TERMINAL_UNENROLLED
            # Direct launches through enrolled Bash also cover headless native intake.
            direct_intake = terminal and shell_fallback and downloads.get("native", False)
            directory = graphical_intake_directory(uid, policy, require_graphical=not (bash_operand or direct_intake))
            folders = downloads.get("folders", {}).get(str(uid), ()) if terminal or downloads.get("graphical") else ()
        else:
            directory = graphical_intake_directory(uid)
            folders = ()
    except (PermissionError, FileNotFoundError) as error:
        if terminal and not member:
            try:
                if terminal_nonmember(uid, launch_group):
                    if isinstance(error, FileNotFoundError):
                        outside = not enrollment_artifacts_exist((POLICY_PATH, INTAKE_CATALOG_PATH, TERMINAL_SCOPE_PATH))
                    else:
                        outside = terminal_scope_excludes(uid)
                    if outside:
                        return TERMINAL_UNENROLLED
            except (KeyError, OSError, ValueError, RecursionError):
                pass
        return LAUNCH_FAILED
    except (OSError, ValueError, RuntimeError):
        return LAUNCH_FAILED
    if path is None:
        return 0
    for selected in (path, activation_path) if activation_path is not None else (path,):
        refuse = descriptor or Path(selected).suffix.lower() == ".desktop"
        if directory is not None:
            try:
                relative_intake_path(directory, ".", selected)
            except ValueError:
                pass
            else:
                if refuse:
                    return DESKTOP_DESCRIPTOR_REFUSED
                if documents:
                    try:
                        selection = desktop_document_selection(path, policy)
                    except (OSError, ValueError, RuntimeError):
                        return LAUNCH_FAILED
                    if selection is not None:
                        _, mode, _, token = selection
                        print(token)
                        return DESKTOP_GRAPHICAL_DOCUMENT if mode == "--graphical" else DESKTOP_TEXT_DOCUMENT
                return 0
        ordinary_selection = ordinary_folder(folders, selected)
        if ordinary_selection is None:
            continue
        folder, relative = ordinary_selection
        if refuse:
            return DESKTOP_DESCRIPTOR_REFUSED
        if bash_operand:
            return ORDINARY_BASH_OPERAND
        try:
            with open_graphical_download(folder, relative) as (root, stream):
                metadata = os.fstat(stream.fileno())
                header = stream.read(32)
                route = desktop_download_route(header, stream.fileno())
                if shell_fallback and route == INTAKE_NOT_ENROLLED and plain_shell_program(stream, header):
                    route = ORDINARY_BASH_OPERAND
                if route == ORDINARY_DESKTOP_SCRIPT and not scripts:
                    return INTAKE_NOT_ENROLLED
                if terminal and route == INTAKE_NOT_ENROLLED:
                    if not file_manager or metadata.st_mode & 0o111:
                        return LAUNCH_FAILED
                if route in TERMINAL_DOWNLOAD_ROUTES:
                    identity = file_identity(metadata)
                    if (metadata.st_uid != uid or metadata.st_nlink != 1 or os.fstat(root).st_uid != uid
                            or file_identity(os.fstat(stream.fileno())) != identity):
                        return LAUNCH_FAILED
                    if documents:
                        print(identity)
                return route
        except (OSError, ValueError, RuntimeError):
            return LAUNCH_FAILED
    return INTAKE_NOT_ENROLLED


def desktop_document_selection(path, policy):
    document_format = INTAKE_DOCUMENT_FORMATS.get(Path(path).suffix.lower())
    if document_format is None:
        return None
    uid = os.getuid()
    directory = graphical_intake_directory(uid, policy)
    if directory is None:
        return None
    relative_intake_path(directory, ".", path)
    for name, viewer in policy[3].items():
        if viewer.get("desktop_default") and viewer["intake_document"] == document_format and uid in viewer["uids"]:
            with open_terminal_selection(path) as (resolved, _, _, metadata):
                if resolved != Path(path) or metadata.st_uid != uid or metadata.st_size > DOCUMENT_LIMIT:
                    raise ValueError("Invalid desktop document selection")
                identity = file_identity(metadata)
            mode = "--graphical" if viewer.get("graphical") else "--interactive"
            backend = "\nx11" if viewer.get("x11") else ""
            token = hashlib.sha256(f"{name}\n{mode}\n{identity}{backend}".encode("ascii")).hexdigest()
            return name, mode, identity, token
    return None


def run_desktop_document(token, path, *, parent_pid=None):
    try:
        if parent_pid is not None:
            libc = ctypes.CDLL(None, use_errno=True)
            check_call(libc.prctl(1, signal.SIGKILL, 0, 0, 0))  # PR_SET_PDEATHSIG
            if parent_pid != str(os.getppid()):
                raise ValueError("The requesting file manager ended before launch")
        if not FILE_IDENTITY.fullmatch(token):
            raise ValueError("Invalid desktop document selection")
        selection = desktop_document_selection(path, read_policy())
        if selection is None or selection[3] != token or (parent_pid is not None and selection[1] != "--graphical"):
            raise ValueError("The selected document or viewer changed")
    except (OSError, ValueError, RuntimeError):
        print("OpenEDR could not verify the selected document and viewer", file=sys.stderr)
        return LAUNCH_FAILED
    name, mode, identity, _ = selection
    return client_main([mode, f"--intake-document={path}", name], input_enabled=False,
                       expected_document=identity, report_success=False, announce_viewer=parent_pid is not None)


def terminal_route(path, resolved, *, descriptor=False, activation_path=None, bash_operand=False,
                   shell_fallback=False, file_manager=False):
    route = match_graphical_intake(path, ordinary=True, scripts=True, descriptor=descriptor,
                                  activation_path=activation_path, terminal=True, bash_operand=bash_operand,
                                  shell_fallback=shell_fallback, file_manager=file_manager)
    if route in TERMINAL_FILE_ROUTES:
        if resolved != Path(activation_path or path):
            alias = match_graphical_intake(str(resolved), ordinary=True, scripts=True, descriptor=True, terminal=True,
                                          bash_operand=bash_operand)
            if route not in TERMINAL_NATIVE_ROUTES or alias not in TERMINAL_NATIVE_ROUTES:
                return LAUNCH_FAILED if alias == LAUNCH_FAILED else DESKTOP_DESCRIPTOR_REFUSED
            if route != alias:
                return LAUNCH_FAILED
    return route


def identify_terminal_selection(path, *, descriptor=False, activation_path=None, shell=False, bash_operand=False,
                                file_manager=False):
    try:
        path = str(Path(path).absolute())
        if activation_path is not None:
            activation_path = str(Path(activation_path).absolute())
        with open_terminal_selection(activation_path or path, require_regular=not bash_operand) as (
            resolved, _, descriptor_fd, metadata,
        ):
            route = terminal_route(path, resolved, descriptor=descriptor, activation_path=activation_path,
                                   bash_operand=bash_operand, shell_fallback=shell and not bash_operand,
                                   file_manager=file_manager)
            if shell and route in TERMINAL_DOWNLOAD_ROUTES and (
                    not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or not bash_operand and not metadata.st_mode & stat.S_IXUSR):
                return LAUNCH_FAILED, None
            if route in TERMINAL_FILE_ROUTES:
                identity = file_identity(metadata)
                if identity != file_identity(os.fstat(descriptor_fd)):
                    return LAUNCH_FAILED, None
                return route, identity
            return route, None
    except (OSError, ValueError, RuntimeError):
        return LAUNCH_FAILED, None


def select_terminal(path, *, descriptor=False, activation_path=None, file_manager=False):
    route, identity = identify_terminal_selection(path, descriptor=descriptor, activation_path=activation_path,
                                                  file_manager=file_manager)
    if file_manager and route == 0:
        try:
            kind = query_intake_file_kind(str(Path(path).absolute()), identity)
        except (OSError, ValueError, RuntimeError, RecursionError):
            return LAUNCH_FAILED
        if kind == "script":
            route = PROTECTED_INTAKE_SCRIPT
    if identity is not None:
        print(identity)
    return INTAKE_NOT_ENROLLED if route == TERMINAL_UNENROLLED else route


def administrator_controls_path(path):
    return all(info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode)
               for info in (component.lstat() for component in (path, *path.parents)))


def select_shell(path, descriptor, mode):
    host_input = mode in {"source", "startup"}
    try:
        fd = int(descriptor)
        activation_path = None
        if host_input:
            # The caller's /dev/fd aliases can refer to different fd numbers in this process.
            activation_path = os.readlink(f"/proc/self/fd/{fd}")
            if not activation_path.startswith("/") or activation_path.endswith(" (deleted)"):
                raise ValueError("Shell input must have a verifiable file path")
        route, identity = identify_terminal_selection(path, shell=True, bash_operand=mode != "shell",
                                                       activation_path=activation_path)
        metadata = os.fstat(fd)
        if identity is None or file_identity(metadata) != identity:
            route, identity = LAUNCH_FAILED, None
        elif route == INTAKE_NOT_ENROLLED:
            if mode in {"node-operand", "perl-operand", "ruby-operand", "zsh-operand", "java-operand", "fish-operand", "php-operand"}:
                # Keep interpreter startup and module loading inside the sandbox.
                return LAUNCH_FAILED
            require_admin = mode in {"python-operand", "stock-shell-operand"}
            if host_input and pwd.getpwuid(os.getuid()).pw_shell in MANAGED_BASH_PATHS:
                require_admin = True
            if require_admin:
                # Source/startup selectors verify the path of the open descriptor.
                # Stock interpreters must be able to reopen their original pathname safely.
                native = Path(activation_path or path).absolute()
                if (not stat.S_ISREG(metadata.st_mode) or not administrator_controls_path(native)
                        or file_identity(native.stat()) != identity):
                    route, identity = LAUNCH_FAILED, None
    except (KeyError, OSError, ValueError, OverflowError):
        route, identity = LAUNCH_FAILED, None
    if host_input and route not in TERMINAL_NATIVE_ROUTES:
        verified = route in TERMINAL_DOWNLOAD_ROUTES
        record = {
            "openedr_event": f"bash.{mode}_decision",
            "openedr_containment_decision": "blocked",
            "openedr_containment_reason": f"managed_{mode}_requires_isolation" if verified else f"{mode}_selection_refused",
            "openedr_executable_path": visible_text(os.fsencode(path)),
        }
        if verified:
            record["openedr_selection_identity"] = identity
        with suppress(OSError):
            syslog.openlog("all-os-openedr-bash", facility=syslog.LOG_AUTHPRIV)
            syslog.syslog(syslog.LOG_NOTICE, json.dumps(record, separators=(",", ":")))
        return LAUNCH_FAILED
    if identity is None or route == TERMINAL_UNENROLLED and mode == "shell":
        return route
    print(identity)
    return 0 if route in TERMINAL_DOWNLOAD_ROUTES else route


def run_shell_selection(path, identity, arguments, *, operand_option=None):
    route, observed = identify_terminal_selection(path, shell=True, bash_operand=operand_option is not None)
    if route not in TERMINAL_DOWNLOAD_ROUTES or observed != identity:
        print("OpenEDR could not verify the selected shell executable", file=sys.stderr)
        return LAUNCH_FAILED
    if operand_option is None and route == ORDINARY_BASH_OPERAND:
        operand_option = "--bash-operand"
    if operand_option == "--node-operand" and route == ORDINARY_BASH_OPERAND:
        result = run_node_project(path, identity, arguments)
        if result is not None:
            return result
    options = ["--interactive", "--split-output", TERMINAL_DOWNLOAD_ROUTES[route], f"--terminal-selection={identity}",
               f"--download={path}", *(f"--argument={argument}" for argument in arguments)]
    if operand_option is not None:
        options.append(operand_option)
    elif route == 0:
        options.append("--intake-shell")
    return client_main(options)


def run_node_project(path, identity, arguments, *, digest_only=False):
    project_format = PROJECT_FORMATS["node"]
    try:
        root = Path.cwd()
        selected = Path(path).resolve(strict=True)
        if not selected.is_relative_to(root) or selected.suffix not in project_format.scripts:
            return None
        downloads = read_policy()[-1]
        uid = os.getuid()
        if (uid not in downloads["uids"] or uid in downloads.get("pending_uids", ())
                or str(root) not in downloads.get("node_projects", {}).get(str(uid), ())):
            return None
        entry = selected.relative_to(root).as_posix()
        directory = os.open(".", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            if project_format.required is not None:
                try:
                    os.stat(project_format.required, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    return None
            with ExitStack() as sources:
                archive, members = capture_project(root, directory, entry, identity, sources)
                if digest_only:
                    print(hashlib.sha256(archive).hexdigest())
                    return 0
                return run_interpreter_source(entry, arguments, module_archive=archive, node_mode="project",
                                              project=(identity, directory, members))
        finally:
            os.close(directory)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Node.js project launch refused: {error}", file=sys.stderr)
        return LAUNCH_FAILED


def read_stdin_source():
    if sys.stdin is None or sys.stdin.isatty():
        raise ValueError("Source requires noninteractive standard input")

    def expire(*_):
        raise TimeoutError("Source collection expired")

    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, STDIN_SOURCE_TIMEOUT)
        data = sys.stdin.buffer.read(STDIN_SOURCE_LIMIT + 1)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    if len(data) > STDIN_SOURCE_LIMIT:
        raise ValueError("Source exceeds the standard input limit")
    return data


def valid_shell_name(name):
    return isinstance(name, str) and bool(name) and not name.startswith("-") and valid_arguments([name])


def valid_shell_stdin(shell, name, arguments):
    if shell == "php":
        return name == "php"
    return valid_shell_name(name) and (shell != "fish" or not arguments)


def run_interpreter_source(command, arguments, *, stdin_operand=None, console=False, module_archive=None, shell=None,
                           node_mode=None, node_module=False, project=None, perl_mode=None, ruby=False):
    interpreter = ("Ruby" if ruby else "Perl" if perl_mode is not None else "Node.js" if node_mode is not None
                   else {"zsh": "Zsh", "fish": "Fish", "php": "PHP"}.get(shell, "Shell" if shell is not None else "Python"))
    shell_stdin = shell is not None and stdin_operand is not None
    if console and (sys.stdin is None or not sys.stdin.isatty()):
        print("Contained Python console requires a terminal", file=sys.stderr)
        return LAUNCH_FAILED
    try:
        if (not valid_arguments(arguments) or (stdin_operand == "" and arguments)
                or (shell_stdin and not valid_shell_stdin(shell, stdin_operand, arguments))):
            raise ValueError("Invalid command selection")
        if module_archive is not None:
            source = module_archive
        elif stdin_operand is None:
            source = os.fsencode(command)
            source.decode("utf-8")
            if len(source) > COMMAND_SOURCE_LIMIT:
                raise ValueError("Command exceeds the source limit")
    except ValueError:
        message = f"Use bounded arguments for contained {interpreter.lower()}"
        if stdin_operand is None and module_archive is None:
            message = f"Use a UTF-8 {interpreter.lower()} command up to {COMMAND_SOURCE_LIMIT} bytes with bounded arguments"
        print(message, file=sys.stderr)
        return LAUNCH_FAILED
    request = {"download": True, "interactive": True, "split_output": True, "arguments": arguments}
    if shell_stdin:
        request.update(shell_stdin=shell, shell_name=stdin_operand)
    elif shell is not None:
        request["shell_command"] = shell
    elif project is not None:
        request.update(node_project=True, terminal_selection=project[0])
    elif perl_mode is not None or ruby:
        runtime = "ruby" if ruby else "perl"
        if stdin_operand is None:
            request[f"{runtime}_command"] = True if ruby else perl_mode
        else:
            request[f"{runtime}_stdin"] = stdin_operand
    elif node_mode is not None:
        if stdin_operand is None:
            request["node_command"] = node_mode
        else:
            request["node_stdin"] = stdin_operand
        if node_module:
            request["node_module"] = True
    elif module_archive is not None:
        request["python_module"] = command
    elif stdin_operand is None:
        request["python_command"] = True
    else:
        request["python_repl" if console else "python_stdin"] = stdin_operand
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(SOCKET_PATH)
            require_root_launch_peer(connection)
            send_message(connection, request)
            reply = receive_message(connection, LAUNCH_TIMEOUT + 10)
            if reply == IO_READY:
                if stdin_operand is not None and not console:
                    try:
                        source = read_stdin_source()
                    except (OSError, ValueError):
                        print(f"{interpreter} standard input must reach EOF within {STDIN_SOURCE_TIMEOUT} seconds "
                              f"and fit within {STDIN_SOURCE_LIMIT} bytes", file=sys.stderr)
                        return LAUNCH_FAILED
                if not console:
                    if project is not None:
                        send_descriptors(connection, b"J", project[1])
                    send_snapshot(connection, source, DOWNLOAD_TIMEOUT)
                    if project is not None:
                        send_descriptors(connection, b"F", *project[2])
                if not exchange_pipes(connection, input_enabled=console or stdin_operand is None, split_output=True):
                    return LAUNCH_FAILED
                reply = receive_message(connection, LAUNCH_TIMEOUT + 10)
            validate_reply(reply, False)
    except KeyboardInterrupt:
        return 130
    except OutputPipeClosed:
        return 128 + signal.SIGPIPE
    except LaunchPeerError as error:
        print(str(error), file=sys.stderr)
        return LAUNCH_FAILED
    except (OSError, ValueError, RuntimeError):
        print(f"{interpreter} containment service unavailable or request refused", file=sys.stderr)
        return LAUNCH_FAILED
    print(f"{reply['decision']} {reply['reason']} {reply['event_id']}", file=sys.stderr)
    return reply["exit_code"]


def run_workspace_python_module(module, arguments, *, digest_only=False):
    try:
        if not valid_module_name(module):
            raise ValueError("Use a dotted Python module name")
        downloads = read_policy()[-1]
        uid = os.getuid()
        if uid not in downloads["uids"] or uid in downloads.get("pending_uids", ()):
            raise ValueError("Python module launch requires an active enrolled account")
        archive = workspace_module_archive(module, downloads.get("folders", {}).get(str(uid), ()))
        if digest_only:
            if archive is None:
                raise ValueError("Select a Python module in the current managed workspace")
            print(hashlib.sha256(archive).hexdigest())
            return 0
        if archive is None:
            # Keep administrator-installed modules available without using user import paths.
            trusted_file(PYTHON_EXECUTABLE)
            library = Path("/usr/lib/all-os-openedr")
            trusted_file(library)
            bootstrap = (f"import sys; sys.path.insert(0, {str(library)!r}); "
                         "from all_os_openedr.python_module import run_administrator_module; "
                         "sys.path.pop(0); run_administrator_module(sys.argv.pop(1))")
            argv = [str(PYTHON_EXECUTABLE), "-I", "-S", "-B", "-u", "-c", bootstrap, module]
            os.execve(PYTHON_EXECUTABLE, [*argv, *arguments], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        return run_interpreter_source(module, arguments, module_archive=archive)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Python module launch refused: {error}", file=sys.stderr)
        return LAUNCH_FAILED


def run_pty_console(runtime):
    name = {"node": "Node.js", "ruby": "Ruby", "zsh": "Zsh", "fish": "Fish"}[runtime]
    if sys.stdin is None or sys.stdout is None:
        return LAUNCH_FAILED
    try:
        with open_caller_terminal(sys.stdin.fileno(), sys.stdout.fileno()) as terminal, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            rows, columns = terminal_dimensions(terminal)
            connection.settimeout(3)
            connection.connect(SOCKET_PATH)
            require_root_launch_peer(connection)
            send_message(connection, {"download": True, "interactive": True, f"{runtime}_repl": True,
                                      "rows": rows, "columns": columns})
            connection.settimeout(LAUNCH_TIMEOUT + 10)
            if connection.recv(1, socket.MSG_PEEK) == TERMINAL_READY:
                if runtime in {"ruby", "zsh", "fish"}:
                    connection.recv(1)
                    local, remote = socket.socketpair()
                    with local, remote:
                        send_descriptors(connection, TERMINAL_READY, remote.fileno())
                        remote.close()
                        relayed = relay_terminal(terminal, local.fileno(), output_limit=OUTPUT_LIMIT,
                                                 timeout=CONSOLE_TIMEOUT + 15, resize=False)
                else:
                    with receive_descriptors(connection, TERMINAL_READY, 1) as (master,):
                        relayed = relay_terminal(terminal, master, output_limit=OUTPUT_LIMIT, timeout=CONSOLE_TIMEOUT + 15)
                if not relayed:
                    print(f"{name} console exceeded the output limit", file=sys.stderr)
                    return LAUNCH_FAILED
            reply = receive_message(connection, LAUNCH_TIMEOUT + 10)
            validate_reply(reply, False)
    except TerminalInterrupted as error:
        return 128 + error.signum
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError) as error:
        print(f"{name} console unavailable: {error}", file=sys.stderr)
        return LAUNCH_FAILED
    print(f"{reply['decision']} {reply['reason']} {reply['event_id']}", file=sys.stderr)
    return reply["exit_code"]


def run_terminal_native(identity, path):
    try:
        path = str(Path(path).absolute())
        with open_terminal_selection(path) as (resolved, directory, descriptor, metadata):
            route = terminal_route(path, resolved)
            if (identity != file_identity(metadata) or route not in TERMINAL_NATIVE_ROUTES
                    or identity != file_identity(os.fstat(descriptor))):
                raise ValueError("The selected file or its launch policy changed")
            os.fchdir(directory)
            # Outside enrollment, retain the ordinary script path. Enrolled users can execute native
            # files by name only when the canonical path is controlled by the administrator.
            if route == TERMINAL_UNENROLLED:
                if identity != file_identity(Path(path).stat()):
                    raise ValueError("The selected native file changed")
                os.execve(path, [path], os.environ)
            if administrator_controls_path(resolved):
                if identity != file_identity(resolved.stat()):
                    raise ValueError("The selected native file changed")
                os.execve(resolved, [str(resolved)], os.environ)
            os.set_inheritable(descriptor, True)  # The shebang interpreter must be able to read this descriptor.
            os.execve(descriptor, [path], os.environ)
    except (OSError, ValueError, RuntimeError):
        print("OpenEDR could not run the selected file under the local launch policy", file=sys.stderr)
    return LAUNCH_FAILED


@contextmanager
def open_account_download(path, *, route=None, identity=None):
    _, _, _, _, downloads = read_policy()
    uid = os.getuid()
    selection = ordinary_folder(downloads.get("folders", {}).get(str(uid), ()), path)
    if selection is None or uid in downloads.get("pending_uids", ()):
        raise ValueError("The selected file is outside the account's managed folders")
    folder, relative = selection
    with open_graphical_download(folder, relative) as (directory, stream):
        before = os.fstat(stream.fileno())
        if identity is not None and identity != file_identity(before):
            raise ValueError("The selected file changed before launch")
        if route is not None and not before.st_size:
            raise ValueError("Expected a nonempty executable file")
        check_executable_size(
            stream.fileno(), before.st_size,
            appimage_limit=MAX_APPIMAGE_SIZE if route == ORDINARY_GRAPHICAL_DOWNLOAD else 0,
        )
        if route is not None and desktop_download_route(os.pread(stream.fileno(), 32, 0), stream.fileno()) != route:
            raise ValueError("The selected file does not match the launch type")
        if (before.st_uid != uid or before.st_nlink != 1 or os.fstat(directory).st_uid != uid
                or file_identity(before) != file_identity(os.fstat(stream.fileno()))):
            raise ValueError("The selected file or folder changed before launch")
        yield directory, stream, file_identity(before)


def inspect_managed_file(path, identity=None):
    limit = 4096
    try:
        if identity is not None and not FILE_IDENTITY.fullmatch(identity):
            raise ValueError("Invalid inspection identity")
        with open_account_download(str(Path(path).absolute()), identity=identity) as (_, source, observed):
            contents = source.read(limit + 1)
            route = desktop_download_route(contents[:32], source.fileno())
            if route not in (ORDINARY_GRAPHICAL_DOWNLOAD, ORDINARY_DESKTOP_SCRIPT):
                raise ValueError("Expected a managed executable or script")
            if observed != file_identity(os.fstat(source.fileno())):
                raise ValueError("The file changed during inspection")
    except (OSError, ValueError, RuntimeError):
        print("OpenEDR could not inspect the selected managed executable", file=sys.stderr)
        return LAUNCH_FAILED
    print("OpenEDR read-only inspection")
    if route == ORDINARY_DESKTOP_SCRIPT:
        print_output(contents[:limit].decode("utf-8", "replace") + "\n")
    else:
        for offset in range(0, min(len(contents), limit), 16):
            print(f"{offset:04x}  {contents[offset:offset + 16].hex(' ')}")
    if len(contents) > limit:
        print(f"Preview limited to the first {limit} bytes.")
    return 0


def capture_ruby_selection(path, directory, stream, identity, sources, *, direct):
    if path.suffix not in PROJECT_FORMATS["ruby"].scripts:
        return None
    if direct and script_runtime(stream) != ("ruby", ()):
        return None
    root = Path(os.readlink(f"/proc/self/fd/{directory}"))
    downloads = read_policy()[-1]
    uid = os.getuid()
    if (uid not in downloads["uids"] or uid in downloads.get("pending_uids", ())
            or str(root) not in downloads.get("ruby_projects", {}).get(str(uid), ())):
        return None
    entry = path.relative_to(root).as_posix()
    return capture_project(root, directory, entry, identity, sources, runtime="ruby")


def ruby_project_digest(path):
    path = Path(path).absolute()
    try:
        with ExitStack() as sources:
            directory, stream, identity = sources.enter_context(open_account_download(str(path)))
            project = capture_ruby_selection(path, directory, stream, identity, sources, direct=False)
            if project is not None:
                print(hashlib.sha256(project[0]).hexdigest())
                return 0
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Ruby project selection refused: {error}", file=sys.stderr)
        return LAUNCH_FAILED
    print("Select a Ruby entry in an enrolled project workspace", file=sys.stderr)
    return LAUNCH_FAILED


def ordinary_selection_chunks(directory, fd, folder, uid, identity, kind, path, *, appimage_limit=0):
    before = os.fstat(fd)
    access = fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_PATH | os.O_ACCMODE)
    descriptor = f"/proc/self/fd/{fd}"
    directory_descriptor = f"/proc/self/fd/{directory}"
    if (access != os.O_RDONLY or not stat.S_ISREG(before.st_mode) or before.st_uid != uid or before.st_nlink != 1
            or file_identity(before) != identity
            or (kind == "script" and not before.st_mode & stat.S_IXUSR)):
        raise ValueError("Invalid managed file descriptor")
    # ProtectHome hides the caller's directory from the broker. Check the passed folder and mount directly.
    mount = fd_field(directory, "mnt_id")
    root = os.fstat(directory)
    if (not stat.S_ISDIR(root.st_mode) or root.st_uid != uid or os.readlink(directory_descriptor) != folder
            or not mount or fd_field(fd, "mnt_id") != mount):
        raise ValueError("Invalid script operand directory or mount")
    if path.endswith(" (deleted)"):
        raise ValueError("The script operand file was deleted")
    if os.readlink(descriptor) != path:
        raise ValueError("The selected file descriptor does not match its path")
    relative_intake_path(folder, ".", path)
    check_executable_size(fd, before.st_size, appimage_limit=appimage_limit)
    offset = 0
    while offset < before.st_size:
        chunk = os.pread(fd, min(before.st_size - offset, 65536), offset)
        if not chunk:
            raise ValueError("The script operand changed while being copied")
        yield chunk
        offset += len(chunk)
    if (file_identity(os.fstat(fd)) != identity or os.readlink(descriptor) != path
            or os.readlink(directory_descriptor) != folder):
        raise ValueError("The script operand changed while being copied")


@contextmanager
def receive_ordinary_selection(connection, *, folders, uid, identity, kind=None, appimage_limit=0):
    with receive_descriptors(connection, b"B", 2) as (directory, fd):
        folder = os.readlink(f"/proc/self/fd/{directory}")
        if folder not in folders:
            raise ValueError("The selected directory is outside the account's managed folders")
        path = os.readlink(f"/proc/self/fd/{fd}")
        chunks = ordinary_selection_chunks(directory, fd, folder, uid, identity, kind, path,
                                           appimage_limit=appimage_limit)
        with sealed_snapshot("openedr-ordinary-selection", chunks) as snapshot:
            if kind is not None:
                header = os.pread(snapshot.fileno(), 32, 0)
                if not (header.startswith(b"#!") if kind == "script" else graphical_elf(header)):
                    raise ValueError("The selected executable does not match the launch type")
            yield snapshot, path


def verify_project_members(connection, directory, root, uid, entry, identity, files):
    with receive_descriptors(connection, b"F", len(files)) as descriptors:
        for (path, data), fd in zip(files.items(), descriptors, strict=True):
            metadata = os.fstat(fd)
            if metadata.st_size != len(data):
                raise ValueError("A project member changed before verification")
            expected = identity if path == entry else file_identity(metadata)
            chunks = ordinary_selection_chunks(directory, fd, root, uid, expected, None, f"{root}/{path}")
            if b"".join(chunks) != data:
                raise ValueError("Project data does not match the workspace files")


SCRIPT_OPERANDS = {"bash_operand": "bash", "dash_operand": "dash", "python_operand": "python3.13",
                   "node_operand": "node", "perl_operand": "perl", "ruby_operand": "ruby", "zsh_operand": "zsh",
                   "java_operand": "java", "fish_operand": "fish", "php_operand": "php"}


def matches_document_format(snapshot, name, document_format):
    if INTAKE_DOCUMENT_FORMATS.get(Path(name).suffix.lower()) != document_format:
        return False
    if document_format == "pdf":
        return os.pread(snapshot.fileno(), 5, 0) == b"%PDF-"
    try:
        content = os.pread(snapshot.fileno(), DOCUMENT_LIMIT, 0).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return "\0" not in content


def appimage_limits():
    limits = []
    for name, minimum, maximum in (
        ("OPENEDR_APPIMAGE_ARCHIVE_MIB", MAX_EXECUTABLE_SIZE, MAX_APPIMAGE_SIZE),
        ("OPENEDR_APPIMAGE_TMP_MIB", DEFAULT_SANDBOX_TMP_SIZE, MAX_APPIMAGE_TMP_SIZE),
    ):
        raw = os.environ.get(name, str(minimum // MIB))
        if not re.fullmatch(r"[0-9]{1,3}", raw):
            raise ValueError("Invalid AppImage limit")
        size = int(raw) * MIB
        if not minimum <= size <= maximum:
            raise ValueError("AppImage limit is outside the supported range")
        limits.append(size)
    return tuple(limits)


def service(connection, *, intake_only=False, audit_sink=None):
    _, uid, _ = PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))
    event = launch_event()
    event["openedr_requester_uid"] = uid
    reply = {"event_id": event["openedr_event_id"]}

    def report(record, decision, reason, **details):
        try:
            emit(record, decision, reason, sink=audit_sink, **details)
        except OSError as error:
            raise AuditUnavailable from error
        reply.update(decision=decision, reason=reason)

    def block(reason):
        with suppress(OSError):
            emit(event, "blocked", reason, sink=audit_sink)
        send_message(connection, {**reply, "decision": "blocked", "reason": reason, "exit_code": LAUNCH_FAILED})

    try:
        request = receive_message(connection, 3)
    except (OSError, ValueError, RecursionError):
        block("invalid_request")
        return
    if not isinstance(request, dict):
        block("invalid_request")
        return
    health_request = "intake_health" if intake_only else "health"
    if request.keys() == {health_request} and request[health_request] is True:
        if uid != 0:
            block("request_not_authorized")
        else:
            try:
                write_record({**event, "openedr_event": "executable.broker_audit_probe"}, sink=audit_sink)
            except OSError:
                send_message(connection, {"broker": "audit_unavailable", "ima": "unknown"})
            else:
                send_message(connection, probe_broker(intake_only=True) if intake_only else probe_broker())
        return
    if not intake_only and request.keys() == {"graphical_intake"} and request["graphical_intake"] is True:
        directory = None
        if uid != os.getuid():
            try:
                directory = graphical_intake_directory(uid)
            except (OSError, ValueError, RuntimeError):
                pass
        send_message(connection, {"directory": directory})
        return
    if intake_only and request.keys() == {"intake_file_kind", "terminal_selection"}:
        try:
            kind = intake_file_kind(request["intake_file_kind"], request["terminal_selection"], uid)
        except (OSError, ValueError, RuntimeError, RecursionError, subprocess.SubprocessError):
            kind = None
        send_message(connection, {"kind": kind})
        return
    download = "download" in request
    intake_path = request.get("intake_path")
    intake_shell = request.get("intake_shell", False)
    intake_viewer = intake_only and "intake_document" in request
    intake_document = request.get("intake_document")
    document_selection = request.get("document_selection")
    identity = request.get("terminal_selection")
    name = request.get("application")
    split_output = request.get("split_output", False)
    python_stdin = "python_stdin" in request
    python_console = "python_repl" in request
    python_module = "python_module" in request
    python_source = python_module or python_console or python_stdin or "python_command" in request
    shell_stdin = "shell_stdin" in request
    shell_source = shell_stdin or "shell_command" in request
    shell = request.get("shell_stdin" if shell_stdin else "shell_command")
    node_stdin = "node_stdin" in request
    project_runtime = next((runtime for runtime in PROJECT_FORMATS if f"{runtime}_project" in request), None)
    node_console = "node_repl" in request
    node_source = node_console or project_runtime == "node" or node_stdin or "node_command" in request
    perl_stdin = "perl_stdin" in request
    perl_source = perl_stdin or "perl_command" in request
    ruby_stdin = "ruby_stdin" in request
    ruby_console = "ruby_repl" in request
    ruby_source = ruby_console or project_runtime == "ruby" or ruby_stdin or "ruby_command" in request
    zsh_console = "zsh_repl" in request
    fish_console = "fish_repl" in request
    terminal_console = node_console or ruby_console or zsh_console or fish_console
    operand_fields = request.keys() & SCRIPT_OPERANDS.keys()
    operand_field = next(iter(operand_fields), None)
    ordinary_kind = request.get("ordinary_kind")
    if python_source:
        required = ("download", "interactive", "split_output")
        source_field = "python_command"
        if python_module:
            source_field = "python_module"
        elif python_console or python_stdin:
            source_field = "python_repl" if python_console else "python_stdin"
        uses_operand = python_console or python_stdin
        valid_source = request[source_field] is True
        if python_module:
            valid_source = valid_module_name(request[source_field])
        elif uses_operand:
            valid_source = request[source_field] in ("", "-")
        valid = (not intake_only and request.keys() <= {*required, "arguments", source_field}
                 and all(request.get(field) is True for field in required)
                 and valid_source
                 and (not uses_operand or request[source_field] == "-" or not request.get("arguments")))
    elif shell_source:
        required = ("download", "interactive", "split_output")
        fields = {"shell_stdin", "shell_name"} if shell_stdin else {"shell_command"}
        arguments = request.get("arguments")
        valid_source = (valid_shell_stdin(shell, request.get("shell_name"), arguments)
                        if shell_stdin else shell in ("fish", "php") or bool(arguments))
        valid = (not intake_only and request.keys() <= {*required, "arguments", *fields}
                 and all(request.get(field) is True for field in required)
                 and shell in ("bash", "dash", "zsh", "fish", "php") and valid_source)
    elif terminal_console:
        console_field = ("fish_repl" if fish_console else "zsh_repl" if zsh_console
                         else "ruby_repl" if ruby_console else "node_repl")
        valid = (not intake_only and request.keys() == {"download", "interactive", console_field, "rows", "columns"}
                 and all(request[field] is True for field in ("download", "interactive", console_field))
                 and valid_dimensions(request["rows"], request["columns"]))
    elif project_runtime is not None:
        required = ("download", "interactive", f"{project_runtime}_project")
        if project_runtime == "node":
            required += ("split_output",)
        valid = (not intake_only and request.keys() <= {*required, "arguments", "terminal_selection", "split_output"}
                 and all(request.get(field) is True for field in required)
                 and isinstance(identity, str) and FILE_IDENTITY.fullmatch(identity))
    elif node_source:
        required = ("download", "interactive", "split_output")
        source_field = "node_stdin" if node_stdin else "node_command"
        source_mode = request[source_field]
        valid = (not intake_only and all(request.get(field) is True for field in required)
                 and request.keys() <= {*required, "arguments", source_field, "node_module"}
                 and source_mode in (("", "-") if node_stdin else ("eval", "print"))
                 and ("node_module" not in request or request["node_module"] is True
                      and (node_stdin or source_mode == "eval"))
                 and (not node_stdin or source_mode == "-" or not request.get("arguments")))
    elif perl_source or ruby_source:
        required = ("download", "interactive", "split_output")
        runtime = "ruby" if ruby_source else "perl"
        from_stdin = ruby_stdin if ruby_source else perl_stdin
        source_field = f"{runtime}_{'stdin' if from_stdin else 'command'}"
        source_mode = request[source_field]
        if from_stdin:
            mode_valid = source_mode in ("", "-") and (source_mode == "-" or not request.get("arguments"))
        else:
            mode_valid = source_mode is True if ruby_source else source_mode in ("e", "E")
        valid = (not intake_only and request.keys() <= {*required, "arguments", source_field}
                 and all(request.get(field) is True for field in required)
                 and mode_valid)
    elif intake_viewer:
        valid = (request.keys() <= {"application", "intake_document", "document_selection", "document", "interactive",
                                    "graphical", "viewer_ready", "x11"}
                 and isinstance(name, str) and APPLICATION.fullmatch(name) and request.get("document") is True
                 and ("viewer_ready" not in request or request["viewer_ready"] is True and request.get("graphical") is True)
                 and isinstance(intake_document, str) and isinstance(document_selection, str)
                 and FILE_IDENTITY.fullmatch(document_selection))
    elif intake_only:
        valid = (request.keys() <= {"download", "intake_path", "arguments", "terminal_selection", "split_output", "x11",
                                    "intake_shell", "document_count", *SCRIPT_OPERANDS, *IO_OPTIONS}
                 and request.get("download") is True and isinstance(intake_path, str)
                 and ("terminal_selection" not in request or request.get("interactive") is True
                      and isinstance(identity, str) and FILE_IDENTITY.fullmatch(identity))
                 and ("intake_shell" not in request or intake_shell is True and identity is not None
                      and split_output is True and operand_field is None))
    elif download:
        valid = (request.keys() <= {"download", "arguments", "split_output", "terminal_selection", "ordinary_kind", "x11",
                                    "document_count", *SCRIPT_OPERANDS, *IO_OPTIONS}
                 and request["download"] is True
                 and ("terminal_selection" not in request or operand_field is not None or ordinary_kind is not None)
                 and ("ordinary_kind" not in request or isinstance(ordinary_kind, str) and ordinary_kind in ORDINARY_ROUTES
                      and operand_field is None and isinstance(identity, str) and FILE_IDENTITY.fullmatch(identity)
                      and (request.get("interactive") is True or ordinary_kind == "elf" and request.get("graphical") is True)))
    else:
        valid = (request.keys() <= {"application", "x11", "document_count", *IO_OPTIONS} and isinstance(name, str)
                 and APPLICATION.fullmatch(name))
    document_count = request.get("document_count", int(request.get("document") is True))
    if (not valid or not valid_arguments(request.get("arguments", []))
            or any(request.get(key, True) is not True for key in IO_OPTIONS)
            or ("document_count" in request and (type(document_count) is not int or document_count != 2
                                                 or request.get("document") is not True))
            or ("x11" in request and (request["x11"] is not True or request.get("graphical") is not True))
            or ("split_output" in request and (split_output is not True or request.get("interactive") is not True))
            or (operand_field is not None and (len(operand_fields) != 1 or request[operand_field] is not True
                                               or split_output is not True or not isinstance(identity, str)
                                               or not FILE_IDENTITY.fullmatch(identity)))
            or {"interactive", "graphical"} <= request.keys()):
        block("invalid_request")
        return
    try:
        admitted_policy = read_policy()
    except (OSError, ValueError, RuntimeError):
        block("launch_policy_unavailable")
        return
    filesystem, volume, catalog, applications, download_app = admitted_policy

    def check_launch_policy():
        try:
            current = read_policy()
        except (OSError, ValueError, RuntimeError) as error:
            raise LaunchAuthorizationRejected("launch_policy_unavailable") from error
        if current != admitted_policy:
            raise LaunchAuthorizationRejected("launch_policy_changed")

    app = download_app if download else applications.get(name)
    if app is None or uid == os.getuid() or uid not in app["uids"] or uid in app.get("pending_uids", ()):
        block("request_not_authorized")
        return
    intake = download_app.get("intakes", {}).get(str(uid)) if intake_only else None
    if intake_only and (intake is None or filesystem is None or uid in download_app.get("pending_uids", ())):
        block("request_not_authorized")
        return
    if intake_viewer != ("intake_document" in app):
        block("intake_document_not_allowed")
        return
    event["openedr_containment_application"] = "downloaded file" if download else name
    script_input = ()
    script_operand = SCRIPT_OPERANDS.get(operand_field)
    if script_operand is not None:
        event["openedr_containment_interpreter"] = script_operand
    if operand_field == "java_operand":
        event["openedr_containment_application"] = "Java archive"
    if python_source:
        script_operand = "python3.13"
    if python_module:
        event["openedr_containment_application"] = "Python module"
        event["openedr_python_module"] = request["python_module"]
        script_input = ("module", request["python_module"])
    elif python_console:
        event["openedr_containment_application"] = "Python console"
        script_input = ("console", request["python_repl"])
    elif python_source:
        event["openedr_containment_application"] = "Python standard input" if python_stdin else "Python command"
        script_input = ("stdin", request["python_stdin"]) if python_stdin else ("command",)
    elif shell_source:
        source_name = "PHP" if shell == "php" else "Shell"
        event["openedr_containment_application"] = f"{source_name} {'standard input' if shell_stdin else 'command'}"
        event["openedr_containment_interpreter"] = shell
        script_operand = shell
        script_input = ("stdin", request["shell_name"]) if shell_stdin else ("command",)
    elif node_console:
        event["openedr_containment_application"] = "Node.js console"
        script_operand = "node"
        script_input = ("console",)
    elif project_runtime is not None:
        event["openedr_containment_application"] = f"{PROJECT_FORMATS[project_runtime].label} project"
        event["openedr_containment_interpreter"] = project_runtime
        script_operand = project_runtime
    elif node_source:
        event["openedr_containment_application"] = "Node.js standard input" if node_stdin else "Node.js command"
        event["openedr_containment_interpreter"] = "node"
        script_operand = "node"
        input_type = "module" if request.get("node_module") else "commonjs"
        script_input = ("stdin", request["node_stdin"], input_type) if node_stdin else (
            "command", request["node_command"], input_type,
        )
    elif perl_source:
        event["openedr_containment_application"] = "Perl standard input" if perl_stdin else "Perl command"
        event["openedr_containment_interpreter"] = "perl"
        script_operand = "perl"
        script_input = ("stdin", request["perl_stdin"]) if perl_stdin else ("command", request["perl_command"])
    elif ruby_console:
        event["openedr_containment_application"] = "Ruby console"
        script_operand = "ruby"
        script_input = ("console",)
    elif fish_console:
        event["openedr_containment_application"] = "Fish console"
        event["openedr_containment_interpreter"] = "fish"
        script_operand = "fish"
        script_input = ("console",)
    elif zsh_console:
        event["openedr_containment_application"] = "Zsh console"
        event["openedr_containment_interpreter"] = "zsh"
        script_operand = "zsh"
        script_input = ("console",)
    elif ruby_source:
        event["openedr_containment_application"] = "Ruby standard input" if ruby_stdin else "Ruby command"
        event["openedr_containment_interpreter"] = "ruby"
        script_operand = "ruby"
        script_input = ("stdin", request["ruby_stdin"]) if ruby_stdin else ("command",)
    requested = request.keys() & set(IO_OPTIONS)
    for key in IO_OPTIONS:
        if key in requested and not (app.get(key, False) or uid in app.get(f"{key}_uids", ())):
            block(f"{key}_not_allowed")
            return
    if document_count:
        event["openedr_containment_document_count"] = document_count
    timeout = LAUNCH_TIMEOUT
    if "graphical" in requested:
        duration_field = "viewer_session_seconds" if intake_viewer else "graphical_session_seconds"
        timeout = app.get(duration_field, LAUNCH_TIMEOUT)
    options = SimpleNamespace(
        catalog=catalog, arguments=request.get("arguments", app["arguments"]),
        audit_sink=audit_sink,
        check_launch_policy=check_launch_policy,
        timeout=timeout,
        catalog_target=download_app.get("catalog_target"),
        x11=("graphical" in requested and (request.get("x11", False) or app.get("x11", False)
                                         or uid in app.get("x11_uids", ()))),
        script_operand=script_operand, script_input=script_input,
        allow_python=app.get("python", False) or uid in app.get("python_uids", ()),
        allow_node=app.get("node", False) or uid in app.get("node_uids", ()),
        allow_perl=app.get("perl", False) or uid in app.get("perl_uids", ()),
        allow_ruby=app.get("ruby", False) or uid in app.get("ruby_uids", ()),
        allow_zsh=app.get("zsh", False) or uid in app.get("zsh_uids", ()),
        allow_java=uid in app.get("java_uids", ()),
        allow_php=app.get("php", False) or uid in app.get("php_uids", ()),
        allow_fish=uid in app.get("fish_uids", ()),
        allow_shell_tools=app.get("shell_tools", False) or uid in app.get("shell_tools_uids", ()),
    )
    if ordinary_kind == "elf" or download and intake_only and operand_field is None:
        try:
            options.appimage_limit, options.appimage_tmp_size = appimage_limits()
        except ValueError:
            block("invalid_appimage_limits")
            return
    if python_console or terminal_console:
        options.timeout = CONSOLE_TIMEOUT
    if ((python_source and not options.allow_python) or (node_source and not options.allow_node)
            or (perl_source and not options.allow_perl) or (ruby_source and not options.allow_ruby)
            or (operand_field == "java_operand" and not options.allow_java)
            or ((operand_field == "php_operand" or shell_source and shell == "php") and not options.allow_php)
            or ((operand_field == "fish_operand" or fish_console or shell_source and shell == "fish")
                and not options.allow_fish)
            or ((zsh_console or shell_source and shell == "zsh") and not options.allow_zsh)):
        block("interpreter_not_allowed")
        return
    try:
        write_record({
            **event, "openedr_event": "executable.launch_requested", "openedr_event_id": uuid.uuid4().hex,
        }, sink=audit_sink)
    except OSError:
        block("audit_unavailable")
        return
    if ruby_console or zsh_console or fish_console:
        @contextmanager
        def console_streams():
            connection.settimeout(3)
            connection.sendall(TERMINAL_READY)
            with receive_descriptors(connection, TERMINAL_READY, 1) as (channel,), \
                    socket_terminal((request["rows"], request["columns"]), channel) as streams:
                yield streams
        options.console_streams = console_streams
    elif node_console:
        options.console_streams = lambda: private_terminal(
            (request["rows"], request["columns"]), lambda master: send_descriptors(connection, TERMINAL_READY, master),
        )
    if request.get("viewer_ready"):
        def announce_ready():
            connection.settimeout(3)
            connection.sendall(VIEWER_READY)

        options.announce_ready = announce_ready
    if not download:
        options.execution_volume = filesystem, volume
        options.contain_only = app.get("contain_only", False)
        options.program = Path(filesystem) / app["program"]
        options.require_trusted = intake_viewer
    # Intake snapshots change filesystem credentials. Establish the session
    # while the broker can still write its own kernel loginuid.
    if os.environ.get("OPENEDR_CONTAINMENT_AUDIT") == "1":
        session_id = start_audit_session(os.getuid())
        if session_id is not None:
            event["openedr_containment_audit_session"] = session_id
    exported = None

    # EOF or additional control data ends the session. Input EOF arrives on the pipe.
    def cancelled():
        return bool(select.select([connection], [], [], 0)[0])

    with ExitStack() as stack:
        launch_io = {"libraries": app.get("libraries", ()), "cancelled": cancelled}
        if intake_viewer:
            try:
                selected = stack.enter_context(intake_snapshot(filesystem, volume, intake, intake_document, uid,
                                                               identity=document_selection, limit=DOCUMENT_LIMIT))
                if not matches_document_format(selected, intake_document, app["intake_document"]):
                    raise ValueError("Unsupported intake document")
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                block("invalid_document")
                return
            launch_io["documents"] = (selected.fileno(),)
        elif intake_only:
            try:
                snapshot = stack.enter_context(intake_snapshot(
                    filesystem, volume, intake, intake_path, uid, identity=identity, require_executable=intake_shell,
                    appimage_limit=getattr(options, "appimage_limit", 0),
                ))
                if intake_shell:
                    fd = snapshot.fileno()
                    if not os.pread(fd, 4, 0).startswith((b"#!", b"\x7fELF")):
                        if not valid_shell_text(os.pread(fd, STDIN_SOURCE_LIMIT + 1, 0)):
                            raise ValueError("Unsupported protected shell text")
                        options.script_operand = "bash"
            except AppImageSizeLimit:
                block("appimage_size_limit")
                return
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                block("invalid_download_intake")
                return
            if operand_field == "node_operand" and Path(intake_path).suffix == ".mjs":
                options.script_input = ("esm-file",)
        if download or requested:
            client_io = requested - {"document"} if intake_viewer else requested
            if not terminal_console and (client_io or not intake_only):
                send_message(connection, IO_READY)

        if download and not intake_only:
            try:
                if python_console:
                    snapshot = stack.enter_context(sealed_snapshot("openedr-python-console", (PYTHON_CONSOLE_SOURCE,)))
                elif node_console:
                    snapshot = stack.enter_context(sealed_snapshot("openedr-node-console", (NODE_CONSOLE_SOURCE,)))
                elif ruby_console:
                    snapshot = stack.enter_context(sealed_snapshot("openedr-ruby-console", (RUBY_CONSOLE_SOURCE,)))
                elif zsh_console:
                    snapshot = stack.enter_context(sealed_snapshot("openedr-zsh-console", (ZSH_CONSOLE_SOURCE,)))
                elif fish_console:
                    snapshot = stack.enter_context(sealed_snapshot("openedr-fish-console", (FISH_CONSOLE_SOURCE,)))
                elif operand_field is not None or ordinary_kind is not None:
                    snapshot, path = stack.enter_context(receive_ordinary_selection(
                        connection, folders=app.get("folders", {}).get(str(uid), ()), uid=uid,
                        identity=identity, kind=ordinary_kind,
                        appimage_limit=getattr(options, "appimage_limit", 0),
                    ))
                    if operand_field == "node_operand" and Path(path).suffix == ".mjs":
                        options.script_input = ("esm-file",)
                else:
                    limit = MAX_EXECUTABLE_SIZE
                    if python_module:
                        limit = MODULE_LIMIT
                    elif project_runtime is not None:
                        limit = PROJECT_LIMIT
                        directory, = stack.enter_context(receive_descriptors(connection, b"J", 1))
                        location = f"/proc/self/fd/{directory}"
                        root = os.readlink(location)
                        info = os.fstat(directory)
                        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
                                or root not in app.get(f"{project_runtime}_projects", {}).get(str(uid), ())):
                            raise ValueError("Project directory is outside the enrolled scope")
                    elif python_source or shell_source or node_source or perl_source or ruby_source:
                        limit = (STDIN_SOURCE_LIMIT if python_stdin or shell_stdin or node_stdin or perl_stdin or ruby_stdin
                                 else COMMAND_SOURCE_LIMIT)
                    snapshot = stack.enter_context(receive_snapshot(
                        connection, limit=limit, name="openedr-download", timeout=DOWNLOAD_TIMEOUT,
                    ))
                    if project_runtime is not None:
                        entry, files = read_project(snapshot, runtime=project_runtime)
                        verify_project_members(connection, directory, root, uid, entry, identity, files)
                        if os.readlink(location) != root or file_identity(os.fstat(directory)) != file_identity(info):
                            raise ValueError("Project directory changed before launch")
                        options.script_input = ("project", entry, files)
                        event[f"openedr_{project_runtime}_project_entry"] = entry
                    elif shell_source or node_source or perl_source or ruby_source:
                        fd = snapshot.fileno()
                        size = os.fstat(fd).st_size
                        source = os.pread(fd, size, 0)
                        if len(source) != size or b"\0" in source:
                            raise ValueError("Invalid sealed command source")
                        source.decode("utf-8")
            except AppImageSizeLimit:
                block("appimage_size_limit")
                return
            except (OSError, ValueError):
                block("invalid_download")
                return
        if "document" in requested and not intake_viewer:
            try:
                launch_io["documents"] = tuple(
                    stack.enter_context(receive_snapshot(
                        connection, limit=DOCUMENT_LIMIT, name="openedr-document", timeout=3,
                    )).fileno()
                    for _ in range(document_count)
                )
            except (OSError, ValueError):
                block("invalid_document")
                return
        if "interactive" in requested and not terminal_console:
            try:
                launch_io["streams"] = stack.enter_context(receive_pipes(connection, split_output=split_output))
            except (OSError, ValueError):
                block("invalid_interactive_streams")
                return
        if "graphical" in requested:
            try:
                fd, = stack.enter_context(receive_descriptors(connection, b"W", 1))
                validate_host_display(fd, uid)
                launch_io["display"] = fd
            except (OSError, ValueError):
                block("invalid_graphical_display")
                return
        if (ordinary_kind == "elf" and requested == {"graphical"} and not options.x11
                and not options.arguments):
            try:
                approval = desktop_native_approval(
                    snapshot, app.get("desktop_native", {}).get(str(uid), {}), options.catalog, options.catalog_target,
                )
                if approval is not None:
                    digest, catalog_digest, local_digest = approval
                    check_launch_policy()
                    verify_startup_catalog(options.catalog, catalog_digest, local_expected=local_digest,
                                           target=options.catalog_target)
                    event.update(openedr_executable_sha256=digest, openedr_executable_verdict="trusted",
                                 openedr_executable_catalog_sha256=catalog_digest)
                    report(event, "approved", "catalog_trusted")
            except AuditUnavailable:
                block("audit_unavailable")
                return
            except LaunchAuthorizationRejected as error:
                block(str(error))
                return
            except (OSError, ValueError, RuntimeError):
                block("native_application_unavailable")
                return
            if approval is not None:
                with suppress(BrokenPipeError, ConnectionResetError):
                    send_message(connection, {**reply, "exit_code": 0, "native_digest": digest,
                                              "native_catalog": catalog_digest})
                return
        target = None
        if "export" in requested:
            try:
                directory = stack.enter_context(tempfile.TemporaryDirectory(dir=EXPORT_DIRECTORY))
                target = Path(directory) / EXPORT_NAME
                target.touch(mode=0o600, exist_ok=False)
            except OSError:
                block("export_unavailable")
                return
            launch_io["export"] = directory
        try:
            if download:
                code = launch_download(snapshot, options, event, reporter=report, **launch_io)
            else:
                code = launch(options, event, delegated=True, reporter=report, **launch_io)
        except AuditUnavailable:
            block("audit_unavailable")
            return
        except (OSError, ValueError, RuntimeError):
            block("launch_failed")
            return
        if target is not None and code == 0 and reply.get("decision") == "isolated":
            try:
                data = read_export(target)
                check_launch_policy()
                verify_startup_catalog(
                    options.catalog, event["openedr_executable_catalog_sha256"],
                    local_expected=event.get("openedr_executable_local_blocks_sha256"),
                    target=options.catalog_target,
                )
            except LaunchAuthorizationRejected as error:
                denied = {**event, "openedr_event": EXPORT_DENIED_EVENT, "openedr_event_id": uuid.uuid4().hex}
                reason = str(error)
                try:
                    emit(denied, "blocked", reason, sink=audit_sink)
                except OSError:
                    reason = "audit_unavailable"
                else:
                    reply["event_id"] = denied["openedr_event_id"]
                reply.update(decision="blocked", reason=reason)
                code = LAUNCH_FAILED
            except (ValueError, OSError):
                reply["reason"] = "export_unavailable"
                code = LAUNCH_FAILED
            else:
                exported = data
                reply["export_size"] = len(exported)
    try:
        send_message(connection, {**reply, "exit_code": code})
    except (BrokenPipeError, ConnectionResetError):
        if reply.get("reason") not in ("client_disconnected", "graphical_display_disconnected", "operator_stopped"):
            raise
        return
    if exported is not None and connection.recv(1) == b"E":
        connection.sendall(exported)


def service_main(*, intake_only=False):
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        print("Launch service requires a dedicated unprivileged account", file=sys.stderr)
        return 1
    try:
        if intake_only:
            clear_ambient()
        with socket.socket(fileno=0) as connection:
            if connection.family != socket.AF_UNIX or connection.type != socket.SOCK_STREAM:
                return 1
            service(connection, intake_only=intake_only, audit_sink=submit)
    except OSError:
        return 1
    return 0


def forward_input(fd):
    with suppress(OSError), os.fdopen(fd, "wb") as output:
        while data := os.read(sys.stdin.fileno(), 4096):
            output.write(data)
            output.flush()


def plain_text(text):
    return "".join(char if char.isprintable() or char in "\n\t" else "?" for char in text)


def print_output(text):
    sys.stdout.write(plain_text(text))
    sys.stdout.flush()


class OutputPipeClosed(Exception):
    """A caller's output destination closed before delivery."""


def write_split_output(fd, chunks, stopped, failures):
    writable = select.poll()
    writable.register(fd, select.POLLOUT)
    try:
        while (data := chunks.get()) is not None and not stopped.is_set():
            remaining = memoryview(data)
            while remaining and not stopped.is_set():
                try:
                    written = os.write(fd, remaining)
                except BlockingIOError:
                    writable.poll(50)
                else:
                    remaining = remaining[written:]
    except BrokenPipeError:
        failures.put(OutputPipeClosed())
    except OSError as error:
        failures.put(error)
    finally:
        os.close(fd)


def forward_split_output(output_fds):
    poll = select.poll()
    sources = {}
    workers = []
    stopped = threading.Event()
    failures = queue.SimpleQueue()
    remaining = OUTPUT_LIMIT
    try:
        for source, output in zip(output_fds, (sys.stdout, sys.stderr), strict=True):
            target = output.fileno()
            poll.register(source, select.POLLIN)
            poll.register(target, 0)  # Error and hangup events are reported even between writes.
            chunks = queue.SimpleQueue()
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            sources[source] = chunks, decoder
            fd = os.dup(target)  # Keep the caller's descriptor flags and file position semantics.
            worker = threading.Thread(target=write_split_output, args=(fd, chunks, stopped, failures), daemon=True)
            workers.append((worker, chunks))
            try:
                worker.start()
            except RuntimeError as error:
                os.close(fd)
                raise OSError("Could not start the output writer") from error
        # The shared input limit also bounds queued output. Slow user destinations
        # must not keep the broker's pipes or the other destination from progressing.
        while sources or any(worker.is_alive() for worker, _ in workers):
            if not failures.empty():
                raise failures.get_nowait()
            for fd, events in poll.poll(50):
                if fd not in sources:
                    if events & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
                        raise OutputPipeClosed
                    continue
                chunks, decoder = sources[fd]
                data = os.read(fd, min(4096, remaining + 1))
                if len(data) > remaining:
                    return False
                remaining -= len(data)
                text = plain_text(decoder.decode(data, final=not data))
                if text:
                    chunks.put(text.encode("utf-8"))
                if not data:
                    chunks.put(None)
                    poll.unregister(fd)
                    del sources[fd]
        if not failures.empty():
            raise failures.get_nowait()
        return True
    finally:
        stopped.set()
        for _, chunks in workers:
            chunks.put(None)


def exchange_pipes(connection, *, input_enabled=True, split_output=False):
    if split_output and (sys.stdout is None or sys.stderr is None):
        raise OutputPipeClosed
    with ExitStack() as readers, ExitStack() as input_owner:
        input_read, input_write = os.pipe2(os.O_CLOEXEC)
        input_owner.callback(os.close, input_write)
        outputs = []
        with ExitStack() as transferred:
            transferred.callback(os.close, input_read)
            descriptors = array.array("i", [input_read])
            for _ in range(2 if split_output else 1):
                output_read, output_write = os.pipe2(os.O_CLOEXEC)
                readers.callback(os.close, output_read)
                transferred.callback(os.close, output_write)
                outputs.append(output_read)
                descriptors.append(output_write)
            tag = b"S" if split_output else b"I"
            if connection.sendmsg([tag], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors)]) != 1:
                raise OSError("Could not send interactive pipes")
        if input_enabled:
            # The input thread owns the write end and can signal EOF while output is still active.
            worker = threading.Thread(target=forward_input, args=(input_write,), daemon=True)
            worker.start()
            input_owner.pop_all()
        else:
            input_owner.close()
        if split_output:
            try:
                complete = forward_split_output(outputs)
            except OutputPipeClosed:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
                raise
            if not complete:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
            return complete
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        remaining = OUTPUT_LIMIT
        while data := os.read(outputs[0], min(4096, remaining + 1)):
            if len(data) > remaining:
                connection.shutdown(socket.SHUT_RDWR)
                return False
            remaining -= len(data)
            print_output(decoder.decode(data))
        print_output(decoder.decode(b"", final=True))
        return True


def validate_reply(reply, export_requested, native_requested=False):
    fields = {"decision", "reason", "event_id", "exit_code"}
    if not isinstance(reply, dict):
        raise ValueError("Invalid launch result")
    if native_requested and reply.get("decision") == "approved":
        if (set(reply) != fields | {"native_digest", "native_catalog"} or reply.get("reason") != "catalog_trusted"
                or type(reply.get("exit_code")) is not int or reply["exit_code"] != 0
                or not isinstance(reply.get("event_id"), str) or not re.fullmatch(r"[a-f0-9]{32}", reply["event_id"])
                or any(not isinstance(reply.get(key), str) or not SHA256.fullmatch(reply[key])
                       for key in ("native_digest", "native_catalog"))):
            raise ValueError("Invalid native desktop approval")
        return
    if export_requested and reply.get("decision") == "isolated" and reply.get("exit_code") == 0:
        fields.add("export_size")
    if (set(reply) != fields or reply["decision"] not in ("blocked", "isolated")
            or not isinstance(reply["reason"], str) or not re.fullmatch(r"[a-z_]{1,64}", reply["reason"])
            or not isinstance(reply["event_id"], str) or not re.fullmatch(r"[a-f0-9]{32}", reply["event_id"])
            or type(reply["exit_code"]) is not int or not 0 <= reply["exit_code"] <= 255):
        raise ValueError("Invalid launch result")
    if "export_size" in fields and (type(reply["export_size"]) is not int or not 0 <= reply["export_size"] <= DOCUMENT_LIMIT):
        raise ValueError("Invalid export size")


def client_main(args=None, *, input_enabled=True, expected_document=None, report_success=True, announce_viewer=False):
    if args is None:
        args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--match-graphical-intake":
        return match_graphical_intake(args[1])
    if len(args) == 2 and args[0] == "--match-graphical-open":
        return match_graphical_intake(args[1], ordinary=True)
    if len(args) == 2 and args[0] == "--match-desktop-open":
        return match_graphical_intake(args[1], ordinary=True, scripts=True)
    if len(args) == 2 and args[0] == "--match-desktop-activation":
        return match_graphical_intake(args[1], ordinary=True, scripts=True, documents=True)
    if len(args) == 3 and args[0] == "--run-desktop-document":
        return run_desktop_document(args[1], args[2])
    if len(args) == 4 and args[0] == "--run-desktop-graphical-document":
        return run_desktop_document(args[2], args[3], parent_pid=args[1])
    if len(args) in (2, 3) and args[0] == "--inspect-managed-file":
        return inspect_managed_file(args[-1], args[1] if len(args) == 3 else None)
    if len(args) == 2 and args[0] == "--match-file-manager-open":
        return select_terminal(args[1], file_manager=True)
    if len(args) == 2 and args[0] == "--match-terminal-open":
        return select_terminal(args[1])
    if len(args) in (2, 3) and args[0] == "--match-terminal-descriptor":
        return select_terminal(args[1], descriptor=True, activation_path=args[2] if len(args) == 3 else None)
    if len(args) == 3 and args[0] == "--run-terminal-native":
        return run_terminal_native(args[1], args[2])
    if len(args) == 3 and args[0] in ("--match-python-command", "--match-shell-command") and args[1:] == ["", "-1"]:
        return match_graphical_intake(None, ordinary=True, terminal=True, bash_operand=True)
    if len(args) >= 4 and args[0] == "--run-python-command" and args[1] == "" and args[3] == "--":
        return run_interpreter_source(args[2], args[4:])
    if len(args) >= 4 and args[0] in ("--run-node-eval", "--run-node-print") and args[1] == "" and args[3] == "--":
        return run_interpreter_source(args[2], args[4:], node_mode=args[0].removeprefix("--run-node-"))
    if args == ["--run-node-repl", "", "", "--"]:
        return run_pty_console("node")
    if args == ["--run-ruby-repl", "", "", "--"]:
        return run_pty_console("ruby")
    if args == ["--run-fish-repl", "", "", "--"]:
        return run_pty_console("fish")
    if args == ["--fish-console-digest"]:
        print(hashlib.sha256(FISH_CONSOLE_SOURCE).hexdigest())
        return 0
    if args == ["--run-zsh-repl", "", "", "--"]:
        return run_pty_console("zsh")
    if args == ["--zsh-console-digest"]:
        print(hashlib.sha256(ZSH_CONSOLE_SOURCE).hexdigest())
        return 0
    if args == ["--ruby-console-digest"]:
        print(hashlib.sha256(RUBY_CONSOLE_SOURCE).hexdigest())
        return 0
    if args == ["--node-console-digest"]:
        print(hashlib.sha256(NODE_CONSOLE_SOURCE).hexdigest())
        return 0
    if len(args) == 2 and args[0] == "--ruby-project-digest":
        return ruby_project_digest(args[1])
    if len(args) == 2 and args[0] == "--node-project-digest":
        route, identity = identify_terminal_selection(args[1], shell=True, bash_operand=True)
        if route == ORDINARY_BASH_OPERAND:
            result = run_node_project(args[1], identity, [], digest_only=True)
            if result is not None:
                return result
        print("Select a Node.js entry from the enrolled project root", file=sys.stderr)
        return LAUNCH_FAILED
    if len(args) >= 4 and args[1] == "" and args[3] == "--":
        if args[0] == "--run-ruby-command":
            return run_interpreter_source(args[2], args[4:], ruby=True)
        if args[0] == "--run-ruby-stdin" and args[2] in ("", "-"):
            if sys.stdin is None or sys.stdin.isatty():
                return LAUNCH_FAILED
            return run_interpreter_source(None, args[4:], stdin_operand=args[2], ruby=True)
        if args[0] in ("--run-perl-e", "--run-perl-E"):
            return run_interpreter_source(args[2], args[4:], perl_mode=args[0][-1])
        if args[0] == "--run-perl-stdin" and args[2] in ("", "-"):
            if sys.stdin is None or sys.stdin.isatty():
                print("Contained Perl program input requires a noninteractive input stream", file=sys.stderr)
                return LAUNCH_FAILED
            return run_interpreter_source(None, args[4:], stdin_operand=args[2], perl_mode="stdin")
        if args[0] == "--run-node-module-eval":
            return run_interpreter_source(args[2], args[4:], node_mode="eval", node_module=True)
        if args[0] in ("--run-node-stdin", "--run-node-module-stdin") and args[2] in ("", "-"):
            return run_interpreter_source(None, args[4:], stdin_operand=args[2], node_mode="stdin",
                                          node_module=args[0] == "--run-node-module-stdin")
    if len(args) >= 4 and args[0] in SHELL_COMMANDS and args[1] == "" and args[3] == "--":
        shell = SHELL_COMMANDS[args[0]]
        if len(args) == 4 and shell not in ("fish", "php"):
            return LAUNCH_FAILED
        return run_interpreter_source(args[2], args[4:], shell=shell)
    if len(args) >= 4 and args[0] in SHELL_STDIN and args[1] == "" and args[3] == "--":
        return run_interpreter_source(None, args[4:], stdin_operand=args[2], shell=SHELL_STDIN[args[0]])
    if len(args) >= 4 and args[0] == "--run-python-stdin" and args[1] == "" and args[3] == "--" and args[2] in ("", "-"):
        return run_interpreter_source(None, args[4:], stdin_operand=args[2])
    if len(args) >= 4 and args[0] == "--run-python-repl" and args[1] == "" and args[3] == "--" and args[2] in ("", "-"):
        return run_interpreter_source(None, args[4:], stdin_operand=args[2], console=True)
    if args == ["--python-console-digest"]:
        print(hashlib.sha256(PYTHON_CONSOLE_SOURCE).hexdigest())
        return 0
    if len(args) >= 4 and args[0] == "--run-python-module" and args[1] == "" and args[3] == "--":
        return run_workspace_python_module(args[2], args[4:])
    if len(args) == 2 and args[0] == "--python-module-digest":
        return run_workspace_python_module(args[1], [], digest_only=True)
    shell_checks = {"--match-shell-open": "shell", "--match-bash-operand": "operand", "--match-python-operand": "python-operand",
                    "--match-node-operand": "node-operand", "--match-perl-operand": "perl-operand",
                    "--match-ruby-operand": "ruby-operand", "--match-zsh-operand": "zsh-operand",
                    "--match-java-operand": "java-operand", "--match-fish-operand": "fish-operand",
                    "--match-php-operand": "php-operand",
                    "--match-stock-shell-operand": "stock-shell-operand",
                    "--match-bash-source": "source", "--match-bash-startup": "startup"}
    if len(args) == 3 and args[0] in shell_checks:
        if args[0] == "--match-stock-shell-operand":
            route = match_graphical_intake(None, ordinary=True, terminal=True, bash_operand=True)
            if route != 0:
                return route
            if args[2] == "-1":
                return LAUNCH_FAILED
        if args[2] == "-1" and shell_checks[args[0]] in {
            "python-operand", "node-operand", "perl-operand", "ruby-operand", "zsh-operand", "java-operand", "fish-operand", "php-operand",
        }:
            # An unsuccessful file open can only establish that the account has no enrollment.
            route = match_graphical_intake(args[1], ordinary=True, terminal=True, bash_operand=True)
            return TERMINAL_UNENROLLED if route == TERMINAL_UNENROLLED else LAUNCH_FAILED
        return select_shell(args[1], args[2], shell_checks[args[0]])
    shell_runs = {"--run-shell-selection": None, "--run-bash-operand": "--bash-operand", "--run-dash-operand": "--dash-operand",
                  "--run-python-operand": "--python-operand", "--run-node-operand": "--node-operand",
                  "--run-perl-operand": "--perl-operand", "--run-ruby-operand": "--ruby-operand",
                  "--run-zsh-operand": "--zsh-operand", "--run-java-operand": "--java-operand",
                  "--run-fish-operand": "--fish-operand", "--run-php-operand": "--php-operand"}
    if len(args) >= 4 and args[0] in shell_runs and args[3] == "--":
        return run_shell_selection(args[2], args[1], args[4:], operand_option=shell_runs[args[0]])
    if len(args) in (2, 3) and args[0] == "--match-desktop-descriptor":
        activation_path = args[2] if len(args) == 3 else None
        return match_graphical_intake(args[1], ordinary=True, descriptor=True, activation_path=activation_path)
    if args == ["--query-graphical-intake"]:
        try:
            directory = query_graphical_intake()
        except (OSError, ValueError, RecursionError):
            return LAUNCH_FAILED
        print(json.dumps(None if directory is None else str(directory)))
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", nargs="?", help="application name from the administrator's launch policy")
    parser.add_argument("--download", type=Path, help="run a selected local executable in containment")
    parser.add_argument("--argument", action="append", metavar="VALUE",
                        help="pass one literal argument to a selected download (repeatable)")
    download_source = parser.add_mutually_exclusive_group()
    download_source.add_argument("--intake-only", action="store_true", help="use the protected intake for a selected download")
    download_source.add_argument("--ordinary-download", action="store_true",
                                 help="require a native executable from an account's managed folder")
    download_source.add_argument("--ordinary-script", action="store_true",
                                 help="require an executable script from an account's managed folder")
    parser.add_argument("--terminal-selection", help=argparse.SUPPRESS)
    parser.add_argument("--intake-shell", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--split-output", action="store_true", help=argparse.SUPPRESS)
    operand_options = parser.add_mutually_exclusive_group()
    for field in SCRIPT_OPERANDS:
        operand_options.add_argument(f"--{field.replace('_', '-')}", dest="operand_field", action="store_const", const=field,
                                     help=argparse.SUPPRESS)
    display_mode = parser.add_mutually_exclusive_group()
    display_mode.add_argument("--interactive", action="store_true", help="connect standard input and plain-text output")
    display_mode.add_argument("--graphical", action="store_true", help="open a nested window in a local Wayland session")
    parser.add_argument("--x11", action="store_true", help="use a private X11 display with --graphical")
    document_source = parser.add_mutually_exclusive_group()
    document_source.add_argument("--document", type=Path, action="append", default=[],
                                 help="provide a read-only copy of a selected local file (up to twice)")
    document_source.add_argument("--intake-document", type=Path, help="open a protected intake document with an approved viewer")
    parser.add_argument("--export", type=Path, help="save a successful export as a new file")
    options = parser.parse_args(args)
    if len(options.document) > 2:
        parser.error("Select at most two documents")
    if options.x11 and not options.graphical:
        parser.error("--x11 requires --graphical")
    if (options.application is None) == (options.download is None):
        parser.error("Choose an enrolled application or use --download FILE")
    if options.intake_only and options.download is None:
        parser.error("--intake-only requires --download FILE")
    if options.intake_document is not None and (options.application is None or options.export is not None):
        parser.error("--intake-document requires a named viewer and does not support export")
    if options.ordinary_download and (options.download is None or not (options.graphical or options.interactive)):
        parser.error("--ordinary-download requires --download FILE with --graphical or --interactive")
    if options.ordinary_script and (options.download is None or not options.interactive):
        parser.error("--ordinary-script requires --interactive --download FILE")
    if options.split_output and (options.download is None or not options.interactive):
        parser.error("--split-output requires --interactive --download FILE")
    if options.operand_field and (not options.split_output or options.terminal_selection is None
                                 or not (options.ordinary_script or options.intake_only)):
        parser.error("Invalid script operand selection")
    if options.intake_shell and (not options.intake_only or not options.split_output
                                 or options.terminal_selection is None or options.operand_field is not None):
        parser.error("Invalid protected shell selection")
    if options.terminal_selection is not None and (not FILE_IDENTITY.fullmatch(options.terminal_selection)
            or not (options.intake_only and options.interactive or options.ordinary_download or options.ordinary_script)):
        parser.error("Invalid managed file selection")
    if options.application is not None and not APPLICATION.fullmatch(options.application):
        parser.error("Use a lowercase application name with letters, digits, and hyphens")
    if options.argument is not None:
        if options.download is None or ((options.ordinary_download or options.ordinary_script)
                                       and options.terminal_selection is None):
            parser.error("--argument requires an explicit --download launch")
        if not valid_arguments(options.argument):
            parser.error(f"Use up to {MAX_ARGUMENTS} UTF-8 arguments of at most {MAX_ARGUMENT_BYTES} bytes each")
    try:
        documents = []
        download = None
        intake_path = None
        intake_document = None
        document_selection = None
        ordinary_kind = None
        if options.download is not None:
            if options.intake_only:
                intake_path = str(options.download.absolute())
            elif options.ordinary_download or options.ordinary_script:
                if not options.operand_field:
                    ordinary_kind = "script" if options.ordinary_script else "elf"
            else:
                try:
                    download = read_local_file(options.download, MAX_EXECUTABLE_SIZE)
                except PermissionError:
                    intake_path = str(options.download.absolute())
                except (OSError, ValueError):
                    print("Could not read a regular program up to 32 MiB", file=sys.stderr)
                    return LAUNCH_FAILED
        if options.document:
            try:
                documents = [read_local_file(path, DOCUMENT_LIMIT) for path in options.document]
            except (OSError, ValueError):
                print("Could not read a regular document up to 8 MiB", file=sys.stderr)
                return LAUNCH_FAILED
        elif options.intake_document is not None:
            intake_document = options.intake_document.absolute()
            with open_terminal_selection(intake_document) as (resolved, _, _, metadata):
                if resolved != intake_document or metadata.st_size > DOCUMENT_LIMIT:
                    raise ValueError("Invalid protected intake document selection")
                document_selection = file_identity(metadata)
                if expected_document is not None and document_selection != expected_document:
                    raise ValueError("The desktop document changed before launch")
        with ExitStack() as stack:
            selection = None
            project = None
            selection_identity = options.terminal_selection
            if intake_path is None and (options.operand_field or ordinary_kind is not None):
                path = options.download.absolute()
                directory, stream, selection_identity = stack.enter_context(open_account_download(
                    str(path), route=ORDINARY_ROUTES.get(ordinary_kind), identity=selection_identity,
                ))
                selection = directory, stream.fileno()
                ruby_selection = options.operand_field == "ruby_operand" or ordinary_kind == "script"
                if ruby_selection and not documents and options.export is None:
                    project = capture_ruby_selection(path, directory, stream, selection_identity, stack,
                                                     direct=ordinary_kind == "script")
            connection = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            connection.settimeout(3)
            protected_intake = intake_path is not None or intake_document is not None
            broker_name = "protected intake" if protected_intake else "local launch"
            try:
                connection.connect(INTAKE_SOCKET_PATH if protected_intake else SOCKET_PATH)
                require_root_launch_peer(connection)
            except LaunchPeerError:
                print(f"OpenEDR {broker_name} broker identity check failed", file=sys.stderr)
                return LAUNCH_FAILED
            except PermissionError:
                print(f"OpenEDR {broker_name} broker access denied", file=sys.stderr)
                return LAUNCH_FAILED
            except OSError:
                print(f"OpenEDR {broker_name} broker unavailable", file=sys.stderr)
                return LAUNCH_FAILED
            request = {"download": True} if options.download is not None else {"application": options.application}
            if intake_path is not None:
                request["intake_path"] = intake_path
                if options.intake_shell:
                    request["intake_shell"] = True
            if intake_document is not None:
                request["intake_document"] = str(intake_document)
                request["document_selection"] = document_selection
            if selection_identity is not None:
                request["terminal_selection"] = selection_identity
            if project is not None:
                request["ruby_project"] = True
            elif ordinary_kind is not None:
                request["ordinary_kind"] = ordinary_kind
            if options.interactive:
                request["interactive"] = True
            if options.split_output:
                request["split_output"] = True
            if options.operand_field and project is None:
                request[options.operand_field] = True
            if options.graphical:
                request["graphical"] = True
            if options.x11:
                request["x11"] = True
            if announce_viewer:
                request["viewer_ready"] = True
            if documents or intake_document is not None:
                request["document"] = True
            if len(documents) == 2:
                request["document_count"] = 2
            if options.export is not None:
                request["export"] = True
            if options.argument is not None:
                request["arguments"] = options.argument
            send_message(connection, request)
            reply = receive_message(connection, LAUNCH_TIMEOUT + 10)
            if (options.download is not None or len(request) > 1) and reply == IO_READY:
                if project is not None:
                    archive, members = project
                    send_descriptors(connection, b"J", selection[0])
                    send_snapshot(connection, archive, DOWNLOAD_TIMEOUT)
                    send_descriptors(connection, b"F", *members)
                elif selection is not None:
                    send_descriptors(connection, b"B", *selection)
                if download is not None:
                    send_snapshot(connection, download, DOWNLOAD_TIMEOUT)
                for document in documents:
                    send_snapshot(connection, document, 3)
                if options.graphical:
                    try:
                        with connect_host_display() as fd:
                            send_descriptors(connection, b"W", fd)
                    except (OSError, ValueError):
                        print("Could not connect to the local Wayland session display", file=sys.stderr)
                        return LAUNCH_FAILED
                if options.interactive and not exchange_pipes(
                    connection, input_enabled=input_enabled, split_output=options.split_output,
                ):
                    # The shell's stderr reader can be the stalled destination.
                    if not options.split_output:
                        print("Contained application exceeded the 256 KiB output limit", file=sys.stderr)
                    return LAUNCH_FAILED
                response_timeout = LAUNCH_TIMEOUT + 10
                if options.graphical:
                    response_timeout = MAX_GRAPHICAL_SESSION + 20
                prefix = b""
                if announce_viewer:
                    connection.settimeout(LAUNCH_TIMEOUT + 10)
                    prefix = connection.recv(1)
                    if prefix == VIEWER_READY:
                        sys.stdout.buffer.write(VIEWER_READY)
                        sys.stdout.buffer.flush()
                        prefix = b""
                    elif prefix != b"{":
                        raise ValueError("Invalid graphical viewer response")
                    else:
                        response_timeout = 3
                reply = receive_message(connection, response_timeout, prefix=prefix)
            native_requested = (options.ordinary_download and options.graphical and not options.x11
                                and not documents and options.export is None and not options.argument)
            validate_reply(reply, options.export is not None, native_requested)
            if reply["decision"] == "approved":
                _, _, catalog, _, downloads = read_policy()
                digest = reply["native_digest"]
                program = downloads.get("desktop_native", {}).get(str(os.getuid()), {}).get(digest)
                if program is None:
                    raise ValueError("Desktop native approval was withdrawn")
                launcher = "/usr/bin/all-os-openedr-launch"
                os.execv(launcher, [launcher, "--require-native", "--catalog", catalog,
                                    "--expected-native-digest", digest, "--expected-native-catalog",
                                    reply["native_catalog"], program])
            if "export_size" in reply:
                try:
                    save_export(connection, options.export, reply["export_size"])
                except (OSError, ValueError):
                    print("Could not save the export as a new file", file=sys.stderr)
                    return LAUNCH_FAILED
    except KeyboardInterrupt:
        return 130
    except OutputPipeClosed:
        return 128 + signal.SIGPIPE
    except (OSError, ValueError, RuntimeError):
        print("Launch service unavailable or request refused", file=sys.stderr)
        return LAUNCH_FAILED
    if report_success or reply["decision"] == "blocked":
        print(f"{reply['decision']} {reply['reason']} {reply['event_id']}",
              file=sys.stderr if options.interactive or reply["decision"] == "blocked" else sys.stdout)
    return reply["exit_code"]
