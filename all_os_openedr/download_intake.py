"""Snapshot an enrolled caller's file from an IMA-managed intake."""

import ctypes
import fcntl
import hashlib
import os
import stat
from contextlib import contextmanager
from pathlib import Path

from .containment import IMMUTABLE_SEALS, MEMFD_NOEXEC
from .executable import MAX_EXECUTABLE_SIZE, file_version
from .ima_policy import select_filesystem


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


class CapabilityHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class CapabilityData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def check_call(result):
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def clear_ambient():
    libc = ctypes.CDLL(None, use_errno=True)
    check_call(libc.prctl(47, 4, 0, 0, 0))  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL


def set_filesystem_uid(libc, uid):
    libc.setfsuid(ctypes.c_uint(uid))
    if ctypes.c_uint(libc.setfsuid(ctypes.c_uint(-1))).value != uid:
        raise PermissionError("Unable to assume the requester's filesystem identity")


def relative_intake_path(filesystem, intake, requested):
    if not isinstance(requested, str) or "\0" in requested or not requested.startswith("/"):
        raise ValueError("Invalid intake file path")
    if any(part in ("", ".", "..") for part in requested.split("/")[1:]):
        raise ValueError("Invalid intake file path components")
    path = Path(requested)
    directory = Path(filesystem) / intake
    if not path.is_relative_to(directory) or path == directory:
        raise ValueError("The intake request needs a file below the directory")
    return os.fsencode(path.relative_to(filesystem))


def open_beneath(libc, directory, path, *, same_mount=True):
    if os.uname().machine not in {"x86_64", "aarch64"}:
        raise OSError("Unsupported architecture for the protected intake")
    # Linux openat2, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS, optionally RESOLVE_NO_XDEV.
    resolve = 0x08 | 0x04 | (0x01 if same_mount else 0)
    how = OpenHow(os.O_PATH | os.O_CLOEXEC, 0, resolve)
    return check_call(libc.syscall(437, directory, ctypes.c_char_p(path), ctypes.byref(how), ctypes.sizeof(how)))


def file_identity(metadata):
    values = (metadata.st_dev, metadata.st_ino, *file_version(metadata))
    return hashlib.sha256(repr(values).encode("ascii")).hexdigest()


@contextmanager
def open_terminal_selection(path, *, require_regular=True):
    resolved = Path(path).resolve(strict=True)
    libc = ctypes.CDLL(None, use_errno=True)
    parent = str(resolved.parent).removeprefix("/") or "."
    root = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        directory = open_beneath(libc, root, os.fsencode(parent), same_mount=False)
    finally:
        os.close(root)
    try:
        fd = open_beneath(libc, directory, os.fsencode(resolved.name), same_mount=False)
        try:
            metadata = os.fstat(fd)
            if require_regular and not stat.S_ISREG(metadata.st_mode):
                raise ValueError("The terminal selection must be a regular file")
            yield resolved, directory, fd, metadata
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def intake_mount_flags(root, device, intake):
    directory = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if os.fstat(directory).st_dev != device:
            raise ValueError("The intake mount was replaced")
        libc = ctypes.CDLL(None, use_errno=True)
        descriptor = open_beneath(libc, directory, os.fsencode(intake))
        try:
            if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise ValueError("The enrolled intake must be a directory")
            return os.fstatvfs(descriptor).f_flag
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


@contextmanager
def intake_source(filesystem, volume, intake, requested, uid):
    relative = relative_intake_path(filesystem, intake, requested)
    root, device, observed = select_filesystem(filesystem, require_filesystem_root=True)
    if str(root) != filesystem or str(observed) != volume:
        raise ValueError("The intake volume no longer matches its policy")
    libc = ctypes.CDLL(None, use_errno=True)
    original_uid = os.getuid()
    # VFS checks the filesystem UID. IMA still sees the broker's real UID.
    set_filesystem_uid(libc, uid)
    try:
        header = CapabilityHeader(0x20080522, 0)  # _LINUX_CAPABILITY_VERSION_3
        capabilities = (CapabilityData * 2)()
        check_call(libc.capset(ctypes.byref(header), ctypes.byref(capabilities)))
        directory = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if os.fstat(directory).st_dev != device:
                raise ValueError("The intake mount was replaced")
            descriptor = open_beneath(libc, directory, relative)
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_dev != device or before.st_uid != uid
                        or before.st_nlink != 1 or not before.st_mode & stat.S_IRUSR
                        or before.st_size > MAX_EXECUTABLE_SIZE):
                    raise ValueError("The selected intake file is unsuitable")
                source_fd = os.open(f"/proc/self/fd/{descriptor}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
                with os.fdopen(source_fd, "rb") as source:
                    yield source, before
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)
    finally:
        set_filesystem_uid(libc, original_uid)


@contextmanager
def intake_snapshot(filesystem, volume, intake, requested, uid, *, identity=None, limit=MAX_EXECUTABLE_SIZE,
                    require_executable=False):
    fd = os.memfd_create("openedr-intake", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MEMFD_NOEXEC)
    with os.fdopen(fd, "w+b") as snapshot:
        with intake_source(filesystem, volume, intake, requested, uid) as (source, before):
            if identity is not None and identity != file_identity(before):
                raise ValueError("The selected intake file changed before it was opened")
            if require_executable and not before.st_mode & stat.S_IXUSR:
                raise ValueError("The selected intake file must be executable by its owner")
            if before.st_size > limit:
                raise ValueError("The selected intake file exceeds its size limit")
            remaining = before.st_size
            while remaining:
                chunk = source.read(min(remaining, 65536))
                if not chunk:
                    raise ValueError("The intake file changed while being copied")
                snapshot.write(chunk)
                remaining -= len(chunk)
            after = os.fstat(source.fileno())
            if file_version(before) != file_version(after) or after.st_nlink != 1:
                raise ValueError("The intake file changed while being copied")
        snapshot.flush()
        snapshot.seek(0)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, IMMUTABLE_SEALS)
        yield snapshot
