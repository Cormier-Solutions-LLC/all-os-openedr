"""Capture and validate bounded projects without mounting their workspaces."""

import ctypes
import io
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .download_intake import file_identity, open_beneath


PROJECT_LIMIT = 8 * 1024 * 1024
FILE_LIMIT = 128
SCAN_LIMIT = 1024
PATH_LIMIT = 512
DEPTH_LIMIT = 16
RECORD = struct.Struct("!HI")


@dataclass(frozen=True)
class ProjectFormat:
    label: str
    marker: bytes
    scripts: tuple[str, ...]
    members: tuple[str, ...]
    required: str | None = None


JAVASCRIPT = (".js", ".cjs", ".mjs")
PROJECT_FORMATS = {
    "node": ProjectFormat("Node.js", b"openedr-node-project-v1\n", JAVASCRIPT, (*JAVASCRIPT, ".json"), "package.json"),
    "ruby": ProjectFormat("Ruby", b"openedr-ruby-project-v1\n", (".rb",), (".rb",)),
}


def valid_project_path(path):
    if not isinstance(path, str) or not path or not path.isprintable() or "\\" in path:
        return False
    try:
        if len(path.encode("utf-8")) > PATH_LIMIT:
            return False
    except UnicodeError:
        return False
    parts = path.split("/")
    return len(parts) <= DEPTH_LIMIT and all(part and not part.startswith(".") for part in parts)


def capture_project(root, directory, entry, identity, sources, *, runtime="node"):
    """Read user-owned project members through pinned, same-mount descriptors."""
    project = PROJECT_FORMATS[runtime]
    if not valid_project_path(entry) or not entry.endswith(project.scripts):
        raise ValueError(f"Choose a {project.label} project entry")
    files = {}
    descriptors = {}
    scanned = 0
    remaining = PROJECT_LIMIT - len(project.marker) - RECORD.size - len(entry.encode("utf-8"))
    libc = ctypes.CDLL(None, use_errno=True)
    uid = os.getuid()

    def collect(directory, name, path):
        nonlocal scanned, remaining
        scanned += 1
        if scanned > SCAN_LIMIT or not valid_project_path(path):
            raise ValueError(f"{project.label} project has too many entries or an unsupported path")
        pinned = open_beneath(libc, directory, os.fsencode(name))
        try:
            before = os.fstat(pinned)
            fd_path = f"/proc/self/fd/{pinned}"
            if stat.S_ISDIR(before.st_mode):
                scan_directory(fd_path, path, before)
            elif path.endswith(project.members):
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid or before.st_nlink != 1
                        or before.st_mode & (stat.S_ISUID | stat.S_ISGID)):
                    raise ValueError("Project sources must be ordinary files owned by the enrolled account")
                size = RECORD.size + len(path.encode("utf-8")) + before.st_size
                if size > remaining or len(files) == FILE_LIMIT:
                    raise ValueError(f"{project.label} project exceeds the snapshot limit")
                source = sources.enter_context(open(fd_path, "rb"))
                data = source.read(before.st_size + 1)
                after = os.fstat(source.fileno())
                if len(data) != before.st_size or file_identity(before) != file_identity(after):
                    raise ValueError(f"A {project.label} project source changed during capture")
                if path == entry and file_identity(before) != identity:
                    raise ValueError(f"The selected {project.label} entry changed before capture")
                files[path] = data
                descriptors[path] = source.fileno()
                remaining -= size
            observed = open_beneath(libc, directory, os.fsencode(name))
            try:
                if file_identity(before) != file_identity(os.fstat(observed)):
                    raise ValueError(f"A {project.label} project path changed during capture")
            finally:
                os.close(observed)
        finally:
            os.close(pinned)

    def scan_directory(location, path, before):
        if before.st_uid != uid:
            raise ValueError("Project directories must belong to the enrolled account")
        descriptor = os.open(location, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with os.scandir(descriptor) as listing:
                for item in listing:
                    if not item.name.startswith("."):
                        collect(descriptor, item.name, f"{path}/{item.name}" if path else item.name)
            if file_identity(before) != file_identity(os.fstat(descriptor)):
                raise ValueError(f"A {project.label} project directory changed during capture")
        finally:
            os.close(descriptor)

    location = f"/proc/self/fd/{directory}"
    if Path(os.readlink(location)) != root:
        raise ValueError(f"The enrolled {project.label} workspace is no longer current")
    scan_directory(location, "", os.fstat(directory))
    if Path(os.readlink(location)) != root:
        raise ValueError(f"The enrolled {project.label} workspace moved during capture")

    if entry not in files or project.required is not None and project.required not in files:
        raise ValueError(f"The {project.label} project is missing required source files")
    with io.BytesIO() as output:
        output.write(project.marker)
        entry_bytes = entry.encode("utf-8")
        output.write(RECORD.pack(len(entry_bytes), len(files)))
        output.write(entry_bytes)
        for path, data in sorted(files.items()):
            name = path.encode("utf-8")
            output.write(RECORD.pack(len(name), len(data)))
            output.write(name)
            output.write(data)
        return output.getvalue(), tuple(descriptors[path] for path in sorted(files))


def read_project(snapshot, *, runtime="node"):
    """Decode the same canonical format in the broker before any source runs."""
    project = PROJECT_FORMATS[runtime]
    if snapshot.seek(0, os.SEEK_END) > PROJECT_LIMIT:
        raise ValueError(f"{project.label} project exceeds the snapshot limit")
    snapshot.seek(0)
    if snapshot.read(len(project.marker)) != project.marker:
        raise ValueError(f"Invalid {project.label} project marker")

    def record():
        header = snapshot.read(RECORD.size)
        if len(header) != RECORD.size:
            raise ValueError(f"Incomplete {project.label} project record")
        length, size = RECORD.unpack(header)
        if not 1 <= length <= PATH_LIMIT or size > PROJECT_LIMIT:
            raise ValueError(f"Invalid {project.label} project record size")
        name = snapshot.read(length)
        path = name.decode("utf-8")
        if len(name) != length or not valid_project_path(path):
            raise ValueError(f"Invalid {project.label} project path")
        return path, size

    entry, count = record()
    if not 1 <= count <= FILE_LIMIT or not entry.endswith(project.scripts):
        raise ValueError(f"Invalid {project.label} project entry or file count")
    files = {}
    previous = ""
    for _ in range(count):
        path, size = record()
        if (path <= previous or not path.endswith(project.members)
                or any(parent.as_posix() in files for parent in PurePosixPath(path).parents)):
            raise ValueError(f"Unsupported or duplicate {project.label} project member")
        data = snapshot.read(size)
        if len(data) != size:
            raise ValueError(f"Incomplete {project.label} project file")
        files[path] = data
        previous = path
    if (snapshot.read(1) or entry not in files
            or project.required is not None and project.required not in files):
        raise ValueError(f"{project.label} project is incomplete or has trailing data")
    return entry, files
