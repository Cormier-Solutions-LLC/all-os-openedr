"""Build and validate sealed launch inputs for workspace Python modules."""

import ctypes
import hashlib
import importlib.machinery
import io
import os
import re
import stat
import struct
import sys
import zipfile
import zlib
from pathlib import Path

from .apparmor_policy import trusted_file


MODULE_LIMIT = 8 * 1024 * 1024
ENTRY_LIMIT = 256
PATH_LIMIT = 1024
DIRECTORY_DEPTH = 16
MODULE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
ARCHIVE_COMMENT = b"openedr-python-module-v1:"
ZIP_END = struct.Struct("<4s4H2LH")
ZIP_LOCAL = struct.Struct("<4s5H3I2H")


def valid_module_name(name):
    return isinstance(name, str) and len(name) <= 128 and MODULE_NAME.fullmatch(name) is not None


def valid_archive_path(path):
    return (len(path.encode("utf-8")) <= PATH_LIMIT and "\\" not in path and path.isprintable()
            and all(part not in {"", ".", ".."} for part in path.split("/")))


def require_module_sources(module, files):
    parts = module.split(".")
    if parts[0] in sys.stdlib_module_names:
        raise ValueError("A workspace module cannot replace a standard-library name")
    for index in range(1, len(parts)):
        if "/".join(parts[:index]) + "/__init__.py" not in files:
            raise ValueError("A workspace module needs regular parent packages")
    entry = "/".join(parts)
    package = entry + "/__init__.py" in files
    if (entry + ("/__main__.py" if package else ".py")) not in files:
        raise ValueError("A workspace module needs Python source or a regular package with __main__.py")


def workspace_module_entry(libc, directory, top):
    from .download_intake import open_beneath

    plain = top + ".py"
    namespace = False
    try:
        pinned = open_beneath(libc, directory, os.fsencode(top))
    except FileNotFoundError:
        pass
    else:
        try:
            if stat.S_ISDIR(os.fstat(pinned).st_mode):
                try:
                    os.stat("__init__.py", dir_fd=pinned, follow_symlinks=False)
                except FileNotFoundError:
                    namespace = True
                else:
                    return top
        finally:
            os.close(pinned)
    try:
        os.stat(plain, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        if namespace:
            raise ValueError("Workspace Python namespace packages require a regular package layout")
        return None
    return plain


def workspace_module_archive(module, folders):
    from .download_intake import file_identity, open_beneath

    if not valid_module_name(module):
        raise ValueError("Use a dotted Python module name")
    cwd = Path.cwd()
    if not any(cwd.is_relative_to(folder) for folder in folders):
        return None

    uid = os.getuid()
    libc = ctypes.CDLL(None, use_errno=True)
    top = module.split(".", 1)[0]
    files = {}
    entries = 0
    remaining = MODULE_LIMIT

    def capture(directory, name, path, depth):
        nonlocal entries, remaining
        entries += 1
        if entries > ENTRY_LIMIT or depth > DIRECTORY_DEPTH or not valid_archive_path(path):
            raise ValueError("Workspace Python package has too many entries or an unsupported path")
        pinned = open_beneath(libc, directory, os.fsencode(name))
        try:
            metadata = os.fstat(pinned)
            if metadata.st_uid != uid:
                raise ValueError("Workspace Python package entries must belong to the enrolled account")
            pinned_path = f"/proc/self/fd/{pinned}"
            if stat.S_ISDIR(metadata.st_mode):
                opened = os.open(pinned_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    with os.scandir(opened) as listing:
                        for entry in listing:
                            if entry.name != "__pycache__":
                                capture(opened, entry.name, f"{path}/{entry.name}", depth + 1)
                    current = os.fstat(opened)
                finally:
                    os.close(opened)
            elif stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1:
                if metadata.st_size > remaining or path.endswith((".pyc", ".so")):
                    raise ValueError("Workspace Python package exceeds the limit or contains compiled code")
                with open(pinned_path, "rb") as source:
                    data = source.read(metadata.st_size + 1)
                    current = os.fstat(source.fileno())
                if len(data) != metadata.st_size:
                    raise ValueError("A workspace package file changed during capture")
                remaining -= len(data)
                files[path] = data
            else:
                raise ValueError("Workspace Python package entries must be regular files or directories")
            if file_identity(current) != file_identity(metadata):
                raise ValueError("A workspace package entry changed during capture")
        finally:
            os.close(pinned)

    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if Path(os.readlink(f"/proc/self/fd/{directory}")) != cwd or os.fstat(directory).st_uid != uid:
            raise ValueError("The enrolled workspace directory changed or has a different owner")
        entry = workspace_module_entry(libc, directory, top)
        if entry is None:
            return None
        capture(directory, entry, entry, 0)
        if Path(os.readlink(f"/proc/self/fd/{directory}")) != cwd:
            raise ValueError("The enrolled workspace directory moved during capture")
    finally:
        os.close(directory)

    require_module_sources(module, files.keys())
    with io.BytesIO() as buffer:
        with zipfile.ZipFile(buffer, "w") as archive:
            for path, data in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(path), data)
            archive.comment = ARCHIVE_COMMENT + module.encode("ascii")
        if buffer.tell() > MODULE_LIMIT:
            raise ValueError("Workspace Python package archive exceeds the limit")
        return buffer.getvalue()


def verify_workspace_module(snapshot, module):
    """Validate the sealed archive and return a SHA-256 digest for each member."""
    comment = ARCHIVE_COMMENT + module.encode("ascii")
    tail = ZIP_END.size + len(comment)
    fd = snapshot.fileno()
    size = os.fstat(fd).st_size
    if size < tail or size > MODULE_LIMIT:
        raise ValueError("Invalid workspace Python archive size")
    footer = os.pread(fd, tail, size - tail)
    magic, disk, central_disk, disk_count, count, central_size, offset, length = ZIP_END.unpack_from(footer)
    if (magic != b"PK\x05\x06" or disk or central_disk or disk_count != count or not 1 <= count <= ENTRY_LIMIT
            or central_size > ENTRY_LIMIT * (46 + PATH_LIMIT) or offset + central_size != size - tail
            or length != len(comment) or footer[ZIP_END.size:] != comment):
        raise ValueError("Workspace Python archive does not match the requested module")

    top = module.split(".", 1)[0]
    files = {}
    remaining = MODULE_LIMIT
    try:
        with zipfile.ZipFile(snapshot) as archive:
            entries = archive.infolist()
            if len(entries) != count:
                raise ValueError("Workspace Python archive entry count changed")
            for item in entries:
                name = item.filename
                if (not valid_archive_path(name) or name in files or item.orig_filename != name
                        or not (name == top + ".py" or name.startswith(top + "/"))
                        or name.endswith((".pyc", ".so")) or item.compress_type != zipfile.ZIP_STORED
                        or item.compress_size != item.file_size or item.file_size > remaining
                        or item.flag_bits & ~0x800 or item.extra):
                    raise ValueError("Unsupported workspace Python archive entry")
                data = archive.read(item)
                if len(data) != item.file_size:
                    raise ValueError("Workspace Python archive entry size changed")
                remaining -= len(data)
                files[name] = hashlib.sha256(data).hexdigest()
    except (zipfile.BadZipFile, UnicodeError) as error:
        raise ValueError("Invalid workspace Python archive") from error
    require_module_sources(module, files)
    return files


def inflate_zipapp_member(encoded, size):
    # Require the entire stream to finish within the declared size so the
    # verdict covers the same bytes Python will import.
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    data = decoder.decompress(encoded, size + 1)
    if len(data) != size or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("Invalid or oversized Python application archive stream")
    return data


def zipapp_member_data(snapshot, archive, item, central_start):
    # Opening the entry validates the local name and file layout without decoding it.
    with archive.open(item):
        fd = snapshot.fileno()
        header = os.pread(fd, ZIP_LOCAL.size, item.header_offset)
        if len(header) != ZIP_LOCAL.size:
            raise ValueError("Incomplete Python application archive header")
        signature, _, flags, method, *_metadata, name_size, extra_size = ZIP_LOCAL.unpack(header)
        start = item.header_offset + ZIP_LOCAL.size + name_size + extra_size
        if (signature != b"PK\x03\x04" or flags != item.flag_bits or method != item.compress_type
                or start + item.compress_size > central_start):
            raise ValueError("Invalid Python application archive header")
        encoded = os.pread(fd, item.compress_size, start)
    if len(encoded) != item.compress_size:
        raise ValueError("Incomplete Python application archive entry")
    if item.compress_type == zipfile.ZIP_DEFLATED:
        data = inflate_zipapp_member(encoded, item.file_size)
    else:
        data = encoded
    if len(data) != item.file_size or zlib.crc32(data) != item.CRC:
        raise ValueError("Python application archive entry failed integrity checks")
    return data


def verify_zipapp(snapshot, archive_start):
    """Validate a standard sealed Python application archive and hash its files."""
    fd = snapshot.fileno()
    size = os.fstat(fd).st_size
    if not ZIP_END.size <= size <= MODULE_LIMIT:
        raise ValueError("Invalid Python application archive size")
    # Bound the central directory before ZipFile allocates per-entry objects.
    tail = os.pread(fd, min(size, ZIP_END.size + 65535), max(0, size - ZIP_END.size - 65535))
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or end + ZIP_END.size > len(tail):
        raise ValueError("Missing Python application archive directory")
    _, disk, central_disk, disk_count, count, central_size, offset, comment_size = ZIP_END.unpack_from(tail, end)
    central_start = size - len(tail) + end - central_size
    if (disk or central_disk or disk_count != count or not 1 <= count <= ENTRY_LIMIT
            or not 46 * count <= central_size <= ENTRY_LIMIT * (46 + PATH_LIMIT)
            or central_start < archive_start or central_start - offset not in (0, archive_start)
            or end + ZIP_END.size + comment_size != len(tail)):
        raise ValueError("Invalid Python application archive directory")
    files = {}
    names = set()
    remaining = MODULE_LIMIT
    try:
        with zipfile.ZipFile(snapshot) as archive:
            entries = archive.infolist()
            if len(entries) != count:
                raise ValueError("Python application archive entry count changed")
            for item in entries:
                name = item.filename.removesuffix("/")
                mode = item.external_attr >> 16
                if (not valid_archive_path(name) or name in names or item.orig_filename != item.filename
                        or not archive_start <= item.header_offset < central_start
                        or stat.S_IFMT(mode) not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
                        or name.endswith((".pyc", ".pyo", ".so"))
                        or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or item.flag_bits & ~0x80E or item.extra or item.file_size > remaining):
                    raise ValueError("Unsupported Python application archive entry")
                names.add(name)
                data = zipapp_member_data(snapshot, archive, item, central_start)
                if item.is_dir() and data:
                    raise ValueError("An archive directory must not contain data")
                if not item.is_dir():
                    remaining -= len(data)
                    files[name] = hashlib.sha256(data).hexdigest()
    except (zipfile.BadZipFile, UnicodeError, RuntimeError, zlib.error) as error:
        raise ValueError("Invalid Python application archive") from error
    if "__main__.py" not in files:
        raise ValueError("Missing Python application archive entry point")
    return files


def require_administrator_location(location):
    path = Path(location)
    trusted_file(path)
    trusted_file(path.resolve(strict=True))


class AdministratorSource(importlib.machinery.SourceFileLoader):
    def get_code(self, fullname):
        source = self.get_filename(fullname)
        require_administrator_location(source)
        return self.source_to_code(self.get_data(source), source)


class AdministratorModuleFinder(importlib.machinery.PathFinder):
    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        spec = super().find_spec(fullname, path, target)
        if spec is None:
            return None
        if spec.origin is not None:
            require_administrator_location(spec.origin)
        for location in spec.submodule_search_locations or ():
            require_administrator_location(location)
        if isinstance(spec.loader, importlib.machinery.SourceFileLoader):
            # Compile the verified source without reading a separate bytecode cache.
            spec.loader = AdministratorSource(fullname, spec.origin)
        return spec


def run_administrator_module(module):
    import runpy

    package_directory = Path("/usr/lib/python3/dist-packages")
    if package_directory.is_dir():
        require_administrator_location(package_directory)
        sys.path.append(str(package_directory.resolve(strict=True)))
    finder = sys.meta_path.index(importlib.machinery.PathFinder)
    sys.meta_path[finder] = AdministratorModuleFinder
    runpy.run_module(module, run_name="__main__", alter_sys=True)
