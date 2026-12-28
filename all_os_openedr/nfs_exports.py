"""Inspect the current Linux NFS export table and its writable backing regions."""

import os
import re
import shlex
import subprocess
from pathlib import Path

from .mount_layout import backing_regions, unescape_path


EXPORTFS = Path("/usr/sbin/exportfs")
NFSD_THREADS = Path("/proc/fs/nfsd/threads")


def nfs_command(tool, *arguments):
    return subprocess.run((tool, *arguments), capture_output=True, text=True, check=True,
                          timeout=15, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}).stdout


def export_table(output):
    exports = {}
    for line in output.splitlines():
        fields = shlex.split(line, posix=False)
        if not fields:
            continue
        name = fields[0]
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1]
        name = unescape_path(os.fsencode(name))
        exports.setdefault(name, []).append(fields[1:])
    return exports


def writable_export_regions(exports, mounts):
    for name, entries in exports.items():
        writers = []
        for entry in entries:
            for field in entry:
                match = re.fullmatch(r".*\(([^()]*)\)", field)
                if not match:
                    raise ValueError(f"Cannot verify the live NFS options for {name}")
                options = set(match[1].split(","))
                if "rw" in options:
                    writers.append(options)
        if not writers:
            continue
        path = Path(name)
        if not path.is_absolute():
            raise ValueError(f"Cannot verify the writable NFS export path {name!r}")
        path = path.resolve(strict=True)
        yield path, backing_regions(path, mounts, cross_mounts=any("crossmnt" in options for options in writers))


def optional_export_table():
    if EXPORTFS.is_file():
        return export_table(nfs_command(str(EXPORTFS), "-s"))
    try:
        threads = NFSD_THREADS.read_text(encoding="ascii")
    except FileNotFoundError:
        return {}
    if int(threads):
        raise ValueError("Cannot inspect active NFS exports without exportfs")
    return {}
