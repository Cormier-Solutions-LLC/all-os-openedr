"""Read Linux backing directory identities from the active mount namespace."""

import os
import re
from dataclasses import dataclass
from pathlib import Path


PATH_ESCAPE = re.compile(rb"\\([0-3][0-7]{2})")


@dataclass(frozen=True)
class ExportMount:
    device: str
    root: Path
    point: Path


def unescape_path(value):
    return os.fsdecode(PATH_ESCAPE.sub(lambda match: bytes((int(match[1], 8),)), value))


def export_mounts(lines):
    mounts = {}
    for line in lines:
        left, separator, _ = line.partition(b" - ")
        fields = left.split()
        if not separator or len(fields) < 6:
            raise ValueError("Cannot verify the server mount layout")
        mounts[int(fields[0])] = ExportMount(
            fields[2].decode("ascii"), Path(unescape_path(fields[3])), Path(unescape_path(fields[4]))
        )
    return mounts


def export_location(path, mounts):
    # Linux reports the selected mount on the opened directory, even for
    # stacked mounts where the visible path alone cannot identify its root.
    descriptor = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = Path(f"/proc/self/fdinfo/{descriptor}").read_bytes()
        match = re.search(rb"^mnt_id:\s*([0-9]+)$", info, re.MULTILINE)
        mount = mounts.get(int(match[1])) if match else None
        if mount is None or not path.is_relative_to(mount.point):
            raise ValueError(f"Cannot verify the backing mount for {path}")
        return mount, mount.root / path.relative_to(mount.point)
    finally:
        os.close(descriptor)


def backing_regions(path, mounts, *, cross_mounts):
    mount, location = export_location(path, mounts)
    regions = {(mount.device, location)}
    if cross_mounts:
        descendants = {entry.point for entry in mounts.values()
                       if entry.point != path and entry.point.is_relative_to(path)}
        # Inspect visible mounts rather than counting a hidden, stacked mount.
        for point in descendants:
            child, child_location = export_location(point, mounts)
            regions.add((child.device, child_location))
    return regions


def regions_overlap(first, second):
    return any(device == other_device and (path.is_relative_to(other_path) or other_path.is_relative_to(path))
               for device, path in first for other_device, other_path in second)
