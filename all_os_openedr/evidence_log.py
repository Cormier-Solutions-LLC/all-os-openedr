"""Safely bound local evidence logs shared by Linux sensors."""

import json
import os
import stat
from contextlib import contextmanager


LIFECYCLE_RANGE = "user.openedr_lifecycle_range_v1"
LIFECYCLE_KINDS = {"process.fork", "process.exec", "process.task_exit"}
MAX_RANGE_SCOPES = 16


def segment_state(metadata):
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns


class LifecycleRange:
    """Summarize a segment only after this writer has seen every appended event."""

    def __init__(self):
        self.state = None
        self.ranges = None

    def opened(self, metadata):
        if segment_state(metadata) != self.state:
            self.ranges = {} if metadata.st_size == 0 else None

    def record(self, event):
        if self.ranges is None:
            return
        kind = event.get("openedr_event")
        if kind == "process.stream_started":
            return
        host, boot = event.get("openedr_host"), event.get("openedr_boot_id")
        stamp = event.get("openedr_kernel_monotonic_ns")
        if (not isinstance(host, str) or not 0 < len(host) <= 256
                or not isinstance(boot, str) or len(boot) != 36
                or (kind != "process.stream_gap"
                    and (kind not in LIFECYCLE_KINDS or type(stamp) is not int or not 0 < stamp < 2**63))):
            self.ranges = None
            return
        scope = host, boot
        if scope not in self.ranges and len(self.ranges) == MAX_RANGE_SCOPES:
            self.ranges = None
            return
        previous = self.ranges.get(scope, 0)
        # A scope with a gap always needs inspection, even for a later launch.
        self.ranges[scope] = None if kind == "process.stream_gap" or previous is None else max(previous, stamp)

    def finished(self, stream, size, *, rotated=False):
        stream.flush()
        metadata = os.fstat(stream.fileno())
        self.state = segment_state(metadata)
        if metadata.st_size != size:
            self.ranges = None
        if rotated and self.ranges is not None:
            ranges = [(host, boot, last) for (host, boot), last in self.ranges.items()]
            contents = json.dumps([*self.state, ranges], separators=(",", ":")).encode("ascii")
            try:
                os.setxattr(stream.fileno(), LIFECYCLE_RANGE, contents)
            except OSError:
                # Evidence collection also works on filesystems without user attributes.
                pass


def lifecycle_segment_precedes(stream, metadata, host, boot, start):
    try:
        contents = os.getxattr(stream.fileno(), LIFECYCLE_RANGE)
        if len(contents) > 32768:
            return False
        device, inode, size, mtime, ranges = json.loads(contents)
        if (any(type(value) is not int for value in (device, inode, size, mtime))
                or (device, inode, size, mtime) != segment_state(metadata)
                or not isinstance(ranges, list) or len(ranges) > MAX_RANGE_SCOPES):
            return False
        scopes = {}
        for name, boot_id, last in ranges:
            if (not isinstance(name, str) or not 0 < len(name) <= 256
                    or not isinstance(boot_id, str) or len(boot_id) != 36 or (name, boot_id) in scopes
                    or (last is not None and (type(last) is not int or not 0 < last < 2**63))):
                return False
            scopes[name, boot_id] = last
        latest = scopes.get((host, boot), 0)
        return latest is not None and latest < start and segment_state(os.fstat(stream.fileno())) == segment_state(metadata)
    except (OSError, TypeError, ValueError, RecursionError):
        return False


@contextmanager
def exclusive_log(path, *, owner=0, lock_path=None):
    import fcntl

    metadata = path.parent.stat(follow_symlinks=False)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid not in (0, owner) or metadata.st_mode & 0o022:
        raise ValueError("The evidence log requires a protected directory owned by root or its writer")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(lock_path or path.with_suffix(".lock"), flags, 0o600), "r+b") as lock:
        metadata = os.fstat(lock.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner or metadata.st_mode & 0o077
                or metadata.st_nlink != 1):
            raise OSError("The evidence log requires a private lock owned by its writer")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def rotate_evidence(path, added_bytes, limit, backups):
    try:
        metadata = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise OSError("The evidence log must be a regular file with one link")
    if metadata.st_size + added_bytes <= limit:
        return
    for index in range(backups, 0, -1):
        source = path if index == 1 else path.with_name(f"{path.name}.{index - 1}")
        target = path.with_name(f"{path.name}.{index}")
        try:
            source.replace(target)
        except FileNotFoundError:
            continue
