"""Inspect one launch and its retained kernel Audit evidence on a Debian endpoint."""

import argparse
import json
import os
import re
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

from .containment_records import ACTIVITY_FIELDS, CONTAINMENT_EVENTS, CONTAINMENT_FIELDS, MAX_ACTIVITY
from .process_tree import BOOT_ID
from .sandbox_audit import LOG as ACTIVITY_LOG, LOG_BACKUPS, LOG_MAX_BYTES

LAUNCH_LOG = Path("/var/log/all-os-openedr-containment/launches.jsonl")
LAUNCH_ID = re.compile(r"[0-9a-f]{32}")
CREATE_EVENT, DECISION_EVENT = CONTAINMENT_EVENTS
SESSION = "openedr_containment_audit_session"
CORRELATION = ("openedr_host", "openedr_boot_id", "openedr_uid", SESSION)


def trusted(metadata):
    return metadata.st_uid == 0 and not metadata.st_mode & 0o022


def identity(metadata):
    return metadata.st_dev, metadata.st_ino


def retained_records(path, matches, limit):
    records, partial = [], False
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        directory = os.open(path.parent, flags | os.O_DIRECTORY)
    except FileNotFoundError:
        return records, partial
    with ExitStack() as handles:
        handles.callback(os.close, directory)
        if not trusted(os.fstat(directory)):
            raise ValueError("Evidence directory must be root-owned and writable only by root")
        names = [f"{path.name}.{index}" for index in range(LOG_BACKUPS, 0, -1)] + [path.name]
        segments = {}
        for name in names:
            try:
                descriptor = os.open(name, flags | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                continue
            source = handles.enter_context(os.fdopen(descriptor, "rb"))
            metadata = os.fstat(descriptor)
            if not trusted(metadata) or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError("Evidence must be a root-owned regular file with one link and root-only writes")
            segments[name] = source, metadata
        seen = set()
        for source, metadata in segments.values():
            key = identity(metadata)
            if key in seen:
                partial = True
                continue
            seen.add(key)
            size = min(metadata.st_size, LOG_MAX_BYTES)
            offset = metadata.st_size - size
            source.seek(offset)
            payload = source.read(size)
            partial |= bool(offset) or len(payload) != size or bool(payload and not payload.endswith(b"\n"))
            if offset:
                _, _, payload = payload.partition(b"\n")
            for line in payload.splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    continue
                try:
                    event = json.loads(line)
                except (ValueError, RecursionError):
                    partial = True
                    continue
                if not isinstance(event, dict):
                    partial = True
                    continue
                if event.get("openedr_source") == "all-os-openedr" and matches(event):
                    if len(records) < limit:
                        records.append(event)
                    else:
                        partial = True
        for name in names:
            try:
                current = identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
            except FileNotFoundError:
                current = None
            previous = identity(segments[name][1]) if name in segments else None
            partial |= current != previous
    return records, partial


def public_fields(event, fields):
    return {
        field: value for field in fields if (value := event.get(field)) is not None
        and (type(value) is int or (isinstance(value, str) and len(value) <= 256))
    }


def lookup(launch_id, launch_log=LAUNCH_LOG, activity_log=ACTIVITY_LOG):
    launches, partial = retained_records(launch_log, lambda event:
        event.get("openedr_containment_launch_id") == launch_id and event.get("openedr_event") in CONTAINMENT_EVENTS, 3)
    result = {"launch_id": launch_id, "launch": [], "activity": [], "partial": partial, "truncated": False}
    if not launches:
        return {**result, "status": "launch_unavailable"}
    by_type = {event["openedr_event"]: event for event in launches}
    if len(by_type) != len(launches):
        return {**result, "status": "ambiguous_launch"}
    result["launch"] = [public_fields(event, CONTAINMENT_FIELDS) for event in launches]
    creation = by_type.get(CREATE_EVENT)
    decision = by_type.get(DECISION_EVENT, {})
    if creation is None:
        status = "creation_unavailable" if decision.get("openedr_containment_decision") == "isolated" else "no_sandbox_observed"
        return {**result, "status": status}
    host, boot, uid, session = (creation.get(key) for key in CORRELATION)
    if (not isinstance(host, str) or not 0 < len(host) <= 256 or not isinstance(boot, str) or not BOOT_ID.fullmatch(boot)
            or type(uid) is not int or not 0 < uid < 2**32 - 1 or type(session) is not int or not 0 <= session < 2**32 - 1):
        return {**result, "status": "audit_session_unavailable"}
    def same_session(event):
        return all(type(event.get(key)) is type(creation[key]) and event[key] == creation[key] for key in CORRELATION)

    if decision and not same_session(decision):
        return {**result, "status": "ambiguous_launch", "launch": []}

    def matches_activity(event):
        return event.get("openedr_event") == "executable.sandbox_activity" and same_session(event)

    activity, partial_activity = retained_records(activity_log, matches_activity, MAX_ACTIVITY + 2)
    visible = [event for event in activity if event.get("openedr_containment_activity_result") != "limit_reached"]
    return {
        **result, "status": "observed" if activity else "activity_unavailable",
        "partial": partial or partial_activity, "truncated": len(visible) != len(activity) or len(visible) > MAX_ACTIVITY,
        "activity": [public_fields(event, ACTIVITY_FIELDS) for event in visible[:MAX_ACTIVITY]],
    }


def main():
    parser = argparse.ArgumentParser(prog="all-os-openedr-containment-evidence", description=__doc__)
    parser.add_argument("launch_id", help="32 lowercase hexadecimal digits from the launch decision")
    args = parser.parse_args()
    if not LAUNCH_ID.fullmatch(args.launch_id):
        parser.error("Expected a 32-character lowercase hexadecimal launch ID")
    if os.geteuid() != 0:
        parser.exit(2, "Run the containment evidence lookup as a local administrator.\n")
    try:
        result = lookup(args.launch_id)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Could not read containment evidence: {error}\n")
    print(json.dumps(result, separators=(",", ":")))
    return 1 if result["status"] in {"launch_unavailable", "ambiguous_launch"} else 0
