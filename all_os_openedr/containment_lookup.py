"""Inspect one launch and its retained kernel Audit evidence on a Debian endpoint."""

import argparse
import json
import os
import re
import stat
import sys
from collections import defaultdict, deque
from contextlib import ExitStack
from pathlib import Path

from .containment_control import LIVE_ANCHOR, LIVE_ANCHOR_LIMIT, read_control_record
from .containment_records import (
    ACTIVITY_FIELDS, AUDIT_COVERAGE_EVENTS, AUDIT_LOSS_START, AUDIT_LOST,
    CONTAINMENT_EVENTS, CONTAINMENT_FIELDS, CREATE_EVENT, DECISION_EVENT,
    LIVE_ANCHOR_FIELDS, MAX_ACTIVITY, activity_window, public_fields,
)
from .evidence_log import LIFECYCLE_KINDS, lifecycle_segment_precedes, segment_state
from .process_tree import BOOT_ID, MONOTONIC, PROCESS_FIELDS, empty_tree, positive_integer, trace_process_tree
from .sandbox_audit import LOG as ACTIVITY_LOG, LOG_BACKUPS, LOG_MAX_BYTES

LAUNCH_LOG = Path("/var/log/all-os-openedr-containment/launches.jsonl")
LIFECYCLE_LOG = Path("/var/log/private/all-os-openedr-lifecycle/events.jsonl")
LIFECYCLE_LIMIT = 65_536
LAUNCH_ID = re.compile(r"[0-9a-f]{32}")
EVENT_ID = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{64})")
SESSION = "openedr_containment_audit_session"
CORRELATION = ("openedr_host", "openedr_boot_id", "openedr_uid", SESSION)
PROCESS_BINDING = (
    "openedr_containment_pid", "openedr_containment_monitor_pid",
    "openedr_containment_fork_after_ns", "openedr_containment_fork_before_ns",
)


def trusted(metadata, owner=0):
    return metadata.st_uid == owner and not metadata.st_mode & 0o022


def identity(metadata):
    return metadata.st_dev, metadata.st_ino


def retained_records(path, matches, limit, *, private=False, raw=False, lifecycle=None):
    records, partial = deque(maxlen=limit), False
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as handles:
        try:
            if private:
                parent = os.open(path.parent.parent, flags | os.O_DIRECTORY)
                handles.callback(os.close, parent)
                metadata = os.fstat(parent)
                if metadata.st_uid != 0 or metadata.st_mode & 0o077:
                    raise ValueError("The lifecycle log requires a root-only private directory")
                directory = os.open(path.parent.name, flags | os.O_DIRECTORY, dir_fd=parent)
            else:
                directory = os.open(path.parent, flags | os.O_DIRECTORY)
        except FileNotFoundError:
            return [], False
        handles.callback(os.close, directory)
        directory_info = os.fstat(directory)
        owner = directory_info.st_uid if private else 0
        if not trusted(directory_info, owner):
            raise ValueError("Evidence directory must be writable only by its trusted owner")
        names = [f"{path.name}.{index}" for index in range(LOG_BACKUPS, 0, -1)] + [path.name]
        segments = {}
        for name in names:
            try:
                descriptor = os.open(name, flags | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                continue
            source = handles.enter_context(os.fdopen(descriptor, "rb"))
            metadata = os.fstat(descriptor)
            if not trusted(metadata, owner) or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError("Evidence must be a regular file with one link and owner-only writes")
            segments[name] = source, metadata
        seen, skipped = set(), {}
        for name, (source, metadata) in segments.items():
            key = identity(metadata)
            if key in seen:
                partial = True
                continue
            seen.add(key)
            if (lifecycle is not None and name != path.name and metadata.st_size <= LOG_MAX_BYTES
                    and lifecycle_segment_precedes(source, metadata, *lifecycle)):
                skipped[name] = segment_state(metadata)
                continue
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
                    if len(records) == limit:
                        partial = True
                        if not private:
                            continue
                    records.append((event, line) if raw else event)
        for name in names:
            try:
                metadata = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                metadata = None
            current = identity(metadata) if metadata is not None else None
            previous = identity(segments[name][1]) if name in segments else None
            partial |= current != previous
            if name in skipped and metadata is not None:
                partial |= segment_state(metadata) != skipped[name]
    return list(records), partial


def read_launches(launch_id, launch_log, *, raw=False):
    return retained_records(launch_log, lambda event:
        event.get("openedr_containment_launch_id") == launch_id and event.get("openedr_event") in CONTAINMENT_EVENTS,
        3, raw=raw)


def audit_session(event):
    host, boot, uid, session = (event.get(key) for key in CORRELATION)
    if (not isinstance(host, str) or not 0 < len(host) <= 256 or not isinstance(boot, str) or not BOOT_ID.fullmatch(boot)
            or type(uid) is not int or not 0 < uid < 2**32 - 1 or type(session) is not int or not 0 <= session < 2**32 - 1):
        return None
    return host, boot, uid, session


def retained_anchor(by_type):
    creation = by_type.get(CREATE_EVENT)
    if creation is not None:
        return creation
    decision = by_type.get(DECISION_EVENT, {})
    if decision.get("openedr_containment_decision") != "isolated" or audit_session(decision) is None:
        return None
    pid, monitor, after, before = (positive_integer(decision.get(field)) for field in PROCESS_BINDING)
    if None in (pid, monitor, after, before) or before < after:
        return None
    return decision


def conflicting_decision(anchor, decision):
    if not decision or anchor is decision:
        return False
    if audit_session(anchor) != audit_session(decision):
        return True
    return any(field in decision and positive_integer(anchor.get(field)) != positive_integer(decision[field])
               for field in PROCESS_BINDING if field in anchor)


def audit_coverage_matches(event, session, window):
    kind = event.get("openedr_event")
    if (window is None or kind not in AUDIT_COVERAGE_EVENTS
            or tuple(event.get(field) for field in CORRELATION[:-1]) != session[:-1]):
        return False
    start, end = window
    stamp = positive_integer(event.get(MONOTONIC))
    first_possible = positive_integer(event.get(AUDIT_LOSS_START)) if kind == AUDIT_LOST else stamp
    return (stamp is not None and first_possible is not None and first_possible <= stamp and stamp >= start
            and (end is None or first_possible <= end))


def replay_records(launch_id, event_ids, launch_log=LAUNCH_LOG, activity_log=ACTIVITY_LOG):
    wanted = set(event_ids)
    if (not 0 < len(event_ids) <= MAX_ACTIVITY + len(CONTAINMENT_EVENTS) or len(event_ids) != len(wanted)
            or any(not EVENT_ID.fullmatch(event_id) for event_id in event_ids)):
        raise ValueError("Select distinct 32- or 64-character hexadecimal event IDs within the retention limit")

    launches, partial = read_launches(launch_id, launch_log, raw=True)
    by_type = {event["openedr_event"]: event for event, _ in launches}
    if partial:
        raise ValueError("The retained launch evidence is incomplete. Retry or inspect the source files.")
    if not launches or len(by_type) != len(launches):
        raise ValueError("The retained launch is missing or ambiguous")

    candidates = launches
    activity_ids = {event_id for event_id in wanted if len(event_id) == 64}
    if activity_ids:
        anchor = retained_anchor(by_type)
        session = audit_session(anchor or {})
        decision = by_type.get(DECISION_EVENT)
        if session is None or conflicting_decision(anchor, decision):
            raise ValueError("A verified kernel Audit session is required to recover activity")
        window = activity_window(anchor, decision) if decision is not None else None

        def selected_activity(event):
            event_id = event.get("openedr_event_id")
            return isinstance(event_id, str) and event_id in activity_ids and (
                (event.get("openedr_event") == "executable.sandbox_activity" and audit_session(event) == session)
                or audit_coverage_matches(event, session, window)
            )

        activity, partial = retained_records(activity_log, selected_activity, len(activity_ids), raw=True)
        if partial:
            raise ValueError("The retained activity evidence is incomplete. Retry or inspect the source files.")
        candidates = [*launches, *activity]

    selected = {}
    for event, line in candidates:
        event_id = event.get("openedr_event_id")
        if not isinstance(event_id, str) or event_id not in wanted:
            continue
        if event_id in selected:
            raise ValueError(f"Event ID {event_id} is ambiguous")
        selected[event_id] = line
    missing = wanted - selected.keys()
    if missing:
        raise ValueError("Selected events were not found for this launch: " + ", ".join(sorted(missing)))
    return b"".join(selected[event_id] for event_id in event_ids)


def lookup(launch_id, launch_log=LAUNCH_LOG, activity_log=ACTIVITY_LOG):
    launches, partial = read_launches(launch_id, launch_log)
    return launch_activity(launch_id, launches, partial, activity_log)


def launch_activity(launch_id, launches, partial, activity_log):
    result = {"launch_id": launch_id, "launch": [], "activity": [], "partial": partial, "truncated": False}
    if not launches:
        return {**result, "status": "launch_unavailable"}
    by_type = {event["openedr_event"]: event for event in launches}
    if len(by_type) != len(launches):
        return {**result, "status": "ambiguous_launch"}
    result["launch"] = [public_fields(event, CONTAINMENT_FIELDS) for event in launches]
    anchor = retained_anchor(by_type)
    decision = by_type.get(DECISION_EVENT, {})
    if anchor is None:
        status = "creation_unavailable" if decision.get("openedr_containment_decision") == "isolated" else "no_sandbox_observed"
        return {**result, "status": status}
    session = audit_session(anchor)
    if session is None:
        return {**result, "status": "audit_session_unavailable"}

    if conflicting_decision(anchor, decision):
        return {**result, "status": "ambiguous_launch", "launch": []}
    if anchor is decision:
        result.update(anchor_source="retained_decision", partial=True)

    window = activity_window(anchor, by_type.get(DECISION_EVENT))
    coverage_ids = []

    def matches_activity(event):
        if audit_coverage_matches(event, session, window):
            result.update(partial=True, coverage_interrupted=True)
            event_id = event.get("openedr_event_id")
            if isinstance(event_id, str) and len(event_id) == 64 and EVENT_ID.fullmatch(event_id):
                if len(coverage_ids) < MAX_ACTIVITY:
                    coverage_ids.append(event_id)
                else:
                    result["truncated"] = True
        return event.get("openedr_event") == "executable.sandbox_activity" and audit_session(event) == session

    activity, partial_activity = retained_records(activity_log, matches_activity, MAX_ACTIVITY + 2)
    visible = [event for event in activity if event.get("openedr_containment_activity_result") != "limit_reached"]
    return {
        **result, "status": "observed" if activity else "activity_unavailable",
        **({"coverage_event_ids": coverage_ids} if coverage_ids else {}),
        "partial": result["partial"] or partial_activity,
        "truncated": result["truncated"] or len(visible) != len(activity) or len(visible) > MAX_ACTIVITY,
        "activity": [public_fields(event, ACTIVITY_FIELDS) for event in visible[:MAX_ACTIVITY]],
    }


def lookup_processes(launch_id, launch_log=LAUNCH_LOG, lifecycle_log=LIFECYCLE_LOG):
    launches, partial = read_launches(launch_id, launch_log)
    return launch_processes(launch_id, launches, partial, lifecycle_log)


def launch_processes(launch_id, launches, partial, lifecycle_log):
    by_type = {event["openedr_event"]: event for event in launches}
    anchor = retained_anchor(by_type)
    decision = by_type.get(DECISION_EVENT)
    if len(by_type) != len(launches) or (anchor is not None and audit_session(decision or {}) is not None
                                        and conflicting_decision(anchor, decision)):
        return {**empty_tree(launch_id, "ambiguous_launch"), "partial": partial}
    if anchor is None:
        return {**empty_tree(launch_id, "creation_unavailable"), "partial": partial}
    recovered = anchor is decision
    host, boot = anchor.get("openedr_host"), anchor.get("openedr_boot_id")
    start = positive_integer(anchor.get("openedr_containment_fork_after_ns")) or 0

    def relevant_lifecycle(event):
        if event.get("openedr_host") != host or event.get("openedr_boot_id") != boot:
            return False
        kind = event.get("openedr_event")
        if kind == "process.stream_gap":
            return True
        stamp = positive_integer(event.get(MONOTONIC))
        return kind in LIFECYCLE_KINDS and (stamp is None or stamp >= start)

    lifecycle, lifecycle_partial = retained_records(
        lifecycle_log, relevant_lifecycle, LIFECYCLE_LIMIT, private=True, lifecycle=(host, boot, start))

    def find(limit, exact, *, terms=(), window=None, ordered=False):
        matched = [event for event in lifecycle
                   if all(type(event.get(key)) is type(value) and event[key] == value for key, value in exact.items())
                   and all(event.get(key) in values for key, values in terms)
                   and (window is None or window[0] <= (positive_integer(event.get(MONOTONIC)) or 0) <= window[1])]
        if ordered:
            matched.sort(key=lambda event: (positive_integer(event.get(MONOTONIC)) or 0, str(event.get("openedr_event_id", ""))))
        return matched[:limit]

    tree = trace_process_tree(launch_id, anchor, find, anchor_event=DECISION_EVENT if recovered else CREATE_EVENT)
    if tree["processes"]:
        stream = tree["processes"][0]["openedr_stream_id"]
        lifecycle_partial |= any(event.get("openedr_stream_id") == stream
                                 and event.get("openedr_event") == "process.stream_gap" for event in lifecycle)
    for key in ("processes", "events"):
        tree[key] = [public_fields(event, PROCESS_FIELDS) for event in tree[key]]
    return {**tree, **({"anchor_source": "retained_decision"} if recovered else {}),
            "partial": partial or lifecycle_partial or recovered}


def timeline_events(tree, activity):
    lifetimes = {}
    for process in tree["processes"]:
        birth = positive_integer(process.get(MONOTONIC))
        pid = positive_integer(process.get("openedr_pid"))
        if birth is not None and pid is not None:
            lifetimes[process["openedr_process_id"]] = (pid, birth, birth)

    leader_exits = set()
    for event in tree["events"]:
        process_id = event.get("openedr_process_id")
        stamp = positive_integer(event.get(MONOTONIC))
        if process_id in lifetimes and stamp is not None:
            pid, birth, last_seen = lifetimes[process_id]
            if event.get("openedr_pid") == pid:
                lifetimes[process_id] = (pid, birth, max(last_seen, stamp))
                if event.get("openedr_event") == "process.task_exit" and event.get("openedr_thread_group_leader") is True:
                    leader_exits.add(process_id)

    # A child's fork witnesses the parent identity recorded by the collector.
    # Stop at that timestamp so later events still require lifecycle evidence.
    for child in tree["processes"]:
        parent_id = child.get("openedr_parent_process_id")
        stamp = positive_integer(child.get(MONOTONIC))
        if parent_id not in lifetimes or parent_id in leader_exits or stamp is None:
            continue
        pid, birth, last_seen = lifetimes[parent_id]
        if child.get("openedr_parent_pid") == pid and child["openedr_process_id"] != parent_id:
            lifetimes[parent_id] = (pid, birth, max(last_seen, stamp))

    by_pid = defaultdict(list)
    for process_id, (pid, birth, last_seen) in lifetimes.items():
        by_pid[pid].append((birth, last_seen, process_id))

    timeline = [*tree["processes"], *tree["events"]]
    unattributed = 0
    for event in activity:
        stamp = positive_integer(event.get(MONOTONIC))
        pid = positive_integer(event.get("openedr_pid"))
        matches = [process_id for birth, last_seen, process_id in by_pid.get(pid, ())
                   if stamp is not None and birth <= stamp <= last_seen]
        if len(matches) == 1:
            event = {**event, "openedr_process_id": matches[0]}
        else:
            unattributed += 1
        timeline.append(event)
    timeline.sort(key=lambda event: (positive_integer(event.get(MONOTONIC)) or 2**63,
                                     str(event.get("openedr_event_id", ""))))
    return timeline, unattributed


def read_live_anchor(launch_id):
    anchor = read_control_record(launch_id, LIVE_ANCHOR, LIVE_ANCHOR_LIMIT)
    if anchor is None:
        raise ValueError("Live sandbox creation has not been acknowledged")
    if (not isinstance(anchor, dict) or anchor != public_fields(anchor, LIVE_ANCHOR_FIELDS)
            or anchor.get("openedr_source") != "all-os-openedr" or anchor.get("openedr_event") != CREATE_EVENT
            or anchor.get("openedr_containment_launch_id") != launch_id
            or not isinstance(anchor.get("openedr_event_id"), str) or not LAUNCH_ID.fullmatch(anchor["openedr_event_id"])
            or not isinstance(anchor.get("openedr_host"), str) or not anchor["openedr_host"]
            or not isinstance(anchor.get("openedr_boot_id"), str) or not BOOT_ID.fullmatch(anchor["openedr_boot_id"])):
        raise ValueError("Invalid live sandbox creation record")
    return anchor


def lookup_timeline(launch_id, launch_log=LAUNCH_LOG, activity_log=ACTIVITY_LOG, lifecycle_log=LIFECYCLE_LOG,
                    *, live_anchor=None):
    launches, partial = read_launches(launch_id, launch_log)
    anchor_source = None
    if live_anchor is not None:
        retained = [event for event in launches if event["openedr_event"] == CREATE_EVENT]
        if not retained:
            launches.insert(0, live_anchor)
            partial = True
            anchor_source = "live_broker"
        elif len(retained) == 1 and public_fields(retained[0], LIVE_ANCHOR_FIELDS) == live_anchor:
            anchor_source = "retained"
        else:
            # Conflicting creation evidence must not attribute either session to this launch.
            launches.append(live_anchor)
    audit = launch_activity(launch_id, launches, partial, activity_log)
    if audit["status"] == "ambiguous_launch":
        tree = {**empty_tree(launch_id, "ambiguous_launch"), "partial": partial}
    else:
        tree = launch_processes(launch_id, launches, partial, lifecycle_log)
    timeline, unattributed = timeline_events(tree, audit["activity"])
    anchor_source = anchor_source or audit.get("anchor_source")
    return {
        "launch_id": launch_id, "status": "observed" if timeline else audit["status"], "launch": audit["launch"],
        **({"anchor_source": anchor_source} if anchor_source is not None or live_anchor is not None else {}),
        "root_process_id": tree["root_process_id"], "process_tree_status": tree["status"], "audit_status": audit["status"],
        **({"coverage_interrupted": True} if audit.get("coverage_interrupted") else {}),
        **({"coverage_event_ids": audit["coverage_event_ids"]} if "coverage_event_ids" in audit else {}),
        "partial": audit["partial"] or tree["partial"], "truncated": audit["truncated"] or tree["truncated"],
        "unattributed_activity": unattributed, "timeline": timeline,
    }


def main():
    parser = argparse.ArgumentParser(prog="all-os-openedr-containment-evidence", description=__doc__)
    parser.add_argument("launch_id", help="32 lowercase hexadecimal digits from the launch decision")
    view = parser.add_mutually_exclusive_group()
    view.add_argument("--processes", action="store_true", help="show the retained process tree for this launch")
    view.add_argument("--timeline", action="store_true", help="show process and audit events in kernel timestamp order")
    view.add_argument("--replay-jsonl", action="store_true", help="export selected retained records for Wazuh replay")
    parser.add_argument("--live", action="store_true", help="authenticate an active brokered launch for --timeline")
    parser.add_argument("--event-id", action="append", default=[], help="missing event ID to export, repeat as needed")
    args = parser.parse_args()
    if bool(args.event_id) != args.replay_jsonl:
        parser.error("--replay-jsonl requires one or more --event-id options")
    if args.live and not args.timeline:
        parser.error("--live requires --timeline")
    if not LAUNCH_ID.fullmatch(args.launch_id):
        parser.error("Expected a 32-character lowercase hexadecimal launch ID")
    if os.geteuid() != 0:
        parser.exit(2, "Run the containment evidence lookup as a local administrator.\n")
    try:
        if args.replay_jsonl:
            sys.stdout.buffer.write(replay_records(args.launch_id, args.event_id))
            return 0
        if args.timeline:
            anchor = read_live_anchor(args.launch_id) if args.live else None
            result = lookup_timeline(args.launch_id, live_anchor=anchor)
        elif args.processes:
            result = lookup_processes(args.launch_id)
        else:
            result = lookup(args.launch_id)
    except (KeyError, OSError, ValueError) as error:
        parser.exit(2, f"Could not read containment evidence: {error}\n")
    print(json.dumps(result, separators=(",", ":")))
    if args.processes:
        return 0 if result["status"] == "observed" else 1
    return 1 if result["status"] in {"launch_unavailable", "ambiguous_launch"} else 0
