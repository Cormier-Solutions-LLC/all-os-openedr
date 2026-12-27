"""Follow kernel process lifetimes starting at a recorded containment launch."""

import re
import time


LAUNCH_FIELDS = (
    "openedr_source", "openedr_event", "openedr_host", "openedr_boot_id",
    "openedr_containment_launch_id", "openedr_containment_pid", "openedr_containment_monitor_pid",
    "openedr_containment_fork_after_ns", "openedr_containment_fork_before_ns",
)
PROCESS_FIELDS = (
    "openedr_source", "openedr_event", "openedr_event_id", "openedr_host", "openedr_boot_id",
    "openedr_stream_id", "openedr_observed_at", "openedr_kernel_monotonic_ns",
    "openedr_pid", "openedr_parent_pid", "openedr_process_id", "openedr_parent_process_id",
    "openedr_thread_group_leader", "openedr_wait_status",
)
PROCESS_ID = re.compile(r"[0-9a-f]{64}")
STREAM_ID = re.compile(r"[0-9a-f]{32}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MAX_PROCESSES = 128
MAX_DEPTH = 8
MAX_EVENTS = 256
MONOTONIC = "openedr_kernel_monotonic_ns"
KERNEL_ORDER = [
    {"data.openedr_kernel_monotonic_ns": {"order": "asc", "unmapped_type": "long"}},
    {"data.openedr_event_id": {"order": "asc", "unmapped_type": "keyword"}},
]


def positive_integer(value):
    if isinstance(value, str):
        # Wazuh renders larger JSON integers as fixed-point strings.
        number = re.fullmatch(r"([0-9]{1,19})(?:\.0{1,8})?", value)
        value = int(number[1]) if number is not None else None
    return value if type(value) is int and 0 < value < 2**63 else None


def empty_tree(launch_id, status):
    return {"launch_id": launch_id, "status": status, "root_process_id": None,
            "processes": [], "events": [], "truncated": False}


def containment_process_tree(index, launch_id):
    deadline = time.monotonic() + 3

    def search(size, fields, exact, filters=(), *, ordered=False):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Process tree search expired")
        query = {
            "size": size,
            "_source": ["agent.id", *(f"data.{field}" for field in fields)],
            "query": {"bool": {"filter": [
                {"term": {"data.openedr_source": "all-os-openedr"}},
                *({"term": {field: value}} for field, value in exact.items()),
                *filters,
            ]}},
        }
        if ordered:
            query["sort"] = KERNEL_ORDER
        return index.execute(query, timeout=remaining)

    creation = search(2, LAUNCH_FIELDS, {
        "data.openedr_containment_launch_id": launch_id,
        "data.openedr_event": "executable.sandbox_created",
    })
    if len(creation) != 1:
        return empty_tree(launch_id, "ambiguous_launch" if creation else "creation_unavailable")
    event = creation[0].get("data", {})
    agent = creation[0].get("agent", {}).get("id")
    if not isinstance(agent, str) or not re.fullmatch(r"[0-9]{1,16}", agent):
        return empty_tree(launch_id, "anchor_unavailable")

    def find(size, exact, *, terms=(), window=None, ordered=False):
        filters = [{"terms": {f"data.{key}": values}} for key, values in terms]
        if window is not None:
            filters.append({"range": {f"data.{MONOTONIC}": {"gte": window[0], "lte": window[1]}}})
        scoped = {"agent.id": agent, **{f"data.{key}": value for key, value in exact.items()}}
        hits = search(size, PROCESS_FIELDS, scoped, filters, ordered=ordered)
        return [hit.get("data", {}) for hit in hits if hit.get("agent", {}).get("id") == agent]

    return trace_process_tree(launch_id, event, find)


def trace_process_tree(launch_id, event, find, *, anchor_event="executable.sandbox_created"):
    result = empty_tree(launch_id, "anchor_unavailable")
    host, boot = event.get("openedr_host"), event.get("openedr_boot_id")
    supervisor = positive_integer(event.get("openedr_containment_pid"))
    monitor = positive_integer(event.get("openedr_containment_monitor_pid"))
    after = positive_integer(event.get("openedr_containment_fork_after_ns"))
    before = positive_integer(event.get("openedr_containment_fork_before_ns"))
    if (event.get("openedr_containment_launch_id") != launch_id
            or event.get("openedr_event") != anchor_event
            or not isinstance(host, str) or not 0 < len(host) <= 256
            or not isinstance(boot, str) or not BOOT_ID.fullmatch(boot)
            or None in (supervisor, monitor, after, before) or before < after):
        return result

    scope = {"openedr_host": host, "openedr_boot_id": boot}
    fork_scope = {**scope, "openedr_event": "process.fork", "openedr_thread_group_leader": True}
    roots = find(2, {**fork_scope, "openedr_pid": supervisor, "openedr_parent_pid": monitor},
                 window=(after, before))
    if len(roots) != 1:
        return {**result, "status": "ambiguous_root" if roots else "root_unavailable"}
    root = roots[0]
    root_id = root.get("openedr_process_id")
    stream = root.get("openedr_stream_id")
    stamp = positive_integer(root.get("openedr_kernel_monotonic_ns"))
    if (not isinstance(root_id, str) or not PROCESS_ID.fullmatch(root_id)
            or not isinstance(stream, str) or not STREAM_ID.fullmatch(stream)
            or root.get("openedr_boot_id") != boot or root.get("openedr_host") != host
            or positive_integer(root.get("openedr_pid")) != supervisor
            or positive_integer(root.get("openedr_parent_pid")) != monitor
            or stamp is None or not after <= stamp <= before):
        return {**result, "status": "root_unavailable"}

    fork_scope["openedr_stream_id"] = stream
    scope["openedr_stream_id"] = stream
    nodes = {root_id: root}
    frontier = [root_id]
    truncated = False
    for _ in range(MAX_DEPTH):
        remaining = MAX_PROCESSES - len(nodes)
        children = find(remaining + 1, fork_scope, terms=(("openedr_parent_process_id", frontier),), ordered=True)
        truncated = len(children) > remaining
        next_frontier = []
        for child in children[:remaining]:
            node_id = child.get("openedr_process_id")
            if (isinstance(node_id, str) and PROCESS_ID.fullmatch(node_id) and node_id not in nodes
                    and child.get("openedr_parent_process_id") in frontier):
                nodes[node_id] = child
                next_frontier.append(node_id)
        if truncated or not next_frontier:
            break
        frontier = next_frontier
    else:
        truncated = True

    events = find(MAX_EVENTS + 1, scope, terms=(
        ("openedr_process_id", list(nodes)),
        ("openedr_event", ["process.exec", "process.task_exit"]),
    ), ordered=True)
    return {
        **result, "status": "observed", "root_process_id": root_id,
        "truncated": truncated or len(events) > MAX_EVENTS,
        "processes": [{field: node[field] for field in PROCESS_FIELDS if field in node} for node in nodes.values()],
        "events": [
            {field: event[field] for field in PROCESS_FIELDS if field in event}
            for event in events[:MAX_EVENTS] if event.get("openedr_process_id") in nodes
        ],
    }
