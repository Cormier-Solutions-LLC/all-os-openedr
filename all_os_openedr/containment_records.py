"""Fields shared by endpoint and management containment lookups."""

from .process_tree import MONOTONIC, positive_integer

EVENT_FIELDS = (
    "openedr_source", "openedr_schema", "openedr_event", "openedr_event_id",
    "openedr_host", "openedr_observed_at", "openedr_pid", "openedr_process",
)
CONTAINMENT_FIELDS = EVENT_FIELDS + (
    "openedr_boot_id", "openedr_uid", "openedr_requester_uid", "openedr_executable_sha256",
    "openedr_executable_verdict", "openedr_containment_application",
    "openedr_containment_launch_id", "openedr_containment_pid",
    "openedr_containment_pid_namespace", "openedr_containment_decision",
    "openedr_containment_reason", "openedr_containment_exit_code", "openedr_containment_audit_session",
    "openedr_containment_shell_tools",
    "openedr_containment_document_count",
)
LIVE_ANCHOR_FIELDS = CONTAINMENT_FIELDS + (
    "openedr_containment_monitor_pid", "openedr_containment_fork_after_ns",
    "openedr_containment_fork_before_ns",
)
ACTIVITY_FIELDS = EVENT_FIELDS + (
    "openedr_kernel_monotonic_ns", "openedr_containment_activity_class",
    "openedr_containment_activity_operation", "openedr_containment_activity_result",
    "openedr_containment_activity_errno", "openedr_containment_activity_file_access",
    "openedr_containment_activity_socket_family",
)
CREATE_EVENT = "executable.sandbox_created"
DECISION_EVENT = "executable.launch_decision"
EXPORT_DENIED_EVENT = "executable.export_denied"
CONTAINMENT_EVENTS = (CREATE_EVENT, DECISION_EVENT, EXPORT_DENIED_EVENT)
AUDIT_STARTED = "executable.sandbox_audit_started"
AUDIT_STOPPED = "executable.sandbox_audit_stopped"
AUDIT_BOUNDARIES = (AUDIT_STARTED, AUDIT_STOPPED)
AUDIT_LOST = "executable.sandbox_audit_lost"
AUDIT_COVERAGE_EVENTS = (*AUDIT_BOUNDARIES, AUDIT_LOST)
AUDIT_LOSS_START = "openedr_containment_audit_loss_after_ns"
MAX_ACTIVITY = 128


def activity_window(creation, decision):
    start = positive_integer(creation.get("openedr_containment_fork_after_ns"))
    end = positive_integer(decision.get(MONOTONIC)) if decision is not None else None
    if start is None or (decision is not None and (end is None or end < start)):
        return None
    return start, end


def public_fields(event, fields):
    return {
        field: value for field in fields if (value := event.get(field)) is not None
        and (type(value) in (int, bool) or (isinstance(value, str) and len(value) <= 256))
    }
