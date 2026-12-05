"""Fields shared by endpoint and management containment lookups."""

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
)
ACTIVITY_FIELDS = EVENT_FIELDS + (
    "openedr_kernel_monotonic_ns", "openedr_containment_activity_class",
    "openedr_containment_activity_operation", "openedr_containment_activity_result",
    "openedr_containment_activity_errno", "openedr_containment_activity_file_access",
    "openedr_containment_activity_socket_family",
)
CONTAINMENT_EVENTS = ("executable.sandbox_created", "executable.launch_decision")
MAX_ACTIVITY = 128
