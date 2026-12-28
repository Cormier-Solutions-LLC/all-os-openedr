"""Status values reported by the Debian containment broker health checks."""

HEALTH_CANARY_OUTCOMES = {
    37: "ready", 38: "network_isolation_failed", 39: "process_isolation_failed", 40: "filesystem_isolation_failed",
}
HEALTH_RESULTS = frozenset({
    *HEALTH_CANARY_OUTCOMES.values(), "policy_invalid", "catalog_invalid", "execution_volume_unavailable",
    "execution_volume_mismatch",
    "sandbox_backend_unavailable", "sandbox_filter_unavailable", "sandbox_timeout", "sandbox_failed",
    "runtime_unavailable", "canary_failed", "audit_unavailable", "local_blocks_unavailable", "control_unavailable",
    "not_configured", "intake_unavailable", "intake_executable",
})

REPORTED_BROKER_STATES = HEALTH_RESULTS | {
    "broker_peer_untrusted", "broker_protocol_error", "broker_unavailable",
}
