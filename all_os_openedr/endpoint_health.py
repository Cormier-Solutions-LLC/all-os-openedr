"""Check enrolled execution protection, kernel sensors, and Wazuh connectivity."""

import argparse
import json
import os
import pwd
import socket
import stat
import subprocess
import sys
import time
import uuid
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path

from . import executable_policy
from .download_intake import intake_mount_flags
from .evidence_log import exclusive_log, rotate_evidence
from .apparmor_policy import (
    WORKSPACE_POLICY, WORKSPACE_STANDALONE, active_interpreter_folders, active_workspace_profiles,
    DEBIAN_AMD64_LOADER, kernel_restricts_folder_reads, parse_workspace_interpreters,
    trusted_file, workspace_profile_labels, workspace_runtime_grants,
)
from .ima_policy import BOOT_POLICY, boot_policy_bytes, has_denied_approval, select_filesystem
from .ima_probe import (
    IMA_RESULTS, NATIVE_ALLOWED, NATIVE_DENIED, check_native, native_canaries, observe_native, observe_read,
    prepare_probes, verify_probes,
)
from .launch_broker import (
    HEALTH_RESULTS, INTAKE_SOCKET_PATH, MAX_POLICY, PEER, SOCKET_PATH, read_local_file, read_policy, receive_message,
    send_message,
)


WAZUH_STATE = "/var/ossec/var/run/wazuh-agentd.state"
SYSTEMD_RUNTIME = Path("/run/systemd/system")
HEALTH_LOG = Path("/var/log/all-os-openedr-health/checks.jsonl")
HEALTH_LOG_BYTES = 1024 * 1024
HEALTH_LOG_BACKUPS = 3
STATE_MAX_AGE = 30
STATE_MAX_BYTES = 16 * 1024
WAZUH_STATUSES = {b"'connected'": "connected", b"'disconnected'": "disconnected", b"'pending'": "pending"}
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
NATIVE_PROBE_DIRECTORY = Path("/var/lib/all-os-openedr-health-probes")
NATIVE_CHECK_SECONDS = 12
SENSORS = {
    "process": "all-os-openedr.service",
    "lifecycle": "all-os-openedr-lifecycle.service",
    "file_provenance": "all-os-openedr-file-provenance.service",
    "executable": "all-os-openedr-executable.service",
    "containment_audit": "all-os-openedr-containment-audit.service",
    "removable_storage": "all-os-openedr-removable-storage.service",
    "removable_copies": "all-os-openedr-removable-copies.service",
    "tcp": "all-os-openedr-tcp.service",
    "dns": "all-os-openedr-dns.service",
    "protocol": "all-os-openedr-protocol.service",
}
HEALTHY_SENSOR_STATES = {"active", "disabled", "masked"}
SENSOR_PROFILES = {
    "executable": "all-os-openedr-executable-sensor",
    "containment_audit": "all-os-openedr-containment-audit-sensor",
    "removable_copies": "all-os-openedr-removable-copies-sensor",
    "tcp": "all-os-openedr-tcp-sensor",
    "dns": "all-os-openedr-dns-sensor",
}


def broker_health(*, intake=False):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(INTAKE_SOCKET_PATH if intake else SOCKET_PATH)
            _, uid, _ = PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))
            if uid != 0:
                return "broker_peer_untrusted", "unknown"
            send_message(connection, {"intake_health" if intake else "health": True})
            report = receive_message(connection, 25)
    except OSError:
        return "broker_unavailable", "unknown"
    except (ValueError, RecursionError):
        return "broker_protocol_error", "unknown"
    if isinstance(report, dict) and report.keys() == {"broker", "ima"}:
        broker, ima = report["broker"], report["ima"]
        if isinstance(broker, str) and broker in HEALTH_RESULTS and isinstance(ima, str) and ima in IMA_RESULTS:
            return broker, ima
    return "broker_protocol_error", "unknown"


def intake_broker_health():
    try:
        _, _, _, _, downloads = read_policy()
    except (OSError, ValueError, RuntimeError):
        return "policy_invalid"
    if not downloads.get("intakes"):
        return "not_configured"
    return broker_health(intake=True)[0]


def native_health():
    try:
        _, volume, _, _, downloads = read_policy()
        uids = sorted(map(int, downloads.get("intakes", {})))
        if not uids:
            return "not_configured"
        if downloads.get("pending_uids"):
            return "pending_activation"
        broker = pwd.getpwnam("openedr-broker")
        if not broker.pw_uid or broker.pw_uid in uids:
            return "policy_unverified"
        if BOOT_POLICY.is_symlink():
            return "policy_unverified"
        trusted_file(BOOT_POLICY)
        boot = read_local_file(BOOT_POLICY, MAX_POLICY)
        native = boot_policy_bytes(volume, broker.pw_uid, uids)
        if boot != native and not (downloads.get("native") or downloads.get("folders")):
            return "not_configured" if boot == boot_policy_bytes(volume, broker.pw_uid) else "policy_unverified"
    except (KeyError, OSError, ValueError, RuntimeError):
        return "policy_unverified"

    try:
        deadline = time.monotonic() + NATIVE_CHECK_SECONDS
        parent = NATIVE_PROBE_DIRECTORY if NATIVE_PROBE_DIRECTORY.is_dir() else Path("/var/lib")
        with native_canaries(broker, parent) as (approved, unsigned):
            if observe_native(unsigned, broker, deadline=deadline) != NATIVE_ALLOWED:
                return "probe_failed"
            for uid in uids:
                account = pwd.getpwuid(uid)
                if observe_native(approved, account, deadline=deadline) != NATIVE_ALLOWED:
                    return "probe_failed"
                result = observe_native(unsigned, account, deadline=deadline)
                if result["exec"] == "allowed" or result["mmap"] == "allowed":
                    return "not_enforced"
                if result != NATIVE_DENIED:
                    return "probe_failed"
    except (TimeoutError, subprocess.TimeoutExpired):
        return "checks_incomplete"
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "probe_failed"
    return "enforcing" if boot == native else "boot_policy_mismatch"


def intake_read_health():
    deadline = time.monotonic() + NATIVE_CHECK_SECONDS
    try:
        filesystem, volume, _, _, downloads = read_policy()
        intakes = downloads.get("intakes", {})
        if not intakes:
            return "intake_read_unverified"
        root, device, identity = select_filesystem(filesystem, require_filesystem_root=True)
        if str(root) != filesystem or str(identity) != volume:
            return "intake_read_unverified"
        directory = verify_probes(root, device, plain_permissions=True)
        broker = pwd.getpwnam("openedr-broker")
        if not broker.pw_uid or str(broker.pw_uid) in intakes:
            return "intake_read_unverified"
        if observe_read(directory / "unsigned", broker) != "allowed":
            return "intake_read_probe_failed"
        for uid, intake in intakes.items():
            if time.monotonic() >= deadline:
                return "intake_read_checks_incomplete"
            if not intake_mount_flags(root, device, intake) & os.ST_NOEXEC:
                return "intake_read_unverified"
            account = pwd.getpwuid(int(uid))
            if observe_read(directory / "approved", account) != "allowed":
                return "intake_read_probe_failed"
            unsigned = observe_read(directory / "unsigned", account)
            if unsigned == "allowed":
                return "intake_read_not_enforced"
            if unsigned != "denied":
                return "intake_read_probe_failed"
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "intake_read_unverified"
    return "intake_read_enforcing"


def signed_approval_policy():
    try:
        executable_policy.CONFIG.lstat()
    except FileNotFoundError:
        return None
    target, scope = executable_policy.local_enrollment()
    if scope is None:
        return None
    active_digest, active = executable_policy.active_signed_catalog(target)
    local_digest, local_blocks = executable_policy.read_local_blocks()
    denied = {digest for digest, verdict in active["verdicts"].items() if verdict == "untrusted"}
    return scope, active_digest, local_digest, denied | local_blocks


def approval_health():
    try:
        state = signed_approval_policy()
        if state is None:
            return "not_configured"
        scope, _, _, denied = state
        drift = bool(denied) and has_denied_approval(scope, denied)
        if signed_approval_policy() != state:
            return "policy_unverified"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "policy_unverified"
    return "denied_approval_present" if drift else "consistent"


def signed_stop_health():
    try:
        pending = executable_policy.read_pending_stops()
        if not pending:
            return "clear"
        target = executable_policy.local_target()
        digest, _ = executable_policy.active_signed_catalog(target)
        if (executable_policy.read_pending_stops() != pending
                or executable_policy.active_signed_catalog(target)[0] != digest):
            return "policy_unverified"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "policy_unverified"
    return "pending" if digest in pending else "superseded"


def local_stop_health():
    try:
        pending = executable_policy.read_pending_local_stops()
        if not pending:
            return "clear"
        state = executable_policy.read_local_blocks()
        if (executable_policy.read_pending_local_stops() != pending
                or executable_policy.read_local_blocks() != state):
            return "policy_unverified"
    except (OSError, ValueError):
        return "policy_unverified"
    return "pending" if state[1] & pending else "superseded"


def workspace_health():
    try:
        _, _, _, _, downloads = read_policy()
    except (OSError, ValueError, RuntimeError):
        return "policy_unverified"
    enrolled_paths = {Path(folder) for folders in active_interpreter_folders(downloads).values() for folder in folders}

    try:
        WORKSPACE_POLICY.lstat()
    except FileNotFoundError:
        try:
            if active_workspace_profiles():
                return "policy_unverified"
        except FileNotFoundError:
            pass
        except OSError:
            return "profile_unverified"
        return "workspace_not_covered" if enrolled_paths else "not_configured"
    except OSError:
        return "policy_unverified"
    try:
        if WORKSPACE_POLICY.is_symlink():
            return "policy_unverified"
        trusted_file(WORKSPACE_POLICY)
        policy = read_local_file(WORKSPACE_POLICY, MAX_POLICY).decode("utf-8").removesuffix("\n")
        protected, include_node, include_perl, include_ruby, include_zsh, include_java, include_fish, include_php = (
            parse_workspace_interpreters(policy)
        )
    except (OSError, ValueError, RuntimeError):
        return "policy_unverified"
    if any(os.path.lexists(WORKSPACE_POLICY.parent / mode / WORKSPACE_POLICY.name)
           for mode in ("disable", "force-complain")):
        return "profile_not_enforced"
    try:
        active = active_workspace_profiles()
    except OSError:
        return "profile_unverified"
    standalone = f"profile {WORKSPACE_STANDALONE} " in policy
    expected = workspace_profile_labels(standalone=standalone)
    if active != expected:
        return "profile_not_enforced"
    protected_paths = {Path(folder) for folder in protected}
    for path in enrolled_paths:
        if path not in protected_paths and protected_paths.isdisjoint(path.parents):
            return "workspace_not_covered"
    runtimes = workspace_runtime_grants(downloads)
    included = {name for name, enabled in (("node", include_node), ("perl", include_perl),
                                          ("ruby", include_ruby), ("zsh", include_zsh),
                                          ("java", include_java), ("fish", include_fish), ("php", include_php)) if enabled}
    if not runtimes <= included or (runtimes & {"java", "fish", "php"} and DEBIAN_AMD64_LOADER[1:] not in policy):
        return "interpreter_not_covered"
    try:
        if not kernel_restricts_folder_reads(enrolled_paths, standalone=standalone):
            return "kernel_rule_mismatch"
    except (AttributeError, OSError, ValueError):
        return "profile_unverified"
    return "enforcing"


def forwarder_health():
    try:
        owners = {0, pwd.getpwnam("wazuh").pw_uid}
        descriptor = os.open(WAZUH_STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as state:
            metadata = os.fstat(state.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid not in owners or metadata.st_mode & 0o022:
                return "state_invalid"
            data = state.read(STATE_MAX_BYTES + 1)
            if os.fstat(state.fileno()).st_mtime_ns != metadata.st_mtime_ns:
                return "state_changing"
    except (OSError, KeyError):
        return "state_unavailable"
    age = time.time() - metadata.st_mtime
    if not 0 <= age <= STATE_MAX_AGE:
        return "state_stale"
    statuses = [line.removeprefix(b"status=") for line in data.splitlines() if line.startswith(b"status=")]
    if len(data) > STATE_MAX_BYTES or len(statuses) != 1:
        return "state_invalid"
    status = WAZUH_STATUSES.get(statuses[0], "state_invalid")
    if status != "connected" or not SYSTEMD_RUNTIME.is_dir():
        return status
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager", "--property=LoadState,ActiveState", "wazuh-agent.service"],
            capture_output=True, text=True, timeout=3, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "service_unavailable"
    properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    active = properties.get("ActiveState")
    if properties.get("LoadState") not in {"loaded", "masked"}:
        return "service_unavailable"
    if active in {"inactive", "failed", "deactivating"}:
        return "service_inactive"
    if active not in {"active", "reloading"}:
        return "service_unavailable"
    try:
        result = subprocess.run(
            [
                "/usr/bin/busctl", "--system", "get-property", "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1/unit/wazuh_2dagent_2eservice", "org.freedesktop.systemd1.Unit",
                "InactiveExitTimestamp",
            ],
            capture_output=True, text=True, timeout=3, check=True,
        )
        signature, timestamp = result.stdout.split()
        activated_us = int(timestamp)
    except (OSError, subprocess.SubprocessError, ValueError):
        return "service_unavailable"
    if signature != "t" or activated_us <= 0:
        return "service_unavailable"
    if metadata.st_mtime_ns // 1000 < activated_us:
        return "state_stale"
    return "connected"


def sensor_status(properties):
    load, unit, active, sub = (properties.get(name) for name in ("LoadState", "UnitFileState", "ActiveState", "SubState"))
    if load == "not-found":
        return "not_installed"
    if unit in {"masked", "masked-runtime"} and active != "active":
        return "masked"
    if load != "loaded" or not active:
        return "unavailable"
    if active == "active" and sub == "running":
        return "active"
    if unit == "disabled" and active == "inactive":
        return "disabled"
    if sub == "auto-restart":
        return "restarting"
    if active in {"failed", "activating", "deactivating", "inactive"}:
        return active
    return "unavailable"


def sensor_profile(properties, expected_profile):
    try:
        pid = int(properties.get("MainPID", "0"))
        if pid <= 0:
            return "profile_unverified"
        label = Path(f"/proc/{pid}/attr/apparmor/current").read_text(encoding="ascii").strip("\x00\n")
    except (OSError, ValueError):
        return "profile_unverified"
    if not label:
        return "profile_unverified"
    return "active" if label == f"{expected_profile} (enforce)" else "profile_not_enforced"


def sensor_health():
    command = [
        "/usr/bin/systemctl", "show", "--no-pager",
        "--property=Id,LoadState,UnitFileState,ActiveState,SubState,MainPID", *SENSORS.values(),
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    records = {}
    if result is not None:
        for block in result.stdout.strip().split("\n\n"):
            properties = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            if name := properties.get("Id"):
                records[name] = properties
    states = {name: sensor_status(records.get(unit, {})) for name, unit in SENSORS.items()}
    for name, profile in SENSOR_PROFILES.items():
        if states[name] == "active":
            states[name] = sensor_profile(records[SENSORS[name]], profile)
    return states


def sample():
    broker, ima = broker_health()
    intake = intake_broker_health()
    if ima == "intake_read_required" and intake == "ready":
        ima = intake_read_health()
    native = native_health()
    approvals = approval_health()
    signed_stops = signed_stop_health()
    local_stops = local_stop_health()
    workspace = workspace_health()
    forwarder = forwarder_health()
    sensors = sensor_health()
    sensors_ready = all(state in HEALTHY_SENSOR_STATES for state in sensors.values())
    local_ready = (
        broker == "ready" and intake in {"ready", "not_configured"}
        and ima in {"enforcing", "intake_read_enforcing"}
        and native in {"enforcing", "not_configured"}
        and approvals in {"consistent", "not_configured"}
        and signed_stops in {"clear", "superseded"}
        and local_stops in {"clear", "superseded"}
        and workspace in {"enforcing", "not_configured"} and sensors_ready
    )
    ready = local_ready and forwarder == "connected"
    report = {
        "openedr_source": "all-os-openedr",
        "openedr_schema": 1,
        "openedr_event": "endpoint.protection_health",
        "openedr_event_id": str(uuid.uuid4()),
        "openedr_host": socket.gethostname(),
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(),
        "openedr_health_status": "ready" if ready else "degraded",
        "openedr_health_local": "ready" if local_ready else "degraded",
        "openedr_health_broker": broker,
        "openedr_health_intake": intake,
        "openedr_health_ima": ima,
        "openedr_health_native": native,
        "openedr_health_ima_approvals": approvals,
        "openedr_health_signed_stops": signed_stops,
        "openedr_health_local_stops": local_stops,
        "openedr_health_workspace": workspace,
        "openedr_health_forwarder": forwarder,
        "openedr_health_sensors": "ready" if sensors_ready else "degraded",
        **{f"openedr_health_sensor_{name}": state for name, state in sensors.items()},
    }
    try:
        report["openedr_boot_id"] = BOOT_ID.read_text(encoding="ascii").strip()
    except OSError:
        pass
    return report


def check_health_log(metadata):
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
            or metadata.st_mode & 0o022 or metadata.st_nlink != 1):
        raise ValueError("Health evidence requires a root-owned regular file with one link and root-only write access")


def record_health(line):
    with exclusive_log(HEALTH_LOG):
        with suppress(FileNotFoundError):
            check_health_log(HEALTH_LOG.lstat())
        rotate_evidence(HEALTH_LOG, len(line) + 1, HEALTH_LOG_BYTES, HEALTH_LOG_BACKUPS)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(HEALTH_LOG, flags, 0o640), "a", encoding="ascii") as log:
            check_health_log(os.fstat(log.fileno()))
            log.write(line + "\n")


def retained_health_segments():
    snapshot = []
    with exclusive_log(HEALTH_LOG):
        segments = [HEALTH_LOG.with_name(f"{HEALTH_LOG.name}.{index}") for index in range(HEALTH_LOG_BACKUPS, 0, -1)]
        for path in (*segments, HEALTH_LOG):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            try:
                descriptor = os.open(path, flags)
            except FileNotFoundError:
                continue
            with os.fdopen(descriptor, "rb") as source:
                metadata = os.fstat(source.fileno())
                check_health_log(metadata)
                oversized = metadata.st_size > HEALTH_LOG_BYTES
                if oversized:
                    source.seek(metadata.st_size - HEALTH_LOG_BYTES - 1)
                    source.readline(HEALTH_LOG_BYTES + 1)
                data = source.read(HEALTH_LOG_BYTES + 1)
            if len(data) > HEALTH_LOG_BYTES:
                raise ValueError(f"Health segment changed while exporting: {path}")
            snapshot.append((path, data, oversized))
    return snapshot


def export_health(output):
    partial = False
    for path, data, oversized in retained_health_segments():
        if oversized:
            print(f"{path}: exported only complete health records from the last {HEALTH_LOG_BYTES} bytes", file=sys.stderr)
            partial = True
        skipped = 0
        for line in data.splitlines(keepends=True):
            try:
                event = json.loads(line)
                if (line.endswith(b"\n") and isinstance(event, dict)
                        and event.get("openedr_source") == "all-os-openedr"
                        and event.get("openedr_event") == "endpoint.protection_health"
                        and isinstance(event.get("openedr_event_id"), str) and event["openedr_event_id"]):
                    output.write(line)
                    continue
            except (ValueError, RecursionError):
                pass
            skipped += 1
        if skipped:
            print(f"{path}: skipped {skipped} incomplete or invalid health records", file=sys.stderr)
            partial = True
    return 2 if partial else 0


def intake_health(username):
    account = pwd.getpwnam(username)
    filesystem, volume, _, _, downloads = read_policy()
    intake = downloads.get("intakes", {}).get(str(account.pw_uid))
    if not filesystem or not account.pw_uid or intake is None:
        raise ValueError("Select an ordinary account enrolled in the protected intake")
    report = {
        "status": "degraded",
        "noexec": None,
        "probe_status": "volume_unavailable",
        "account_approved_read": "not_checked",
        "account_unsigned_read": "not_checked",
        "broker_unsigned_read": "not_checked",
    }
    try:
        root, device, identity = select_filesystem(filesystem, require_filesystem_root=True)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return report
    if str(root) != filesystem or str(identity) != volume:
        report["probe_status"] = "volume_mismatch"
        return report

    try:
        noexec = bool(intake_mount_flags(root, device, intake) & os.ST_NOEXEC)
    except (OSError, ValueError, RuntimeError):
        report["probe_status"] = "intake_unavailable"
        return report
    report["noexec"] = noexec
    try:
        broker = pwd.getpwnam("openedr-broker")
    except KeyError:
        report["probe_status"] = "broker_unavailable"
        return report
    if not broker.pw_uid or broker.pw_uid == account.pw_uid:
        report["probe_status"] = "broker_invalid"
        return report
    try:
        directory = verify_probes(root, device, plain_permissions=True)
    except (OSError, ValueError, RuntimeError):
        report["probe_status"] = "probes_unavailable"
        return report
    approved = observe_read(directory / "approved", account)
    unsigned = observe_read(directory / "unsigned", account)
    broker_unsigned = observe_read(directory / "unsigned", broker)
    ready = noexec and (approved, unsigned, broker_unsigned) == ("allowed", "denied", "allowed")
    report.update(
        status="ready" if ready else "degraded", probe_status="checked",
        account_approved_read=approved, account_unsigned_read=unsigned, broker_unsigned_read=broker_unsigned,
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--prepare-ima", metavar="MOUNT", help="Install the fixed IMA canaries on this execution volume")
    action.add_argument("--check-intake", metavar="USER", help="Test noexec and the kernel read policy for an enrolled user")
    action.add_argument("--check-native", metavar="USER", help="Test kernel native execution and executable mapping protection")
    action.add_argument("--record", action="store_true", help="Append the sample to the systemd-managed health log")
    action.add_argument("--export-retained", action="store_true", help="Export retained health records as JSON lines")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Endpoint health requires root")
    if args.export_retained:
        try:
            return export_health(sys.stdout.buffer)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.prepare_ima is not None:
        try:
            prepare_probes(args.prepare_ima)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        return 0
    if args.check_intake is not None:
        try:
            report = intake_health(args.check_intake)
        except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        print(json.dumps(report, separators=(",", ":")))
        return int(report["status"] != "ready")
    if args.check_native is not None:
        try:
            report = check_native(pwd.getpwnam(args.check_native), pwd.getpwnam("openedr-broker"))
        except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        print(json.dumps(report, separators=(",", ":")))
        return int(report["status"] != "ready")
    report = sample()
    line = json.dumps(report, separators=(",", ":"))
    if args.record:
        try:
            record_health(line)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    else:
        print(line)
    return int(report["openedr_health_status"] != "ready")
