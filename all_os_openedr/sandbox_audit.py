"""Translate scoped kernel syscall exit events into containment evidence."""

import argparse
import hashlib
import json
import os
import platform
import pwd
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from .containment_records import AUDIT_LOSS_START, AUDIT_LOST, AUDIT_STARTED, AUDIT_STOPPED
from .evidence_log import exclusive_log, rotate_evidence
from .ima_audit import append


UNSET = 2**32 - 1
LOG = Path("/var/log/all-os-openedr-containment-audit/events.jsonl")
SCRIPT = "/usr/share/all-os-openedr/containment/decisions.bt"
OPENAT2_SCRIPT = Path(__file__).with_name("containment-openat2.bt")
# Debian 13's bpftrace emits this line only after all of the probes attach.
PROBES_ATTACHED = "__BPFTRACE_NOTIFY_PROBES_ATTACHED"
RECORD = re.compile(
    rb"(\d{1,10}) (\d{1,10}) (\d{1,19}) "
    rb"(\d{1,3}|limit) (-?\d{1,10})(?: ([0-3]))?\n"
)
FILE_MUTATIONS = {
    b"76": "truncate", b"77": "ftruncate", b"82": "rename", b"83": "mkdir", b"84": "rmdir",
    b"86": "link", b"87": "unlink", b"88": "symlink", b"90": "chmod", b"91": "fchmod", b"132": "utime",
    b"188": "setxattr", b"189": "lsetxattr", b"190": "fsetxattr",
    b"197": "removexattr", b"198": "lremovexattr", b"199": "fremovexattr",
    b"235": "utimes", b"258": "mkdirat", b"261": "futimesat", b"263": "unlinkat", b"264": "renameat",
    b"265": "linkat", b"266": "symlinkat", b"268": "fchmodat", b"280": "utimensat", b"285": "fallocate",
    b"316": "renameat2", b"452": "fchmodat2",
}
SOCKET_OPERATIONS = {b"41": "socket", b"53": "socketpair"}
PROCESS_OPERATIONS = {b"101": "ptrace", b"310": "process_vm_readv", b"311": "process_vm_writev"}
SOCKET_FAMILIES = {b"1": "unix", b"2": "ipv4", b"3": "ipv6"}
SHARED_MMAP = b"9"
OPERATIONS = {
    b"2": "open", SHARED_MMAP: "mmap", b"85": "creat", b"257": "openat", b"437": "openat2",
    **SOCKET_OPERATIONS, **PROCESS_OPERATIONS, **FILE_MUTATIONS,
}
FILE_ACCESS = {
    b"2": {b"1": "read_only", b"2": "write", b"3": "path_only"},
    b"85": {b"2": "write"},
    b"257": {b"1": "read_only", b"2": "write", b"3": "path_only"},
    b"437": {b"1": "read_only", b"2": "write", b"3": "path_only"},
}
MAX_RECORDS = 128
MAX_READ_RECORDS = 96
LOG_MAX_BYTES = 16 * 1024 * 1024
LOG_BACKUPS = 3
MAX_DELIVERY_NS = 90 * 10**9
BROKER_STOP_GRACE_NS = 90 * 10**9
# Cover the longest packaged broker runtime, the default systemd stop grace,
# and delayed delivery. Quiet viewers must keep their original allowance.
SESSION_EXPIRY_NS = 630 * 10**9 + BROKER_STOP_GRACE_NS + MAX_DELIVERY_NS
# Retain capacity for at least the previous 4096 sessions per 150 seconds.
MAX_SESSIONS = 24_576


def start_audit_session(uid, proc=Path("/proc/self")):
    login = proc / "loginuid"
    session = proc / "sessionid"
    try:
        if int(login.read_text()) != UNSET or int(session.read_text()) != UNSET:
            return None
        login.write_text(str(uid))
        value = int(session.read_text())
    except (OSError, ValueError):
        return None
    return value if 0 <= value < UNSET else None


def parse_event(line, host, boot_id, uid):
    match = RECORD.fullmatch(line)
    if match is None:
        return None
    session, pid, stamp, probe, outcome, category = match.groups()
    operation = OPERATIONS.get(probe)
    if operation is None and probe != b"limit":
        return None
    session, pid, stamp, outcome = map(int, (session, pid, stamp, outcome))
    if session >= UNSET or not 0 < pid < 2**31 or not 0 < stamp < 2**63 or not -4095 <= outcome < 2**31:
        return None
    if (probe == SHARED_MMAP or probe in PROCESS_OPERATIONS) and (outcome > 0 or category not in (None, b"0")):
        return None
    record = {
        "openedr_source": "all-os-openedr",
        "openedr_schema": 1,
        "openedr_event": "executable.sandbox_activity",
        "openedr_event_id": hashlib.sha256(boot_id.encode() + b":sandbox-activity:" + line).hexdigest(),
        "openedr_host": host,
        "openedr_boot_id": boot_id,
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "openedr_pid": pid,
        "openedr_uid": uid,
        "openedr_kernel_monotonic_ns": stamp,
        "openedr_containment_audit_session": session,
    }
    if probe == b"limit":
        record["openedr_containment_activity_result"] = "limit_reached"
        return record
    record["openedr_containment_activity_operation"] = operation
    record["openedr_containment_activity_result"] = "failed" if outcome < 0 else "succeeded"
    if probe in SOCKET_OPERATIONS:
        record["openedr_containment_activity_class"] = "network"
        family = SOCKET_FAMILIES.get(category)
        if family is not None:
            record["openedr_containment_activity_socket_family"] = family
    elif probe in PROCESS_OPERATIONS:
        record["openedr_containment_activity_class"] = "process"
    else:
        record["openedr_containment_activity_class"] = "file"
        mode = "write" if probe == SHARED_MMAP or probe in FILE_MUTATIONS else FILE_ACCESS.get(probe, {}).get(category)
        if mode:
            record["openedr_containment_activity_file_access"] = mode
    if outcome < 0:
        record["openedr_containment_activity_errno"] = -outcome
    return record


class ActivityBudget:
    """Reserve one sample at a time in the collector's single log writer."""

    def __init__(self, clock=time.monotonic_ns):
        self.sessions = {}
        self.clock = clock

    def admit(self, record):
        session = record["openedr_containment_audit_session"]
        stamp = record["openedr_kernel_monotonic_ns"]
        outcome = record["openedr_containment_activity_result"]
        now = self.clock()
        if not 0 <= now - stamp <= MAX_DELIVERY_NS:
            return None
        # Per-CPU delivery order can differ from syscall order. The kernel probe
        # scopes each record, so the writer can retain one budget across the gap.
        while self.sessions:
            oldest = next(iter(self.sessions))
            if now - self.sessions[oldest][0] <= SESSION_EXPIRY_NS:
                break
            del self.sessions[oldest]
        state = self.sessions.get(session)
        if state is None:
            if len(self.sessions) >= MAX_SESSIONS:
                return None
            state = (now, 0, 0, False)
        first_seen, seen, reads, reported = state
        read = record.get("openedr_containment_activity_file_access") in ("read_only", "path_only")
        if outcome == "limit_reached" or seen == MAX_RECORDS or (read and reads == MAX_READ_RECORDS):
            if reported:
                return None
            self.sessions[session] = first_seen, seen, reads, True
            return {key: value for key, value in {
                **record, "openedr_containment_activity_result": "limit_reached",
            }.items() if key not in (
                "openedr_containment_activity_class", "openedr_containment_activity_operation",
                "openedr_containment_activity_errno", "openedr_containment_activity_file_access",
                "openedr_containment_activity_socket_family",
            )}
        self.sessions[session] = first_seen, seen + 1, reads + read, reported
        return record


def write_activity(event):
    size = len(json.dumps(event, separators=(",", ":"))) + 1
    rotate_evidence(LOG, size, LOG_MAX_BYTES, LOG_BACKUPS)
    append(event, log=LOG)


def notify_ready(address):
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.sendto(b"READY=1\nSTATUS=Containment audit probes attached", address)


def write_boundary(event, host, boot_id, uid, *, loss_start=None, count=None):
    stamp = time.monotonic_ns()
    record = {
        "openedr_source": "all-os-openedr", "openedr_schema": 1, "openedr_event": event,
        "openedr_event_id": hashlib.sha256(f"{boot_id}:{event}:{stamp}".encode()).hexdigest(),
        "openedr_host": host, "openedr_boot_id": boot_id, "openedr_uid": uid,
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "openedr_kernel_monotonic_ns": stamp,
    }
    if loss_start is not None:
        record[AUDIT_LOSS_START] = loss_start
        if type(count) is int and 0 < count < 2**63:
            record["openedr_missing_events"] = count
    write_activity(record)


def main(args=()):
    parser = argparse.ArgumentParser(prog="all-os-openedr-containment-audit")
    parser.add_argument("--record-stop", action="store_true", help="record the systemd service stop")
    options = parser.parse_args(args)
    if os.geteuid() != 0 or platform.machine() != "x86_64":
        raise ValueError("Containment activity collection requires root on Linux amd64")
    uid = pwd.getpwnam("openedr-broker").pw_uid
    if uid == 0:
        raise ValueError("Containment activity requires an unprivileged broker account")
    os.umask(0o077)
    host = socket.gethostname()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if options.record_stop:
        with exclusive_log(LOG):
            write_boundary(AUDIT_STOPPED, host, boot_id, uid)
        return 0
    command = ["/usr/bin/bpftrace", "-q", "-B", "line", "-f", "json"]
    probe = subprocess.run([command[0], "-l", "fentry:do_sys_openat2"], capture_output=True, check=False)
    if probe.returncode == 0 and b"fentry:vmlinux:do_sys_openat2" in probe.stdout.splitlines():
        command.extend(("-e", Path(SCRIPT).read_text() + "\n" + OPENAT2_SCRIPT.read_text()))
    else:
        command.append(SCRIPT)
    command.append(str(uid))
    environment = os.environ.copy()
    notify_socket = environment.pop("NOTIFY_SOCKET", "")
    if notify_socket:
        environment[PROBES_ATTACHED] = "1"
    budget = ActivityBudget()
    trace_started = time.monotonic_ns()
    with exclusive_log(LOG), subprocess.Popen(command, stdout=subprocess.PIPE, env=environment) as tracer:
        try:
            for line in tracer.stdout:
                if notify_socket and line == (PROBES_ATTACHED + "\n").encode("ascii"):
                    write_boundary(AUDIT_STARTED, host, boot_id, uid)
                    notify_ready(notify_socket)
                    notify_socket = ""
                    continue
                try:
                    message = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(message, dict):
                    continue
                data = message.get("data")
                if message.get("type") == "lost_events":
                    # The tracer supplies no kernel timestamp or launch identity for a drop.
                    write_boundary(AUDIT_LOST, host, boot_id, uid, loss_start=trace_started,
                                   count=data.get("events") if isinstance(data, dict) else None)
                    continue
                if message.get("type") != "printf" or not isinstance(data, str) or not data.isascii():
                    continue
                record = parse_event(data.encode("ascii"), host, boot_id, uid)
                if record is not None:
                    admitted = budget.admit(record)
                    if admitted is not None:
                        write_activity(admitted)
        finally:
            if tracer.poll() is None:
                tracer.terminate()
        # The tracer is expected to stay attached until the service is stopped.
        return tracer.wait() or 1
