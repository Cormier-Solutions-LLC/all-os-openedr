"""Authorize Linux network, executable, and managed process responses."""

import argparse
import base64
import ctypes
import errno
import fcntl
import heapq
import ipaddress
import json
import os
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .apparmor_policy import trusted_file
from .containment_control import (
    CONTROL_DIRECTORY, DIGESTS, DIGESTS_LIMIT, INFO, INFO_LIMIT, STOP, STOPPED, peer_uid, read_control_record,
)
from .executable import SHA256, file_version, inspect_descriptor
from .file_provenance import actor_snapshot
from .ima_policy import open_candidate, select_filesystem


CONFIG = Path("/etc/all-os-openedr/response.json")
SIGNERS = CONFIG.with_name("response-signers")
AGENT_KEYS = Path("/var/ossec/etc/client.keys")
STATE = Path("/var/lib/all-os-openedr-response")
LOG = Path("/var/log/all-os-openedr-response/actions.jsonl")
NAMESPACE = "all-os-openedr-response-v1"
TABLE = "inet all_os_openedr_response"
TABLE_COMMENT = "all-os-openedr-response:"
MAX_DURATION = 900
MAX_DELIVERY_MS = 60_000
MAX_MESSAGE = 16_384
MAX_MANAGER_PEERS = 4
IDENTITY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}")
ENDPOINT = re.compile(r"[0-9a-f]{32}")
AGENT = re.compile(r"(?!0+$)[0-9]{3,8}")
ALERT_ID = re.compile(r"[0-9]{1,20}\.[0-9]{1,20}")
VOLUME_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\.service")
QUARANTINE = ".openedr-quarantine"
QUARANTINE_PAGE_LIMIT = 16
FILE_ACTIONS = ("quarantine", "restore")
PROCESS_FIELDS = ("pid", "uid", "boot_id", "actor_id", "unit")
LAUNCH_FIELDS = ("launch_id", "boot_id")
TIMED_ACTIONS = ("isolate", "renew")
RESPONSE_ACTIONS = (*TIMED_ACTIONS, "release", *FILE_ACTIONS, "terminate", "stop-launch")
RENAME_NOREPLACE = 1
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
CGROUP_ROOT = Path("/sys/fs/cgroup")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def restricted_file(path, owners=(0,)):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(info.st_uid in owners and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022,
                "unsafe_configuration_file")
        data = stream.read(MAX_MESSAGE + 1)
    require(len(data) <= MAX_MESSAGE, "configuration_too_large")
    return data


def private_directory(path, *, create=True):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077,
            "unsafe_response_directory")


def fields(obj, expected, reason):
    require(isinstance(obj, dict) and obj.keys() == set(expected), reason)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def manager_peers(manager):
    require(isinstance(manager, dict), "invalid_manager_config")
    entries = manager["peers"] if manager.keys() == {"peers"} else [manager]
    require(isinstance(entries, list) and 1 <= len(entries) <= MAX_MANAGER_PEERS,
            "invalid_manager_config")
    peers = []
    for entry in entries:
        fields(entry, ("ip", "port"), "invalid_manager_config")
        value = entry["ip"]
        require(isinstance(value, str) and "%" not in value, "invalid_manager_address")
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise ValueError("invalid_manager_address") from error
        require(not (address.is_unspecified or address.is_multicast or address.is_loopback
                     or address.is_link_local or getattr(address, "ipv4_mapped", None)
                     or str(address) == "255.255.255.255"), "invalid_manager_address")
        port = entry["port"]
        require(type(port) is int and 1 <= port <= 65535, "invalid_manager_port")
        peer = address, port
        require(peer not in peers, "duplicate_manager_peer")
        peers.append(peer)
    return tuple(peers)


def load_config(*, check_enrollment=True):
    directory = CONFIG.parent.lstat()
    require(directory.st_uid == 0 and stat.S_ISDIR(directory.st_mode) and not directory.st_mode & 0o022,
            "unsafe_configuration_directory")
    config = json.loads(restricted_file(CONFIG))
    required = {"endpoint", "agent", "manager"}
    require(isinstance(config, dict) and required <= config.keys()
            <= required | {"quarantine", "process_targets", "containment_stop"},
            "invalid_endpoint_config")
    require(type(config.get("containment_stop", False)) is bool, "invalid_containment_stop_policy")
    require(matches(ENDPOINT, config["endpoint"]) and matches(AGENT, config["agent"]),
            "invalid_endpoint_config")
    if check_enrollment:
        keys_owner = pwd.getpwnam("wazuh").pw_uid
        require(restricted_file(AGENT_KEYS, (0, keys_owner)).split(maxsplit=1)[:1] == [config["agent"].encode()],
                "enrolled_agent_mismatch")
    return config["endpoint"], config["agent"], manager_peers(config["manager"]), config


def valid_quarantine_path(value):
    if not isinstance(value, str) or not value.isprintable() or len(value.encode("utf-8")) > 512 or "\\" in value:
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and str(path) == value and bool(path.parts)
            and path.parts[0] != QUARANTINE and ".." not in path.parts)


def valid_process_target(pid, unit):
    return type(pid) is int and 1 < pid < 1 << 31 and matches(UNIT_NAME, unit)


def validate_process_identity(request):
    require(valid_process_target(request["pid"], request["unit"])
            and type(request["uid"]) is int and 0 < request["uid"] < 0xFFFFFFFF
            and matches(VOLUME_ID, request["boot_id"]) and matches(SHA256, request["actor_id"]),
            "invalid_process_target")


def decode_token(token):
    require(isinstance(token, str) and len(token) <= 8192, "invalid_approval")
    parts = token.split(".")
    require(len(parts) == 3 and parts[0] == "v1", "invalid_approval")
    payload, signature = (base64.b64decode(part, altchars=b"-_", validate=True) for part in parts[1:])
    request = json.loads(payload)
    required = ("action", "endpoint", "agent", "alert", "signer", "lease", "issued_ms", "seconds")
    require(isinstance(request, dict), "invalid_approval_fields")
    action = request.get("action")
    require(action in RESPONSE_ACTIONS, "invalid_action")
    if action in FILE_ACTIONS:
        required += ("volume", "path", "sha256")
    elif action == "terminate":
        required += PROCESS_FIELDS
    elif action == "stop-launch":
        required += LAUNCH_FIELDS
    fields(request, required, "invalid_approval_fields")
    for key, pattern in (("endpoint", ENDPOINT), ("agent", AGENT), ("alert", ALERT_ID),
                         ("signer", IDENTITY), ("lease", ENDPOINT)):
        require(matches(pattern, request[key]), f"invalid_approval_{key}")
    if action in FILE_ACTIONS:
        require(matches(VOLUME_ID, request["volume"]) and matches(SHA256, request["sha256"])
                and valid_quarantine_path(request["path"]), "invalid_quarantine_target")
    elif action == "terminate":
        validate_process_identity(request)
    elif action == "stop-launch":
        require(matches(ENDPOINT, request["launch_id"]) and matches(VOLUME_ID, request["boot_id"]),
                "invalid_containment_target")
    seconds = request["seconds"]
    require(type(seconds) is int and
            (1 <= seconds <= MAX_DURATION if action in TIMED_ACTIONS else seconds == 0),
            "invalid_duration")
    require(type(request["issued_ms"]) is int, "invalid_issued_time")
    return request, payload, signature


def approval_from_wazuh():
    line = sys.stdin.buffer.readline(MAX_MESSAGE + 1)
    require(len(line) <= MAX_MESSAGE and line.endswith(b"\n"), "invalid_wazuh_message")
    message = json.loads(line)
    require(isinstance(message, dict) and type(message.get("version")) is int
            and message["version"] == 1 and message.get("command") == "add", "invalid_wazuh_command")
    parameters = message.get("parameters")
    require(isinstance(parameters, dict), "missing_wazuh_parameters")
    args = parameters.get("extra_args")
    require(isinstance(args, list) and len(args) == 1, "missing_signed_approval")
    return decode_token(args[0])


def verify(request, payload, signature):
    keys = restricted_file(SIGNERS)
    require(verify_ssh_signature(keys, request["signer"], NAMESPACE, payload, signature, STATE), "bad_signature")


def verify_ssh_signature(keys, signer, namespace, payload, signature, state_directory):
    with tempfile.TemporaryDirectory(dir=state_directory) as directory:
        allowed = Path(directory, "allowed")
        signed = Path(directory, "signature")
        allowed.write_bytes(keys)
        signed.write_bytes(signature)
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", signer,
             "-n", namespace, "-s", str(signed)],
            input=payload, capture_output=True, timeout=5, check=False,
        )
    return result.returncode == 0


def nft(*args, script=None):
    return subprocess.run(["/usr/sbin/nft", *args], input=script, text=True,
                          capture_output=True, timeout=5, check=True).stdout


def isolation_table():
    tables = json.loads(nft("-j", "list", "tables"))["nftables"]
    if not any(item.get("table", {}).get("family") == "inet"
               and item["table"].get("name") == "all_os_openedr_response" for item in tables):
        return None, []
    entries = json.loads(nft("-j", "list", "table", *TABLE.split()))["nftables"]
    comment = next((item["table"].get("comment", "") for item in entries if "table" in item), "")
    require(comment.startswith(TABLE_COMMENT) and matches(ENDPOINT, comment[len(TABLE_COMMENT):]),
            "foreign_firewall_table")
    lease_set = next((item["set"] for item in entries if item.get("set", {}).get("name") == "lease"), None)
    require(lease_set is not None, "invalid_isolation_table")
    elements = lease_set.get("elem", [])
    require(isinstance(elements, list), "invalid_isolation_table")
    return comment[len(TABLE_COMMENT):], elements


def owned_table():
    lease, elements = isolation_table()
    return lease, bool(elements)


def add_lease_elements(milliseconds):
    return f"add element {TABLE} lease {{ ipv4 timeout {milliseconds}ms, ipv6 timeout {milliseconds}ms }}"


def isolation_rules(lease, peers, milliseconds, replace):
    lines = [f"delete table {TABLE}"] if replace else []
    lines += [
        f'create table {TABLE} {{ comment "{TABLE_COMMENT}{lease}"; }}',
        f"add set {TABLE} lease {{ typeof meta nfproto; flags timeout; gc-interval 1s; }}",
        add_lease_elements(milliseconds),
        f"add chain {TABLE} input {{ type filter hook input priority 50; policy accept; }}",
        f"add chain {TABLE} output {{ type filter hook output priority 50; policy accept; }}",
        f"add chain {TABLE} forward {{ type filter hook forward priority 50; policy accept; }}",
        f'add rule {TABLE} input iifname "lo" accept',
        f'add rule {TABLE} output oifname "lo" accept',
    ]
    for address, port in peers:
        family = "ip" if address.version == 4 else "ip6"
        lines.extend([
            f"add rule {TABLE} input {family} saddr {address} tcp sport {port} ct state established ct direction reply accept",
            f"add rule {TABLE} output {family} daddr {address} tcp dport {port} ct direction original accept",
        ])
    lines += [
        f"add rule {TABLE} input ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept",
        f"add rule {TABLE} output ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept",
        *(f"add rule {TABLE} {chain} meta nfproto @lease counter drop" for chain in ("input", "output", "forward")),
    ]
    return "\n".join(lines) + "\n"


def audit(result, request=None, reason=None):
    file_action = request and request.get("action") in FILE_ACTIONS
    process_action = request and request.get("action") == "terminate"
    launch_stop = request and request.get("action") in ("local-stop", "stop-launch")
    event_name = "response.network_isolation"
    if file_action:
        event_name = "response.file_quarantine"
    elif process_action or launch_stop:
        event_name = "response.process_termination"
    event = {
        "openedr_source": "all-os-openedr",
        "openedr_schema": 1,
        "openedr_event": event_name,
        "openedr_event_id": uuid.uuid4().hex,
        "openedr_host": socket.gethostname(),
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "openedr_response_result": result,
    }
    if request:
        event.update({f"openedr_response_{key}": request[key]
                      for key in ("action", "agent", "alert", "signer", "lease") if key in request})
        if file_action and "sha256" in request:
            event["openedr_response_file_sha256"] = request["sha256"]
            event["openedr_response_volume_uuid"] = request["volume"]
        if process_action:
            event.update({f"openedr_response_process_{key}": request[key] for key in PROCESS_FIELDS})
        if launch_stop:
            event["openedr_containment_launch_id"] = request["launch_id"]
            if "boot_id" in request:
                event["openedr_boot_id"] = request["boot_id"]
        duration = request.get("seconds", 0)
        if duration:
            event["openedr_response_deadline_ms"] = request["issued_ms"] + duration * 1000
    if reason:
        event["openedr_response_reason"] = reason
    descriptor = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        require(info.st_uid == 0 and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022,
                "unsafe_audit_file")
        line = (json.dumps(event, separators=(",", ":")) + "\n").encode()
        if os.write(descriptor, line) != len(line):
            raise OSError("short audit write")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def consume_approval(request):
    watermark = STATE / "last_approval"
    try:
        previous = int(watermark.read_text(encoding="ascii"))
    except FileNotFoundError:
        previous = 0
    require(request["issued_ms"] > previous, "replayed_or_out_of_order")
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False, mode="w", encoding="ascii") as temporary:
        path = Path(temporary.name)
        try:
            temporary.write(str(request["issued_ms"]) + "\n")
            temporary.flush()
            os.fsync(temporary.fileno())
            path.replace(watermark)
            descriptor = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            path.unlink(missing_ok=True)


def approval_age(request):
    now_ms = time.time_ns() // 1_000_000
    age_ms = now_ms - request["issued_ms"]
    require(0 <= age_ms < MAX_DELIVERY_MS, "approval_outside_delivery_window")
    return age_ms


def isolation_expiries(elements):
    expires = {}
    for element in elements:
        data = element.get("elem") if isinstance(element, dict) else None
        require(isinstance(data, dict) and data.get("val") in ("ipv4", "ipv6")
                and type(data.get("expires")) is int and data["expires"] >= 0
                and data["val"] not in expires, "isolation_lease_not_active")
        expires[data["val"]] = data["expires"]
    return expires


def local_isolation_status():
    lease, elements = isolation_table()
    remaining = isolation_expiries(elements)
    status = "inactive"
    if remaining:
        status = "active" if remaining.keys() == {"ipv4", "ipv6"} else "degraded"
    return {"status": status, "lease": lease, "remaining_seconds": remaining}


def renew_isolation(request, *, local=False):
    lease, elements = isolation_table()
    require(lease == request["lease"], "wrong_active_lease")
    expires = isolation_expiries(elements)
    require(expires.keys() == {"ipv4", "ipv6"} and min(expires.values()) > 0, "isolation_lease_not_active")
    duration_ms = request["seconds"] * 1000
    age_ms = approval_age(request)
    # nft's JSON expiry is rounded down to whole seconds.
    previous_remaining_ms = (max(expires.values()) + 1) * 1000
    previous_deadline_ms = time.monotonic_ns() // 1_000_000 + previous_remaining_ms
    require(duration_ms - age_ms > previous_remaining_ms, "renewal_does_not_extend")
    if not local:
        consume_approval(request)
    audit("local_authorized" if local else "authorized", request)
    elapsed_ms = max(age_ms, time.time_ns() // 1_000_000 - request["issued_ms"])
    remaining_ms = duration_ms - elapsed_ms
    require(remaining_ms > 0, "approval_expired")
    require(time.monotonic_ns() // 1_000_000 + remaining_ms > previous_deadline_ms,
            "renewal_does_not_extend")
    # Recreate both timed elements in one batch without changing any rules.
    nft("-f", "-", script=f"delete element {TABLE} lease {{ ipv4, ipv6 }}\n"
                          f"{add_lease_elements(remaining_ms)}\n")
    audit("local_renewed" if local else "renewed", request)


def apply(request, peers):
    if request["action"] == "renew":
        return renew_isolation(request)
    lease, active = owned_table()
    age_ms = approval_age(request)
    if request["action"] == "release":
        require(lease is None or lease == request["lease"], "wrong_active_lease")
        consume_approval(request)
        audit("authorized", request)
        if lease:
            nft("delete", "table", *TABLE.split())
        audit("released" if active else "already_inactive", request)
        return
    require(not active, "already_isolated")
    require(age_ms < request["seconds"] * 1000, "approval_expired")
    consume_approval(request)
    audit("authorized", request)
    elapsed_ms = max(age_ms, time.time_ns() // 1_000_000 - request["issued_ms"])
    remaining_ms = request["seconds"] * 1000 - elapsed_ms
    require(remaining_ms > 0, "approval_expired")
    nft("-f", "-", script=isolation_rules(request["lease"], peers, remaining_ms, lease is not None))
    audit("isolated", request)


def apply_local_isolation(request, peers, seconds):
    require(type(seconds) is int and 1 <= seconds <= MAX_DURATION, "invalid_isolation_duration")
    previous, active = owned_table()
    require(not active, "already_isolated")
    deadline_ns = time.monotonic_ns() + seconds * 1_000_000_000
    request.update(seconds=seconds, issued_ms=time.time_ns() // 1_000_000)
    audit("local_authorized", request)
    remaining_ms = (deadline_ns - time.monotonic_ns()) // 1_000_000
    require(remaining_ms > 0, "local_isolation_expired")
    nft("-f", "-", script=isolation_rules(request["lease"], peers, remaining_ms, previous is not None))
    # Keep the console recovery ID visible even if the final receipt fails.
    print(request["lease"], flush=True)
    audit("local_isolated", request)


def open_directory(stack, path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, descriptor)
    return descriptor


def move_without_replacing(source, destination, metadata):
    require(destination.parent.resolve(strict=True) == destination.parent, "unsafe_quarantine_path")
    trusted_file(destination.parent)
    with ExitStack() as stack:
        source_dir = open_directory(stack, source.parent)
        destination_dir = open_directory(stack, destination.parent)
        current = os.stat(source.name, dir_fd=source_dir, follow_symlinks=False)
        require(os.path.samestat(metadata, current) and file_version(metadata) == file_version(current),
                "quarantine_source_changed")
        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        require(rename is not None, "atomic_rename_unavailable")
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(source_dir, os.fsencode(source.name), destination_dir, os.fsencode(destination.name),
                  RENAME_NOREPLACE) != 0:
            error = ctypes.get_errno()
            if error == errno.EEXIST:
                raise ValueError("quarantine_destination_exists")
            raise OSError(error, os.strerror(error))
        os.fsync(destination_dir)
        os.fsync(source_dir)


def quarantine_config(config):
    require(config is not None, "quarantine_disabled")
    fields(config, ("filesystem", "uuid"), "invalid_quarantine_config")
    require(matches(VOLUME_ID, config["uuid"]) and isinstance(config["filesystem"], str)
            and Path(config["filesystem"]).is_absolute(), "invalid_quarantine_config")
    return Path(config["filesystem"]), config["uuid"]


def quarantine_volume(filesystem, volume):
    root, device, identity = select_filesystem(filesystem)
    require(root == filesystem and str(identity) == volume, "quarantine_volume_mismatch")
    return root, device


def quarantine_receipt(path):
    try:
        original = json.loads(restricted_file(path))
    except RecursionError:
        raise ValueError("invalid_quarantine_receipt") from None
    fields(original, ("path", "sha256"), "invalid_quarantine_receipt")
    require(valid_quarantine_path(original["path"]) and matches(SHA256, original["sha256"]),
            "invalid_quarantine_receipt")
    return original


@contextmanager
def verified_quarantine_file(root, device, source, digest):
    require(source.resolve(strict=True) == source, "unsafe_quarantine_path")
    with open_candidate(root, device, source) as (descriptor, metadata):
        require(metadata.st_nlink == 1 and metadata.st_mode & 0o111
                and not metadata.st_mode & (stat.S_ISUID | stat.S_ISGID), "unsafe_quarantine_executable")
        measurement = inspect_descriptor(descriptor)
        require(measurement.get("openedr_executable_format") in ("elf", "script")
                and measurement.get("openedr_executable_sha256") == digest,
                "quarantine_digest_mismatch")
        yield metadata


def quarantine_ids(vault, after):
    with os.scandir(vault) as entries:
        for entry in entries:
            name = entry.name.removesuffix(".json")
            if name <= after or not matches(ENDPOINT, name):
                continue
            if name != entry.name:
                try:
                    (vault / name).lstat()
                except FileNotFoundError:
                    pass
                else:
                    continue
            yield name


def quarantine_item(root, device, stored):
    row = {"id": stored.name}
    try:
        row.update(quarantine_receipt(stored.with_suffix(".json")))
    except FileNotFoundError:
        return {**row, "status": "receipt_missing"}
    except (OSError, ValueError):
        return {**row, "status": "receipt_unverified"}
    try:
        stored.lstat()
    except FileNotFoundError:
        return {**row, "status": "receipt_only"}
    except OSError:
        return {**row, "status": "payload_unverified"}
    try:
        with verified_quarantine_file(root, device, stored, row["sha256"]):
            return {**row, "status": "held"}
    except (OSError, ValueError):
        return {**row, "status": "payload_unverified"}


def quarantine_inventory(config, *, after, limit):
    filesystem, volume = quarantine_config(config)
    root, device = quarantine_volume(filesystem, volume)
    vault = root / QUARANTINE
    try:
        private_directory(vault, create=False)
    except FileNotFoundError:
        return {"volume": volume, "items": [], "next_after": None}
    require(vault.stat().st_dev == device, "quarantine_volume_mismatch")
    identifiers = heapq.nsmallest(limit + 1, quarantine_ids(vault, after))
    page = identifiers[:limit]
    return {
        "volume": volume,
        "items": [quarantine_item(root, device, vault / name) for name in page],
        "next_after": page[-1] if len(identifiers) > limit else None,
    }


@contextmanager
def response_lock(*, shared=False):
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield


def apply_file_response(request, config, *, local=False):
    filesystem, volume = quarantine_config(config)
    restore = request["action"] == "restore"
    if local and restore:
        request["volume"] = volume
    if not local:
        approval_age(request)
    require(request["volume"] == volume, "quarantine_volume_mismatch")
    if not restore:
        require(valid_quarantine_path(request["path"]) and matches(SHA256, request["sha256"]),
                "invalid_quarantine_target")
    root, device = quarantine_volume(filesystem, volume)
    vault = root / QUARANTINE
    stored = vault / request["lease"]
    receipt = stored.with_suffix(".json")
    if restore:
        private_directory(vault, create=False)
        require(vault.stat().st_dev == device, "quarantine_volume_mismatch")
        original = quarantine_receipt(receipt)
        if local:
            request.update(original)
        require(original == {key: request[key] for key in ("path", "sha256")}, "quarantine_receipt_mismatch")
    target = root / request["path"]
    source, destination = (stored, target) if restore else (target, stored)
    with verified_quarantine_file(root, device, source, request["sha256"]) as metadata:
        if not local:
            approval_age(request)
            consume_approval(request)
        reason = "local_console" if local else None
        audit("authorized", request, reason)
        if not restore:
            private_directory(vault)
            require(vault.stat().st_dev == device, "quarantine_volume_mismatch")
            with ExitStack() as stack:
                os.fsync(open_directory(stack, root))
                try:
                    with receipt.open("x", encoding="utf-8") as stream:
                        json.dump({key: request[key] for key in ("path", "sha256")}, stream)
                        stream.flush()
                        os.fsync(stream.fileno())
                except FileExistsError:
                    raise ValueError("quarantine_receipt_exists") from None
                os.fsync(open_directory(stack, vault))
        move_without_replacing(source, destination, metadata)
    if local and not restore:
        # Keep the recovery ID available if the final audit write fails.
        print(request["lease"], flush=True)
    audit("restored" if restore else "quarantined", request, reason)


def verify_process_scope(request, pidfd, cgroup):
    pid = request["pid"]
    snapshot = actor_snapshot(pid, pidfd, request["boot_id"])
    require(snapshot.get("openedr_file_actor_id") == request["actor_id"], "process_identity_mismatch")
    directory = Path(f"/proc/{pid}")
    entries = (directory / "status").read_text(encoding="utf-8", errors="replace").splitlines()
    status = dict(line.split(":", 1) for line in entries if ":" in line)
    require(status.get("Tgid", "").strip() == str(pid)
            and status.get("Uid", "").split() == [str(request["uid"])] * 4
            and status.get("NoNewPrivs", "").strip() == "1"
            and all(int(status.get(key, "1"), 16) == 0 for key in ("CapEff", "CapPrm", "CapInh", "CapAmb")),
            "unsafe_process_credentials")
    require((directory / "cgroup").read_text().splitlines() == [f"0::{cgroup}"], "process_unit_mismatch")
    trusted_file(CGROUP_ROOT / cgroup.lstrip("/") / "cgroup.procs")


def process_target_uid(unit, targets):
    uid = targets.get(unit) if isinstance(targets, dict) else None
    require(type(uid) is int and 0 < uid < 0xFFFFFFFF, "process_target_not_enrolled")
    return uid


@contextmanager
def process_descriptor(pid):
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        raise ValueError("process_not_running") from None
    try:
        yield pidfd
    finally:
        os.close(pidfd)


def inspect_local_process(pid, unit, targets):
    require(valid_process_target(pid, unit), "invalid_process_target")
    uid = process_target_uid(unit, targets)
    boot_id = BOOT_ID.read_text().strip()
    with process_descriptor(pid) as pidfd:
        actor_id = actor_snapshot(pid, pidfd, boot_id).get("openedr_file_actor_id")
        require(matches(SHA256, actor_id), "process_identity_unavailable")
        identity = {"pid": pid, "uid": uid, "unit": unit, "boot_id": boot_id, "actor_id": actor_id}
        verify_process_scope(identity, pidfd, f"/system.slice/{unit}")
    return identity


def apply_process_response(request, targets, *, local=False):
    if local:
        validate_process_identity(request)
    require(process_target_uid(request["unit"], targets) == request["uid"], "process_target_not_enrolled")
    require(BOOT_ID.read_text().strip() == request["boot_id"], "process_boot_mismatch")
    if not local:
        approval_age(request)
    cgroup = f"/system.slice/{request['unit']}"
    reason = "local_console" if local else None
    with process_descriptor(request["pid"]) as pidfd:
        verify_process_scope(request, pidfd, cgroup)
        if not local:
            approval_age(request)
            consume_approval(request)
        audit("authorized", request, reason)
        verify_process_scope(request, pidfd, cgroup)
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        confirmed = any(events & select.POLLIN for _, events in poller.poll(5000))
        result = "terminated" if confirmed else "termination_pending"
        audit(result, request, reason)
        return result


def containment_socket_ids():
    broker_uid = pwd.getpwnam("openedr-broker").pw_uid
    try:
        directory = CONTROL_DIRECTORY.lstat()
    except FileNotFoundError:
        return broker_uid, []
    require(broker_uid != 0 and directory.st_uid == broker_uid
            and stat.S_ISDIR(directory.st_mode) and not directory.st_mode & 0o077,
            "unsafe_containment_control_directory")
    launches = []
    for path in CONTROL_DIRECTORY.iterdir():
        if not matches(ENDPOINT, path.name):
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if info.st_uid == broker_uid and stat.S_ISSOCK(info.st_mode) and not info.st_mode & 0o077:
            launches.append(path.name)
    return broker_uid, sorted(launches)


def live_containment_launches():
    broker_uid, candidates = containment_socket_ids()
    launches = []
    for launch_id in candidates:
        try:
            # Authenticate the current listener without sending a control command.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
                channel.setblocking(False)
                channel.connect(str(CONTROL_DIRECTORY / launch_id))
                if peer_uid(channel) == broker_uid:
                    launches.append(launch_id)
        except (FileNotFoundError, ConnectionRefusedError, BlockingIOError):
            continue
    return launches


def apply_containment_stop(request, *, allowed=False, report=True):
    launch_id = request["launch_id"]
    signed = request["action"] == "stop-launch"
    if signed:
        require(allowed is True, "containment_stop_disabled")
        require(BOOT_ID.read_text().strip() == request["boot_id"], "containment_boot_mismatch")
        approval_age(request)
    broker_uid = pwd.getpwnam("openedr-broker").pw_uid
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(5)
        try:
            channel.connect(str(CONTROL_DIRECTORY / launch_id))
        except (FileNotFoundError, ConnectionRefusedError):
            raise ValueError("launch_not_running") from None
        require(broker_uid != 0 and peer_uid(channel) == broker_uid, "unexpected_containment_broker")
        if signed:
            approval_age(request)
            consume_approval(request)
        audit("authorized", request)
        if signed:
            approval_age(request)
        try:
            channel.sendall(STOP)
            require(channel.recv(1) == STOPPED, "launch_finished_without_operator_stop")
        except (TimeoutError, BrokenPipeError, ConnectionResetError):
            raise ValueError("operator_stop_unconfirmed") from None
    audit("terminated", request, "operator_stopped")
    if not signed and report:
        print(f"stopped {launch_id}")


def inspect_containment_launch(launch_id):
    info = read_control_record(launch_id, INFO, INFO_LIMIT)
    fields(info, {"launch_id", "requester_uid", "application", "sha256", "verdict",
                  "interpreter", "python_module", "sandbox_pid"}, "invalid_launch_details")
    require(info["launch_id"] == launch_id and matches(SHA256, info["sha256"])
            and type(info["requester_uid"]) is int and info["requester_uid"] >= 0
            and isinstance(info["application"], str) and info["verdict"] in ("trusted", "unknown")
            and all(info[key] is None or isinstance(info[key], str) for key in ("interpreter", "python_module"))
            and (info["sandbox_pid"] is None or type(info["sandbox_pid"]) is int and info["sandbox_pid"] > 0),
            "invalid_launch_details")
    return info


def stop_containment_digest(digest):
    return {"sha256": digest, **stop_containment_digests({digest})}


def stop_containment_digests(denied):
    if not denied:
        return {"stopped": [], "unconfirmed": []}

    def matches_denial(launch_id, details):
        measured = details["sha256"]
        if measured in denied:
            return True
        digests = read_control_record(launch_id, DIGESTS, DIGESTS_LIMIT)
        require(isinstance(digests, list) and all(matches(SHA256, item) for item in digests)
                and measured in digests, "invalid_launch_digests")
        return not denied.isdisjoint(digests)

    return stop_matching_containment(matches_denial)


def stop_containment_account(uid):
    return stop_matching_containment(lambda _launch_id, details: details["requester_uid"] == uid)


def stop_matching_containment(selected):
    stopped, unconfirmed = [], []
    private_directory(STATE)
    private_directory(LOG.parent)
    _, candidates = containment_socket_ids()
    for launch_id in candidates:
        try:
            if not selected(launch_id, inspect_containment_launch(launch_id)):
                continue
            apply_containment_stop({"action": "local-stop", "launch_id": launch_id}, report=False)
        except (OSError, ValueError) as error:
            if not isinstance(error, ValueError) or str(error) != "launch_not_running":
                unconfirmed.append(launch_id)
        else:
            stopped.append(launch_id)
    return {"stopped": stopped, "unconfirmed": unconfirmed}


def serve(local_release, local_restore=None, *, expected_lease=None, local_stop=None,
          local_isolate=None, local_renew=None, local_quarantine=None, local_terminate=None):
    request = None
    audit_ready = False
    os.umask(0o077)
    try:
        private_directory(STATE)
        private_directory(LOG.parent)
        audit_ready = True
        if local_stop is not None:
            request = {"action": "local-stop", "launch_id": local_stop}
            apply_containment_stop(request)
            return 0
        local_operation = local_release or any(value is not None for value in (
            local_restore, local_isolate, local_renew, local_quarantine, local_terminate,
        ))
        if not local_operation:
            candidate, payload, signature = approval_from_wazuh()
        with response_lock():
            if local_release:
                request = {"action": "release"}
                if expected_lease is not None:
                    request["lease"] = expected_lease
                lease, active = owned_table()
                require(expected_lease is None or lease is None or lease == expected_lease, "wrong_active_lease")
                if lease:
                    request["lease"] = lease
                    nft("delete", "table", *TABLE.split())
                audit("local_release", request, reason="active_lease_removed" if active else "already_inactive")
                return 0
            if local_isolate is not None:
                request = {"action": "local-isolate", "lease": uuid.uuid4().hex}
                _, agent, peers, _ = load_config(check_enrollment=False)
                request["agent"] = agent
                apply_local_isolation(request, peers, local_isolate)
                return 0
            if local_renew is not None:
                lease, seconds = local_renew
                request = {"action": "local-renew", "lease": lease}
                require(matches(ENDPOINT, lease), "invalid_isolation_lease")
                require(type(seconds) is int and 1 <= seconds <= MAX_DURATION, "invalid_isolation_duration")
                request.update(seconds=seconds, issued_ms=time.time_ns() // 1_000_000)
                renew_isolation(request, local=True)
                return 0
            if local_restore is not None or local_quarantine is not None:
                if local_restore is not None:
                    request = {"action": "restore", "lease": local_restore}
                else:
                    volume, path, digest = local_quarantine
                    request = {"action": "quarantine", "lease": uuid.uuid4().hex,
                               "volume": volume, "path": path, "sha256": digest}
                _, agent, _, config = load_config(check_enrollment=False)
                request["agent"] = agent
                apply_file_response(request, config.get("quarantine"), local=True)
                return 0
            if local_terminate is not None:
                request = {**local_terminate, "action": "terminate", "lease": uuid.uuid4().hex}
                _, agent, _, config = load_config(check_enrollment=False)
                request["agent"] = agent
                result = apply_process_response(request, config.get("process_targets"), local=True)
                print(json.dumps({"response_id": request["lease"], "result": result}))
                return 0 if result == "terminated" else 1
            endpoint, agent, peers, config = load_config()
            require((candidate["endpoint"], candidate["agent"]) == (endpoint, agent), "wrong_endpoint")
            verify(candidate, payload, signature)
            request = candidate
            if request["action"] in FILE_ACTIONS:
                apply_file_response(request, config.get("quarantine"))
            elif request["action"] == "terminate":
                apply_process_response(request, config.get("process_targets"))
            elif request["action"] == "stop-launch":
                apply_containment_stop(request, allowed=config.get("containment_stop"))
            else:
                apply(request, peers)
        return 0
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        rejected = type(error) is ValueError and re.fullmatch("[a-z_]+", str(error))
        reason = str(error) if rejected else "response_error"
        if audit_ready:
            try:
                audit("rejected" if rejected else "error", request, reason)
            except (OSError, ValueError):
                pass
        print(f"all-os-openedr response: {reason}", file=sys.stderr)
        return 1


def sign(options):
    lease = options.lease
    if options.action in ("isolate", "quarantine", "terminate", "stop-launch") and lease is None:
        lease = uuid.uuid4().hex
    request = {
        "action": options.action, "endpoint": options.endpoint, "agent": options.agent,
        "alert": options.alert, "signer": options.signer, "lease": lease,
        "issued_ms": time.time_ns() // 1_000_000, "seconds": options.seconds,
    }
    if options.action in FILE_ACTIONS:
        request.update(volume=options.volume, path=options.path, sha256=options.sha256)
    elif any(value is not None for value in (options.volume, options.path, options.sha256)):
        raise ValueError("File response fields require quarantine or restore")
    process = {field: getattr(options, field) for field in PROCESS_FIELDS}
    launch = {field: getattr(options, field) for field in LAUNCH_FIELDS}
    if options.action == "terminate":
        request.update(process)
    elif any(value is not None for field, value in process.items() if field != "boot_id" or options.action != "stop-launch"):
        raise ValueError("Process response fields require terminate")
    if options.action == "stop-launch":
        request.update(launch)
    elif options.launch_id is not None:
        raise ValueError("Launch ID requires stop-launch")
    payload = json.dumps(request, separators=(",", ":")).encode()
    encoded = base64.urlsafe_b64encode(payload).decode()
    decode_token(f"v1.{encoded}.")
    signature = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", options.key, "-n", NAMESPACE],
        input=payload, stdout=subprocess.PIPE, check=True,
    ).stdout
    token = f"v1.{encoded}.{base64.urlsafe_b64encode(signature).decode()}"
    label = {"quarantine": "Quarantine ID", "restore": "Quarantine ID", "terminate": "Response ID",
             "stop-launch": "Response ID"}.get(
        options.action, "Lease",
    )
    print(f"{label} {lease}", file=sys.stderr)
    print(json.dumps({"command": "!all-os-openedr-response", "arguments": [token]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_subparsers(dest="operation", required=True)
    options.add_parser("receive")
    local_isolate = options.add_parser("local-isolate", help="isolate the endpoint from its root console")
    local_isolate.add_argument("--seconds", type=int, required=True, help=f"isolation duration from 1 to {MAX_DURATION} seconds")
    local_renew = options.add_parser("local-renew", help="extend a matching active lease from the root console")
    local_renew.add_argument("--lease", required=True, help="current network isolation lease ID")
    local_renew.add_argument("--seconds", type=int, required=True, help=f"duration from now, from 1 to {MAX_DURATION} seconds")
    options.add_parser("local-isolation-status", help="show the current kernel lease and remaining timers")
    local_release = options.add_parser("local-release")
    local_release.add_argument("--lease", help="release only the specified network isolation lease")
    local_quarantine = options.add_parser("local-quarantine", help="quarantine a managed file from the root console")
    local_quarantine.add_argument("--volume", required=True, help="managed ext4 volume UUID")
    local_quarantine.add_argument("--path", required=True, help="executable path relative to the managed volume")
    local_quarantine.add_argument("--sha256", required=True, help="expected executable digest")
    quarantine_list = options.add_parser("local-quarantine-list", help="verify quarantine receipts and held files")
    quarantine_list.add_argument("--after", default="", help="resume after this quarantine ID")
    quarantine_list.add_argument("--limit", type=int, default=QUARANTINE_PAGE_LIMIT,
                                 help=f"entries to inspect, up to {QUARANTINE_PAGE_LIMIT}")
    local_restore = options.add_parser("local-restore")
    local_restore.add_argument("--lease", required=True, help="ID printed when the file was quarantined")
    local_target = options.add_parser("local-process-target", help="inspect a process in an enrolled service")
    local_target.add_argument("--pid", type=int, required=True)
    local_target.add_argument("--unit", required=True, help="enrolled systemd service unit")
    local_terminate = options.add_parser("local-terminate", help="terminate the exact inspected process")
    local_terminate.add_argument("--pid", type=int, required=True)
    local_terminate.add_argument("--uid", type=int, required=True)
    local_terminate.add_argument("--unit", required=True)
    local_terminate.add_argument("--boot-id", required=True)
    local_terminate.add_argument("--actor-id", required=True)
    local_stop = options.add_parser("local-stop")
    local_stop.add_argument("--launch-id", required=True, help="live brokered containment launch ID")
    options.add_parser("local-list", help="list live brokered containment launch IDs")
    local_info = options.add_parser("local-launch-info", help="inspect a live brokered containment launch")
    local_info.add_argument("--launch-id", required=True)
    signer = options.add_parser("sign")
    signer.add_argument("action", choices=RESPONSE_ACTIONS)
    signer.add_argument("--endpoint", required=True)
    signer.add_argument("--agent", required=True)
    signer.add_argument("--alert", required=True)
    signer.add_argument("--signer", required=True)
    signer.add_argument("--key", required=True)
    signer.add_argument("--lease")
    signer.add_argument("--seconds", type=int, default=0)
    signer.add_argument("--volume", help="managed ext4 volume UUID for a file response")
    signer.add_argument("--path", help="executable path relative to the managed volume")
    signer.add_argument("--sha256", help="expected executable digest")
    signer.add_argument("--pid", type=int, help="PID recorded in the process actor alert")
    signer.add_argument("--uid", type=int, help="enrolled non-root service UID")
    signer.add_argument("--boot-id", help="endpoint boot ID recorded in the alert")
    signer.add_argument("--actor-id", help="PID-backed actor ID recorded in the alert")
    signer.add_argument("--unit", help="enrolled systemd service unit in system.slice")
    signer.add_argument("--launch-id", help="containment launch ID recorded in the alert")
    parsed = parser.parse_args()
    if parsed.operation == "sign":
        try:
            sign(parsed)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            parser.error(str(error))
        return 0
    if os.geteuid() != 0:
        parser.error("this operation requires root")
    if parsed.operation == "local-list":
        try:
            for launch_id in live_containment_launches():
                print(launch_id)
        except (KeyError, OSError, ValueError) as error:
            parser.error(f"cannot list containment launches: {error}")
        return 0
    if parsed.operation == "local-isolation-status":
        try:
            status = local_isolation_status()
        except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
            parser.error(f"cannot read network isolation status: {error}")
        print(json.dumps(status))
        return 1 if status["status"] == "degraded" else 0
    if parsed.operation in ("local-isolate", "local-renew"):
        if not 1 <= parsed.seconds <= MAX_DURATION:
            parser.error(f"isolation duration must be between 1 and {MAX_DURATION} seconds")
        if parsed.operation == "local-isolate":
            return serve(False, local_isolate=parsed.seconds)
        if not matches(ENDPOINT, parsed.lease):
            parser.error("invalid network isolation lease ID")
        return serve(False, local_renew=(parsed.lease, parsed.seconds))
    if parsed.operation == "local-release":
        if parsed.lease is not None and not matches(ENDPOINT, parsed.lease):
            parser.error("invalid network isolation lease ID")
        return serve(True, expected_lease=parsed.lease)
    if parsed.operation == "local-process-target":
        try:
            _, _, _, config = load_config(check_enrollment=False)
            identity = inspect_local_process(parsed.pid, parsed.unit, config.get("process_targets"))
        except (KeyError, OSError, ValueError) as error:
            parser.error(f"cannot inspect process target: {error}")
        print(json.dumps(identity))
        return 0
    if parsed.operation == "local-terminate":
        return serve(False, local_terminate={field: getattr(parsed, field) for field in PROCESS_FIELDS})
    if parsed.operation == "local-stop":
        if not matches(ENDPOINT, parsed.launch_id):
            parser.error("invalid containment launch ID")
        return serve(False, local_stop=parsed.launch_id)
    if parsed.operation == "local-launch-info":
        if not matches(ENDPOINT, parsed.launch_id):
            parser.error("invalid containment launch ID")
        try:
            print(json.dumps(inspect_containment_launch(parsed.launch_id)))
        except (KeyError, OSError, ValueError) as error:
            parser.error(f"cannot inspect containment launch: {error}")
        return 0
    if parsed.operation == "local-quarantine":
        return serve(False, local_quarantine=(parsed.volume, parsed.path, parsed.sha256))
    if parsed.operation == "local-quarantine-list":
        if parsed.after and not matches(ENDPOINT, parsed.after):
            parser.error("invalid quarantine cursor")
        if not 1 <= parsed.limit <= QUARANTINE_PAGE_LIMIT:
            parser.error(f"quarantine page size must be between 1 and {QUARANTINE_PAGE_LIMIT}")
        os.umask(0o077)
        try:
            private_directory(STATE)
            with response_lock(shared=True):
                _, _, _, config = load_config(check_enrollment=False)
                page = quarantine_inventory(config.get("quarantine"), after=parsed.after, limit=parsed.limit)
        except (KeyError, OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
            parser.error(f"cannot inspect quarantine: {error}")
        print(json.dumps(page))
        return 0
    if parsed.operation == "local-restore" and not matches(ENDPOINT, parsed.lease):
        parser.error("invalid quarantine ID")
    return serve(False, parsed.lease if parsed.operation == "local-restore" else None)


if __name__ == "__main__":
    raise SystemExit(main())
