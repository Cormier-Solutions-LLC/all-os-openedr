"""Apply a signed executable verdict catalog to the enrolled Debian endpoint."""

import argparse
import fcntl
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .apparmor_policy import trusted_file
from .executable import (
    LOCAL_BLOCKS, LOCAL_BLOCKS_REQUIRED, MAX_CATALOG_SIZE, POLICY_TARGET, SHA256, SIGNED_CATALOG,
    SIGNED_CATALOG_ENROLLMENT, SIGNED_CATALOG_EXPECTED,
    SIGNED_CATALOG_TARGET,
    file_version, parse_catalog, read_catalog_payload, read_catalog_record, read_catalog_target, read_local_blocks,
    unique_fields,
)
from .ima_policy import approval_scope, revoke_denied_approvals
from .launch_broker import read_policy
from .response import restricted_file, stop_containment_digests, verify_ssh_signature


CONFIG = SIGNED_CATALOG_ENROLLMENT
SIGNERS = CONFIG.with_name("executable-policy-signers")
CATALOG = SIGNED_CATALOG
CHECKPOINT = CONFIG.with_name("executable-policy-checkpoint.json")
PENDING_STOPS = CHECKPOINT.with_name("executable-policy-pending-stops.sha256")
PENDING_LOCAL_STOPS = LOCAL_BLOCKS.with_suffix(".pending-stops")
LOG = Path("/var/log/all-os-openedr-policy/changes.jsonl")
NAMESPACE = "all-os-openedr-executable-policy-v1"
MAX_SIGNATURE = 16 * 1024
RECOVERY_UNIT = "all-os-openedr-policy-recovery.service"


class Rejected(ValueError):
    pass


def protected_directory(path):
    trusted_file(path)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise OSError("Expected a root-owned directory")


def local_enrollment():
    enrollment = json.loads(restricted_file(CONFIG), object_pairs_hook=unique_fields)
    if (not isinstance(enrollment, dict) or not {"schema", "target"} <= enrollment.keys() <= {"schema", "target", "ima_approvals"}
            or type(enrollment["schema"]) is not int or enrollment["schema"] != 1
            or not isinstance(enrollment["target"], str) or not POLICY_TARGET.fullmatch(enrollment["target"])):
        raise Rejected("invalid_enrollment")
    scope = approval_scope(enrollment["ima_approvals"]) if "ima_approvals" in enrollment else None
    return enrollment["target"], scope


def local_target():
    return local_enrollment()[0]


def read_input(path, limit):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= limit:
            raise Rejected("invalid_input_file")
        data = stream.read(limit + 1)
        if len(data) != metadata.st_size or file_version(metadata) != file_version(os.fstat(stream.fileno())):
            raise Rejected("input_changed_while_reading")
    return data


def current_catalog(target, *, has_checkpoint=False, recover_invalid=False):
    try:
        digest, catalog = read_catalog_record(CATALOG)
    except FileNotFoundError:
        if not has_checkpoint and (CHECKPOINT.exists() or read_catalog_target(SIGNED_CATALOG_TARGET) is not None):
            raise Rejected("active_catalog_missing")
        return None, {"revision": 0}
    except (OSError, ValueError, RecursionError) as error:
        if recover_invalid:
            return None, {"revision": 0}
        raise Rejected("active_catalog_invalid") from error
    if catalog.get("target", target) != target:
        raise Rejected("active_catalog_target_mismatch")
    return digest, catalog


def read_checkpoint(target):
    try:
        payload = read_catalog_payload(CHECKPOINT)
        catalog = parse_catalog(payload)
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError, RecursionError) as error:
        raise Rejected("checkpoint_invalid") from error
    if catalog["schema"] != 2 or catalog["target"] != target:
        raise Rejected("checkpoint_target_mismatch")
    return payload, catalog


def active_signed_catalog(target):
    digest, catalog = current_catalog(target)
    checkpoint, _ = read_checkpoint(target)
    expected = read_catalog_payload(SIGNED_CATALOG_EXPECTED)
    if (catalog.get("schema") != 2 or checkpoint is None or digest != hashlib.sha256(checkpoint).hexdigest()
            or expected != (digest + "\n").encode("ascii") or check_sensor_target(target) != target):
        raise Rejected("The signed policy is not fully active")
    return digest, catalog


def require_signed_launch_policy(target):
    _, _, launch_catalog, _, downloads = read_policy()
    if Path(launch_catalog) != CATALOG or downloads.get("catalog_target") != target:
        raise Rejected("The launch brokers do not use this signed policy")


def stop_signed_denials():
    target = local_target()
    digest, catalog = active_signed_catalog(target)
    require_signed_launch_policy(target)
    denied = {value for value, verdict in catalog["verdicts"].items() if verdict == "untrusted"}
    return {"revision": catalog["revision"], "catalogSha256": digest, **stop_containment_digests(denied)}


def report_signed_stops():
    stopped = stop_signed_denials()
    print(json.dumps(stopped))
    return 1 if stopped["unconfirmed"] else 0


def read_pending_stops():
    try:
        contents = read_catalog_payload(PENDING_STOPS)
    except FileNotFoundError:
        return set()
    digests = contents.decode("ascii").splitlines()
    if not 1 <= len(digests) <= 2 or not all(SHA256.fullmatch(digest) for digest in digests):
        raise Rejected("invalid_pending_signed_stops")
    return set(digests)


def save_pending_stop(digest, checkpoint_payload):
    pending = read_pending_stops()
    # Keep the current request if the process exits before replacing its checkpoint.
    if checkpoint_payload is not None:
        pending.intersection_update({hashlib.sha256(checkpoint_payload).hexdigest()})
    else:
        pending.clear()
    pending.add(digest)
    update_catalog("".join(value + "\n" for value in sorted(pending)).encode("ascii"), destination=PENDING_STOPS)
    sync_directory(PENDING_STOPS.parent)


def finish_pending_stops():
    pending = read_pending_stops()
    if not pending:
        return 0
    digest, _ = active_signed_catalog(local_target())
    if digest in pending:
        result = report_signed_stops()
        if result:
            return result
    PENDING_STOPS.unlink()
    sync_directory(PENDING_STOPS.parent)
    return 0


def update_catalog(payload, *, destination=None):
    destination = CATALOG if destination is None else destination
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
        path = Path(temporary.name)
        try:
            temporary.write(payload)
            temporary.flush()
            os.fchmod(temporary.fileno(), 0o644)
            os.fsync(temporary.fileno())
            path.replace(destination)
        finally:
            path.unlink(missing_ok=True)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def check_sensor_target(target):
    previous = read_catalog_target(SIGNED_CATALOG_TARGET)
    if previous is not None and previous != target:
        raise Rejected("sensor_catalog_target_mismatch")
    return previous


def publish_sensor_target(target):
    if check_sensor_target(target) is None:
        update_catalog((target + "\n").encode("ascii"), destination=SIGNED_CATALOG_TARGET)
        sync_directory(SIGNED_CATALOG_TARGET.parent)


def publish_expected_catalog(digest):
    update_catalog((digest + "\n").encode("ascii"), destination=SIGNED_CATALOG_EXPECTED)
    sync_directory(SIGNED_CATALOG_EXPECTED.parent)


def policy_event(result, target=None, catalog=None, digest=None, reason=None, *, ima_revoked=None):
    event = {
        "openedr_source": "all-os-openedr",
        "openedr_schema": 1,
        "openedr_event": "endpoint.executable_policy",
        "openedr_event_id": uuid.uuid4().hex,
        "openedr_host": socket.gethostname(),
        "openedr_observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "openedr_policy_result": result,
    }
    if target is not None:
        event["openedr_policy_target"] = target
    if digest is not None:
        event["openedr_executable_catalog_sha256"] = digest
    if catalog is not None:
        event["openedr_policy_revision"] = catalog.get("revision", 0)
        if "signer" in catalog:
            event["openedr_policy_signer"] = catalog["signer"]
    if reason is not None:
        event["openedr_policy_reason"] = reason
    if ima_revoked is not None:
        event["openedr_policy_ima_revoked"] = ima_revoked
    return event


def open_log():
    protected_directory(LOG.parent.parent)
    LOG.parent.mkdir(mode=0o750, exist_ok=True)
    protected_directory(LOG.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    log = os.fdopen(os.open(LOG, flags, 0o640), "ab")
    metadata = os.fstat(log.fileno())
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        log.close()
        raise OSError("Expected a root-owned regular audit file")
    return log


def emit(event, log=None):
    line = json.dumps(event, separators=(",", ":"))
    if log is not None:
        data = (line + "\n").encode()
        if os.write(log.fileno(), data) != len(data):
            raise OSError("Incomplete audit write")
        os.fsync(log.fileno())
    print(line)


@contextmanager
def catalog_lock(lock_path=None):
    if lock_path is None:
        lock_path = CONFIG.with_name("executable-policy.lock")
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(lock_path, flags, 0o600), "r+b") as lock:
        metadata = os.fstat(lock.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077
                or metadata.st_nlink != 1):
            raise OSError("Expected a private root-owned policy lock")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def local_blocks_lock():
    protected_directory(LOCAL_BLOCKS.parent)
    return catalog_lock(LOCAL_BLOCKS.with_suffix(".lock"))


def reconcile_local_blocks(blocked):
    if not blocked or not os.path.lexists(CONFIG):
        return None
    protected_directory(CONFIG.parent)
    with catalog_lock():
        _, scope = local_enrollment()
        if scope is None:
            return None
        return revoke_denied_approvals(scope, dict.fromkeys(blocked, "untrusted"))


def read_pending_local_stops():
    try:
        values = read_catalog_payload(PENDING_LOCAL_STOPS).decode("ascii").splitlines()
    except FileNotFoundError:
        return set()
    if len(set(values)) != len(values) or any(not SHA256.fullmatch(value) for value in values):
        raise Rejected("invalid_pending_local_stops")
    return set(values)


def write_pending_local_stops(digests):
    if digests:
        payload = "".join(value + "\n" for value in sorted(digests)).encode("ascii")
        if len(payload) > MAX_CATALOG_SIZE:
            raise Rejected("Local executable stop list is full")
        update_catalog(payload, destination=PENDING_LOCAL_STOPS)
    else:
        PENDING_LOCAL_STOPS.unlink(missing_ok=True)
    sync_directory(PENDING_LOCAL_STOPS.parent)


def finish_pending_local_stops(blocked, digest=None):
    pending = read_pending_local_stops()
    active = pending & blocked
    selected = active if digest is None else active & {digest}
    result = 0
    if selected:
        stopped = stop_containment_digests(selected)
        print(json.dumps(stopped if digest is None else {"sha256": digest, **stopped}))
        if stopped["unconfirmed"]:
            result = 1
        else:
            active -= selected
    if active != pending:
        write_pending_local_stops(active)
    return result


def update_local_blocks(action, digest, log, *, stop_running=False):
    if not SHA256.fullmatch(digest):
        raise Rejected("Expected a lowercase SHA-256 digest")
    local_id, blocked = read_local_blocks()
    pending = read_pending_local_stops()
    active_pending = pending & blocked
    changed = (digest in blocked) != (action == "local-block")
    if changed:
        if action == "local-block":
            blocked.add(digest)
        else:
            blocked.remove(digest)
        payload = "".join(digest + "\n" for digest in sorted(blocked)).encode("ascii")
        if len(payload) > MAX_CATALOG_SIZE:
            raise Rejected("Local executable block list is full")
    if action == "local-block":
        if stop_running:
            active_pending.add(digest)
        if active_pending != pending:
            # Save the request first. Recovery stops only digests in the published block list.
            write_pending_local_stops(active_pending)
    if (changed or local_id is not None) and not os.path.lexists(LOCAL_BLOCKS_REQUIRED):
        # Persist the requirement before replacing the list so a missing file
        # during or after publication cannot be treated as an empty policy.
        update_catalog(b"required\n", destination=LOCAL_BLOCKS_REQUIRED)
        sync_directory(LOCAL_BLOCKS_REQUIRED.parent)
    if changed:
        update_catalog(payload, destination=LOCAL_BLOCKS)
        sync_directory(LOCAL_BLOCKS.parent)
    if action == "local-unblock" and active_pending - {digest} != pending:
        write_pending_local_stops(active_pending - {digest})
    revoked = None
    try:
        if action == "local-block":
            revoked = reconcile_local_blocks({digest})
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Managed launch block remains active. Repeat local-block after restoring IMA access: {error}",
              file=sys.stderr)
        event = policy_event("incomplete", reason="ima_reconciliation_failed")
        event["openedr_executable_sha256"] = digest
        emit(event, log)
        return 2
    event = policy_event("applied" if changed or revoked else "unchanged",
                         reason=action.replace("-", "_"), ima_revoked=revoked)
    event["openedr_executable_sha256"] = digest
    emit(event, log)
    return 0


def queue_policy_recovery():
    if not Path("/run/systemd/system").is_dir():
        return
    try:
        enabled = subprocess.run(["/usr/bin/systemctl", "is-enabled", "--quiet", RECOVERY_UNIT],
                                 timeout=5, stderr=subprocess.DEVNULL)
        if enabled.returncode == 0:
            subprocess.run(["/usr/bin/systemctl", "start", "--no-block", RECOVERY_UNIT], timeout=5)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"OpenEDR could not schedule policy recovery: {error}", file=sys.stderr)


def activate_catalog(payload, target, catalog, digest, log, *, reason=None, ima_scope=None):
    ima_revoked = None
    if ima_scope is not None:
        try:
            ima_revoked = revoke_denied_approvals(ima_scope, catalog["verdicts"])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"IMA approval reconciliation requires recovery before publishing the catalog: {error}", file=sys.stderr)
            emit(policy_event("incomplete", target, catalog, digest, "ima_reconciliation_failed"), log)
            return 2
    update_catalog(payload)
    try:
        sync_directory(CATALOG.parent)
    except OSError:
        emit(policy_event("applied", target, catalog, digest, "catalog_directory_sync_failed"), log)
        return 2
    try:
        publish_sensor_target(target)
    except (OSError, ValueError):
        emit(policy_event("applied", target, catalog, digest, "sensor_target_publication_failed"), log)
        return 2
    try:
        emit(policy_event("applied", target, catalog, digest, reason, ima_revoked=ima_revoked), log)
    except OSError:
        print("Policy is active. Run status --record to recover its receipt.", file=sys.stderr)
        return 2
    return 0


def apply(payload_path, signature_path, log, *, stop_running=False):
    target, ima_scope = local_enrollment()
    digest, verified = None, None
    try:
        payload = read_input(payload_path, MAX_CATALOG_SIZE)
        signature = read_input(signature_path, MAX_SIGNATURE)
        try:
            catalog = parse_catalog(payload)
        except (ValueError, RecursionError) as error:
            raise Rejected("invalid_catalog") from error
        if catalog["schema"] != 2:
            raise Rejected("unsigned_catalog_schema")
        keys = restricted_file(SIGNERS)
        if not verify_ssh_signature(keys, catalog["signer"], NAMESPACE, payload, signature, CONFIG.parent):
            raise Rejected("bad_signature")
        verified = catalog
        digest = hashlib.sha256(payload).hexdigest()
        if catalog["target"] != target:
            raise Rejected("wrong_target")
        checkpoint_payload, checkpoint = read_checkpoint(target)
        _, active = current_catalog(target, has_checkpoint=checkpoint is not None)
        if catalog["revision"] <= max(active.get("revision", 0), (checkpoint or {}).get("revision", 0)):
            raise Rejected("stale_or_replayed_revision")
        if checkpoint is not None and checkpoint["revision"] > active.get("revision", 0):
            raise Rejected("recover_pending_checkpoint_first")
        if active.get("schema") == 1 and read_catalog_target(SIGNED_CATALOG_TARGET) is not None:
            raise Rejected("active_catalog_invalid")
        check_sensor_target(target)
        if stop_running:
            require_signed_launch_policy(target)
    except Rejected as error:
        emit(policy_event("rejected", target, verified, digest, str(error)), log)
        return 1
    if stop_running:
        save_pending_stop(digest, checkpoint_payload)
    # Make the verified payload durable before readers are told to require it.
    update_catalog(payload, destination=CHECKPOINT)
    sync_directory(CHECKPOINT.parent)
    publish_expected_catalog(digest)
    result = activate_catalog(payload, target, catalog, digest, log, ima_scope=ima_scope)
    if result or not stop_running:
        return result
    try:
        result = finish_pending_stops()
    except (KeyError, OSError, ValueError) as error:
        print(f"Signed policy is active. Could not inspect or stop running launches: {error}", file=sys.stderr)
        result = 1
    if result:
        queue_policy_recovery()
    return result


def recover(log, *, if_pending=False):
    target, ima_scope = local_enrollment()
    payload, catalog = read_checkpoint(target)
    if catalog is None:
        raise Rejected("checkpoint_missing")
    active_digest, active = current_catalog(target, has_checkpoint=True, recover_invalid=True)
    if active.get("revision", 0) > catalog["revision"]:
        raise Rejected("checkpoint_older_than_active")
    published_target = check_sensor_target(target)
    digest = hashlib.sha256(payload).hexdigest()
    if if_pending:
        try:
            expected = read_catalog_payload(SIGNED_CATALOG_EXPECTED)
        except FileNotFoundError:
            expected = None
        checkpoint_digest = (digest + "\n").encode("ascii")
        if expected is not None and expected != checkpoint_digest:
            # A crash before switching the expected digest leaves the old
            # catalog and its marker intact alongside a newer checkpoint.
            if (active.get("schema") != 2 or active_digest is None
                    or expected != (active_digest + "\n").encode("ascii")
                    or active["revision"] >= catalog["revision"]):
                raise Rejected("checkpoint_does_not_match_expected_digest")
        if active_digest == digest and expected == checkpoint_digest and published_target == target:
            if ima_scope is not None and "untrusted" in catalog["verdicts"].values():
                try:
                    revoked = revoke_denied_approvals(ima_scope, catalog["verdicts"])
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    print(f"Active signed policy IMA reconciliation failed: {error}", file=sys.stderr)
                    emit(policy_event("incomplete", target, catalog, digest, "ima_reconciliation_failed"), log)
                    return 2
                if revoked:
                    emit(policy_event("applied", target, catalog, digest,
                                      "active_ima_reconciled", ima_revoked=revoked), log)
            return 0
    publish_expected_catalog(digest)
    return activate_catalog(payload, target, catalog, digest, log,
                            reason="recovered_from_checkpoint", ima_scope=ima_scope)


def recover_pending(log):
    result = 0
    if os.path.lexists(CHECKPOINT):
        try:
            protected_directory(CONFIG.parent)
            protected_directory(CATALOG.parent)
            with catalog_lock():
                result = recover(log, if_pending=True)
                if not result:
                    result = finish_pending_stops()
        except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"Signed executable policy recovery failed: {error}", file=sys.stderr)
            result = 2
    try:
        with local_blocks_lock():
            _, blocked = read_local_blocks()
            try:
                revoked = reconcile_local_blocks(blocked)
                if revoked:
                    emit(policy_event("applied", reason="local_blocks_reconciled", ima_revoked=revoked), log)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                print(f"Local IMA block recovery failed: {error}", file=sys.stderr)
                emit(policy_event("incomplete", reason="ima_reconciliation_failed"), log)
                result = 2
            stopped = finish_pending_local_stops(blocked)
            result = result or stopped
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Local executable block recovery failed: {error}", file=sys.stderr)
        result = 2
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    install = commands.add_parser("apply", help="Verify and install a more recent catalog revision")
    install.add_argument("catalog", type=Path)
    install.add_argument("signature", type=Path)
    install.add_argument("--stop-running", action="store_true",
                         help="also stop managed launches denied by the applied revision")
    recovery = commands.add_parser("recover", help="Restore the latest verified local checkpoint")
    recovery.add_argument("--if-pending", action="store_true",
                          help="Reconcile IMA without republishing an already active checkpoint")
    commands.add_parser("recover-pending", help="Retry executable policy and pending stops")
    status = commands.add_parser("status", help="Report the active catalog revision and digest")
    status.add_argument("--record", action="store_true", help="Write the current state to the audit log")
    commands.add_parser("prepare-sensor", help="Initialize public signed policy metadata for an enrolled endpoint")
    for action, help_text in (
        ("local-block", "Block a measured SHA-256 at managed launch"),
        ("local-unblock", "Remove a local managed-launch block"),
    ):
        block_command = commands.add_parser(action, help=help_text)
        block_command.add_argument("--sha256", required=True)
        if action == "local-block":
            block_command.add_argument("--stop-running", action="store_true", help="also stop matching managed launches")
    commands.add_parser("local-blocks", help="List local managed-launch blocks")
    commands.add_parser("stop-denied-running", help="Stop managed launches denied by the active signed catalog")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Executable policy administration requires root")
    try:
        if args.action in ("local-block", "local-unblock", "local-blocks"):
            if args.action == "local-blocks":
                protected_directory(LOCAL_BLOCKS.parent)
                _, blocked = read_local_blocks()
                print(json.dumps(sorted(blocked)))
            else:
                with open_log() as log, local_blocks_lock():
                    stop_running = args.action == "local-block" and args.stop_running
                    result = update_local_blocks(args.action, args.sha256, log, stop_running=stop_running)
                    if stop_running:
                        try:
                            _, blocked = read_local_blocks()
                            stopped = finish_pending_local_stops(blocked, args.sha256)
                            result = result or stopped
                        except (KeyError, OSError, ValueError) as error:
                            print(f"Managed launch block remains active. Could not inspect live launches: {error}",
                                  file=sys.stderr)
                            result = result or 1
                if result == 2 or (result and stop_running):
                    queue_policy_recovery()
                return result
            return 0
        if args.action == "recover-pending":
            with open_log() as log:
                return recover_pending(log)
        protected_directory(CONFIG.parent)
        protected_directory(CATALOG.parent)
        if args.action == "stop-denied-running":
            with catalog_lock():
                return report_signed_stops()
        if args.action == "apply":
            with open_log() as log, catalog_lock():
                result = apply(args.catalog, args.signature, log, stop_running=args.stop_running)
            if result == 2:
                queue_policy_recovery()
            return result
        if args.action == "recover":
            with open_log() as log, catalog_lock():
                return recover(log, if_pending=args.if_pending) or finish_pending_stops()
        if args.action == "prepare-sensor":
            with catalog_lock():
                target = local_target()
                digest, catalog = current_catalog(target)
                if catalog.get("schema") == 2:
                    publish_sensor_target(target)
                    try:
                        SIGNED_CATALOG_EXPECTED.lstat()
                    except FileNotFoundError:
                        payload, _ = read_checkpoint(target)
                        publish_expected_catalog(digest if payload is None else hashlib.sha256(payload).hexdigest())
            return 0
        target = local_target()
        digest, catalog = current_catalog(target)
        event = policy_event("current", target, catalog, digest)
        if args.record:
            with open_log() as log:
                emit(event, log)
        else:
            emit(event)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    return 0
