"""Exercise IMA appraisal with a fixed approved and unsigned executable pair."""

import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .apparmor_policy import trusted_file
from .ima_policy import IMA_ATTRIBUTE, IMA_SHA256_PREFIX, approve, open_candidate, select_filesystem


PROBE_DIR = ".openedr-health"
PROBE_BYTES = b"#!/bin/sh\nexit 37\n"
PROBE_DIGEST = hashlib.sha256(PROBE_BYTES).digest()
NATIVE_ALLOWED = {"read": "allowed", "exec": "allowed", "mmap": "allowed"}
NATIVE_DENIED = {"read": "allowed", "exec": "denied", "mmap": "denied"}
IMA_RESULTS = frozenset({
    "enforcing", "not_enforced", "approved_probe_failed", "probes_unavailable", "probe_failed",
    "execution_volume_unavailable", "execution_volume_unconfigured", "intake_read_required", "unknown",
})
READ_PROBE = """
import errno
import os
import sys

try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        expected = bytes.fromhex(sys.argv[2])
        status = 0 if stream.read(len(expected) + 1) == expected else 2
except OSError as error:
    status = 1 if error.errno == errno.EACCES else 2
raise SystemExit(status)
"""
NATIVE_PROBE = """
import errno
import json
import mmap
import resource
import signal
import subprocess
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
path = sys.argv[1]
result = dict(read="probe_failed", exec="probe_failed", mmap="probe_failed")
try:
    with open(path, "rb") as source:
        if source.read(4) == b"\\x7fELF":
            result["read"] = "allowed"
            try:
                with mmap.mmap(source.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC):
                    result["mmap"] = "allowed"
            except OSError as error:
                if error.errno in (errno.EACCES, errno.EPERM):
                    result["mmap"] = "denied"
    if result["read"] == "allowed":
        try:
            code = subprocess.run([path], check=False, timeout=2).returncode
            if code == 0:
                result["exec"] = "allowed"
            elif code == -signal.SIGSEGV:
                # CREDS_CHECK can fail after execve commits to replacing the process.
                result["exec"] = "denied"
        except PermissionError:
            result["exec"] = "denied"
except OSError:
    pass
print(json.dumps(result))
"""


@contextmanager
def open_probe(root, device, path):
    if path.resolve(strict=True) != path:
        raise ValueError("The IMA probe must use its canonical path")
    with open_candidate(root, device, path) as (descriptor, metadata):
        if (metadata.st_nlink != 1 or metadata.st_gid != 0 or stat.S_IMODE(metadata.st_mode) != 0o555
                or os.read(descriptor, len(PROBE_BYTES) + 1) != PROBE_BYTES):
            raise ValueError("The managed IMA probe is invalid")
        os.lseek(descriptor, 0, os.SEEK_SET)
        yield descriptor, metadata


def approval_attribute(descriptor):
    try:
        return os.getxattr(descriptor, IMA_ATTRIBUTE)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        return None


def prepare_probes(path):
    root, device, _ = select_filesystem(path)
    directory = root / PROBE_DIR
    directory.mkdir(mode=0o755, exist_ok=True)
    if directory.resolve(strict=True) != directory or directory.stat().st_dev != device:
        raise ValueError("The IMA probe directory must be on the enrolled volume")
    trusted_file(directory)
    for name in ("approved", "unsigned"):
        target = directory / name
        # Link the completed file without replacing anything at the designated path.
        with tempfile.NamedTemporaryFile(dir=directory) as temporary:
            temporary.write(PROBE_BYTES)
            temporary.flush()
            os.fchown(temporary.fileno(), 0, 0)
            os.fchmod(temporary.fileno(), 0o555)
            os.fsync(temporary.fileno())
            try:
                os.link(temporary.name, target, follow_symlinks=False)
            except FileExistsError:
                pass
        with open_probe(root, device, target) as (descriptor, metadata):
            if name == "approved":
                approve(descriptor, metadata, {PROBE_DIGEST.hex(): "trusted"})
                os.fsync(descriptor)
            elif approval_attribute(descriptor) is not None:
                raise ValueError("The unsigned IMA probe has an approval")


def verify_probes(root, device, *, plain_permissions=False):
    directory = root / PROBE_DIR
    for name, expected in (("approved", IMA_SHA256_PREFIX + PROBE_DIGEST), ("unsigned", None)):
        with open_probe(root, device, directory / name) as (descriptor, _):
            if approval_attribute(descriptor) != expected:
                raise ValueError("The IMA probe approval does not match its expected state")
            if plain_permissions and "system.posix_acl_access" in os.listxattr(descriptor):
                raise ValueError("Read probes must use their fixed Unix permissions without ACLs")
    return directory


def observe_read(path, account):
    try:
        result = subprocess.run(
            ["/usr/bin/python3", "-IB", "-c", READ_PROBE, path, PROBE_BYTES.hex()],
            user=account.pw_uid, group=account.pw_gid,
            extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin"}, timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "probe_failed"
    return {0: "allowed", 1: "denied"}.get(result.returncode, "probe_failed")


def observe_native(path, account, *, deadline=None):
    timeout = 5 if deadline is None else min(5, deadline - time.monotonic())
    if timeout <= 0:
        raise TimeoutError("Native appraisal health check exceeded its time budget")
    result = subprocess.run(
        ["/usr/bin/python3", "-IB", "-c", NATIVE_PROBE, path],
        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin"}, timeout=timeout, check=True,
    )
    return json.loads(result.stdout)


@contextmanager
def native_canaries(broker, parent):
    source = Path("/usr/bin/true")
    trusted_file(source)
    trusted_file(parent)
    if os.statvfs(parent).f_flag & os.ST_NOEXEC:
        raise ValueError(f"Native canaries require executable storage at {parent}")
    with tempfile.TemporaryDirectory(prefix="openedr-native-", dir=parent) as temporary:
        work = Path(temporary)
        approved, unsigned = work / "system-owned", work / "unsigned"
        for path, owner in ((approved, 0), (unsigned, broker.pw_uid)):
            shutil.copyfile(source, path)
            path.chmod(0o555)
            os.chown(path, owner, 0)
            if "system.posix_acl_access" in os.listxattr(path):
                raise ValueError("Native canaries require plain Unix permissions")
        work.chmod(0o755)
        if "system.posix_acl_access" in os.listxattr(work):
            raise ValueError("Native canaries require a directory with plain Unix permissions")
        yield approved, unsigned


def check_native(account, broker):
    if not account.pw_uid or not broker.pw_uid or account.pw_uid == broker.pw_uid:
        raise ValueError("Native verification requires an ordinary account and a separate broker UID")
    with native_canaries(broker, Path("/var/lib")) as (approved, unsigned):
        enrolled_approved = observe_native(approved, account)
        enrolled_unsigned = observe_native(unsigned, account)
        control_unsigned = observe_native(unsigned, broker)
    ready = (enrolled_approved, enrolled_unsigned, control_unsigned) == (NATIVE_ALLOWED, NATIVE_DENIED, NATIVE_ALLOWED)
    return {"status": "ready" if ready else "degraded", "account_root_owned": enrolled_approved,
            "account_unsigned": enrolled_unsigned, "broker_unsigned": control_unsigned}


def check_ima(root, device):
    try:
        directory = verify_probes(root, device)
    except (OSError, ValueError, RuntimeError):
        return "probes_unavailable"
    arguments = {
        "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
        "env": {"PATH": "/usr/bin"}, "timeout": 3, "check": False,
    }
    try:
        approved = subprocess.run([directory / "approved"], **arguments)
        if approved.returncode != 37:
            return "approved_probe_failed"
    except (OSError, subprocess.SubprocessError):
        return "approved_probe_failed"
    try:
        unsigned = subprocess.run([directory / "unsigned"], **arguments)
    except PermissionError as error:
        return "enforcing" if error.errno == errno.EACCES else "probe_failed"
    except (OSError, subprocess.SubprocessError):
        return "probe_failed"
    return "not_enforced" if unsigned.returncode == 37 else "probe_failed"
