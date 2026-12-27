"""Prepare kernel IMA appraisal for an operator-selected Debian execution volume."""

import argparse
import errno
import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .apparmor_policy import trusted_file
from .executable import file_version, read_catalog, read_local_blocks


IMA_ATTRIBUTE = "security.ima"
IMA_SHA256_PREFIX = bytes((4, 4))  # IMA digest-ng format and Linux HASH_ALGO_SHA256.
BOOT_POLICY = Path("/etc/ima/ima-policy")


def device_number(dev):
    return f"{os.major(dev)}:{os.minor(dev)}"


def select_filesystem(path, *, require_filesystem_root=False):
    root = Path(path).resolve(strict=True)
    metadata = root.stat()
    if not stat.S_ISDIR(metadata.st_mode) or not root.is_mount() or metadata.st_dev == Path("/").stat().st_dev:
        raise ValueError("Select a dedicated mounted filesystem separate from the system root")
    trusted_file(root)
    columns = "TARGET,FSTYPE,UUID,MAJ:MIN"
    if require_filesystem_root:
        columns += ",FSROOT"
    result = subprocess.run(
        ["/usr/bin/findmnt", "--list", "--json", "--output", columns],
        check=True, capture_output=True, text=True, timeout=10,
    )
    mounts = json.loads(result.stdout)["filesystems"]
    device = device_number(metadata.st_dev)
    match = next((mount for mount in mounts if mount["target"] == str(root) and mount["maj:min"] == device), None)
    if match is None or match["fstype"] != "ext4" or not match["uuid"]:
        raise ValueError("Select the mount root of an ext4 filesystem with a visible UUID")
    if require_filesystem_root and match.get("fsroot") != "/":
        raise ValueError("The intake needs the filesystem root rather than a mounted subtree")
    identity = uuid.UUID(match["uuid"])
    if not identity.int or any(mount["uuid"] == str(identity) and mount["maj:min"] != device for mount in mounts):
        raise ValueError("The execution volume must have a unique nonzero UUID")
    return root, metadata.st_dev, identity


def policy_rules(identity, launcher_uid=None, *, appraise_uids=()):
    if launcher_uid is not None and not 0 < launcher_uid < 0xFFFFFFFF:
        raise ValueError("Choose a non-root launcher UID between 1 and 4294967294")
    appraise_uids = tuple(appraise_uids)
    if any(type(uid) is not int or not 0 < uid < 0xFFFFFFFF for uid in appraise_uids):
        raise ValueError("Choose non-root appraisal UIDs between 1 and 4294967294")
    if launcher_uid in appraise_uids:
        raise ValueError("Use a separate UID for the containment launcher")
    if identity is None:
        if launcher_uid is not None:
            raise ValueError("A launcher read exception requires a managed execution volume")
        if not appraise_uids:
            raise ValueError("Select an execution volume or one or more appraisal UIDs")
    else:
        yield f"appraise func=BPRM_CHECK fsuuid={identity}"
        yield f"appraise func=MMAP_CHECK mask=MAY_EXEC fsuuid={identity}"
    if launcher_uid is not None:
        read_rule = f"func=FILE_CHECK mask=^MAY_READ fsuuid={identity}"
        yield f"dont_appraise {read_rule} uid={launcher_uid}"
        yield f"appraise {read_rule} uid>0"
    for uid in sorted(set(appraise_uids)):
        for credential in ("uid", "euid"):
            scope = f"{credential}={uid} fowner>0 appraise_type=imasig"
            yield f"appraise func=BPRM_CHECK {scope}"
            yield f"appraise func=CREDS_CHECK {scope}"
            yield f"appraise func=MMAP_CHECK mask=MAY_EXEC {scope}"


def boot_policy_bytes(identity, broker_uid, native_uids=()):
    rules = policy_rules(identity, broker_uid, appraise_uids=native_uids)
    return ("\n".join(rules) + "\n").encode("ascii")


@contextmanager
def open_candidate(root, device, value):
    path = Path(value).resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError("Select a file below the chosen mount root")
    trusted_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_dev != device
                or metadata.st_uid != 0 or metadata.st_mode & 0o022):
            raise ValueError("Approval requires a root-owned regular file on the selected filesystem")
        yield fd, metadata
    finally:
        os.close(fd)


def approve(fd, metadata, verdicts):
    digest = hashlib.sha256()
    while block := os.read(fd, 128 * 1024):
        digest.update(block)
    if file_version(metadata) != file_version(os.fstat(fd)):
        raise ValueError("The file changed during approval")
    fingerprint = digest.hexdigest()
    if verdicts.get(fingerprint) != "trusted":
        raise ValueError("The file's SHA-256 requires a trusted entry in the local catalog")
    value = IMA_SHA256_PREFIX + digest.digest()
    try:
        os.setxattr(fd, IMA_ATTRIBUTE, value, os.XATTR_CREATE)
    except OSError as error:
        if error.errno != errno.EEXIST:
            raise
        if os.getxattr(fd, IMA_ATTRIBUTE) != value:
            raise ValueError("An IMA attribute already exists for a different approval") from error
    return fingerprint


def read_approval(fd):
    try:
        return os.getxattr(fd, IMA_ATTRIBUTE)
    except OSError as error:
        if error.errno == errno.ENODATA:
            return None
        raise


def hash_approval(value):
    return value is not None and len(value) == 34 and value.startswith(IMA_SHA256_PREFIX)


def revoke(fd):
    value = read_approval(fd)
    if value is None:
        return
    if not hash_approval(value):
        raise ValueError("The existing IMA attribute uses a different approval format")
    os.removexattr(fd, IMA_ATTRIBUTE)


def approval_scope(value):
    if not isinstance(value, dict) or set(value) != {"filesystem", "uuid", "paths"}:
        raise ValueError("IMA approval scope requires a filesystem, UUID and file paths")
    filesystem, identity, paths = value["filesystem"], value["uuid"], value["paths"]
    if not isinstance(filesystem, str) or "\0" in filesystem:
        raise ValueError("Select a canonical absolute IMA approval mount path")
    root = Path(filesystem)
    if root.anchor != "/" or root == Path("/") or ".." in root.parts or str(root) != filesystem:
        raise ValueError("Select a canonical absolute IMA approval mount path")
    if not isinstance(identity, str) or identity == str(uuid.UUID(int=0)) or str(uuid.UUID(identity)) != identity:
        raise ValueError("IMA approval scope requires a canonical nonzero filesystem UUID")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 64:
        raise ValueError("Register between one and 64 IMA approval file paths")
    for path in paths:
        if (not isinstance(path, str) or not path or len(path.encode("utf-8")) > 4096 or
                any(part in {"", ".", "..", ".openedr-health"} for part in path.split("/")) or "\0" in path):
            raise ValueError("Use canonical relative IMA approval file paths outside the health fixture")
    if len(set(paths)) != len(paths):
        raise ValueError("Register each IMA approval path once")
    return value


def enrolled_approval_volume(scope):
    root, device, identity = select_filesystem(scope["filesystem"], require_filesystem_root=True)
    if str(root) != scope["filesystem"] or str(identity) != scope["uuid"]:
        raise ValueError("The IMA approval filesystem does not match its enrollment")
    return root, device


@contextmanager
def registered_approval(root, device, relative):
    path = root / relative
    if path.resolve(strict=True) != path:
        raise ValueError(f"IMA approval path must not traverse symbolic links: {relative}")
    with open_candidate(root, device, path) as (fd, metadata):
        if metadata.st_nlink != 1:
            raise ValueError(f"IMA approval file must have one hard link: {relative}")
        yield path, fd, metadata, read_approval(fd)


def denied_approval(approval, denied):
    return hash_approval(approval) and approval[len(IMA_SHA256_PREFIX):].hex() in denied


def has_denied_approval(scope, denied):
    root, device = enrolled_approval_volume(scope)
    for relative in scope["paths"]:
        with registered_approval(root, device, relative) as (_, _, _, approval):
            if denied_approval(approval, denied):
                return True
    return False


def revoke_denied_approvals(scope, verdicts):
    root, device = enrolled_approval_volume(scope)
    denied = {digest for digest, verdict in verdicts.items() if verdict == "untrusted"}
    pending = []
    revoked = 0
    with ExitStack() as selected:
        for relative in scope["paths"]:
            path, fd, metadata, approval = selected.enter_context(registered_approval(root, device, relative))
            if approval is None or denied_approval(approval, denied):
                pending.append((path, fd, metadata, approval))
        for path, fd, metadata, expected in pending:
            current = path.lstat()
            if (not os.path.samestat(metadata, current) or file_version(metadata) != file_version(current)
                    or read_approval(fd) != expected):
                raise ValueError("A selected IMA approval changed during policy application")
            if expected is not None:
                os.removexattr(fd, IMA_ATTRIBUTE)
                revoked += 1
            os.fsync(fd)
    return revoked


@contextmanager
def approval_verdicts(catalog_path, root, identity):
    from . import executable_policy

    if os.path.lexists(executable_policy.CONFIG):
        trusted_file(executable_policy.CONFIG.parent)
        with executable_policy.catalog_lock():
            target, scope = executable_policy.local_enrollment()
            if scope is not None and (str(root) == scope["filesystem"] or str(identity) == scope["uuid"]):
                if str(identity) != scope["uuid"]:
                    raise ValueError("The IMA approval filesystem does not match its enrollment")
                if Path(catalog_path) != executable_policy.CATALOG:
                    raise ValueError("Use the active signed catalog when approving a file on the registered IMA volume")
                _, checkpoint = executable_policy.read_checkpoint(target)
                _, active = executable_policy.current_catalog(target, has_checkpoint=checkpoint is not None)
                if checkpoint is not None and checkpoint["revision"] > active.get("revision", 0):
                    raise ValueError("Recover the pending signed policy before approving files")
                if active.get("schema") != 2:
                    raise ValueError("Apply a valid signed catalog before approving files on the registered IMA volume")
                yield active["verdicts"]
                return
            yield legacy_approval_verdicts(catalog_path)
            return
    yield legacy_approval_verdicts(catalog_path)


def legacy_approval_verdicts(path):
    catalog_id, verdicts = read_catalog(path)
    if catalog_id is None:
        raise ValueError("Supply a valid root-owned executable verdict catalog")
    return verdicts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("policy", "approve", "revoke"):
        command = commands.add_parser(name)
        command.add_argument("--filesystem", required=name != "policy", metavar="MOUNT_ROOT")
        if name == "policy":
            command.add_argument("--launcher-uid", type=int, metavar="UID",
                                 help="appraise non-root file reads except for this dedicated containment service UID")
            command.add_argument("--appraise-user", type=int, action="append", default=[], metavar="UID",
                                 help="require IMA signatures for non-root-owned code run by this UID outside the volume")
        if name in ("approve", "revoke"):
            command.add_argument("file")
        if name == "approve":
            command.add_argument("--catalog", required=True)
    options = parser.parse_args()
    if platform.system() != "Linux" or os.geteuid() != 0:
        parser.error("Run this command as root on Linux")
    try:
        if options.command == "policy":
            identity = select_filesystem(options.filesystem)[2] if options.filesystem is not None else None
            print(*policy_rules(identity, options.launcher_uid, appraise_uids=options.appraise_user), sep="\n")
            return 0
        root, device, identity = select_filesystem(options.filesystem)
        if options.command == "approve":
            from .executable_policy import local_blocks_lock

            with local_blocks_lock(), approval_verdicts(options.catalog, root, identity) as verdicts, \
                    open_candidate(root, device, options.file) as (fd, metadata):
                _, blocked = read_local_blocks()
                print(approve(fd, metadata, verdicts | dict.fromkeys(blocked, "untrusted")))
        else:
            with open_candidate(root, device, options.file) as (fd, _):
                revoke(fd)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"all-os-openedr-ima: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
