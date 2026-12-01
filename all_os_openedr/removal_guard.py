"""Check whether Debian can remove the endpoint package without stranding local protection."""

import json
import os
import re
import sys
from pathlib import Path

from .enroll_intake import BOOT_POLICY, NATIVE_WITHDRAWAL_REBOOT, read_contents
from .executable import unique_fields
from .launch_broker import MAX_POLICY, POLICY_PATH


WORKSPACE_PROFILE = Path("etc/apparmor.d/all-os-openedr-workspace")
LOADED_PROFILES = Path("/sys/kernel/security/apparmor/profiles")
APPARMOR_ENABLED = Path("/sys/module/apparmor/parameters/enabled")
BOOT_STAT = Path("/proc/stat")
INTAKE_READ_RULE = re.compile(rb"^dont_appraise func=FILE_CHECK mask=\^MAY_READ fsuuid=[\da-f-]+ uid=\d+$",
                              re.MULTILINE)
NATIVE_RULE = re.compile(rb"^appraise func=BPRM_CHECK (?:uid|euid)=\d+ fowner>0 appraise_type=imasig$",
                         re.MULTILINE)


def managed_ima_policy(path):
    try:
        if path.is_symlink():
            return None
        contents = read_contents(path, MAX_POLICY)
    except FileNotFoundError:
        return None
    if not INTAKE_READ_RULE.search(contents):
        return None
    if len(contents) > MAX_POLICY:
        raise ValueError("The intake IMA policy is too large")
    return contents


def changed_since_boot(path):
    with BOOT_STAT.open(encoding="ascii") as stats:
        for line in stats:
            if line.startswith("btime "):
                return path.stat().st_mtime_ns >= int(line.split()[1]) * 1_000_000_000
    raise ValueError("The running kernel did not report a boot time")


def workspace_profile_loaded(managed):
    try:
        with LOADED_PROFILES.open(encoding="utf-8", errors="replace") as profiles:
            return any(line.startswith("all-os-openedr-workspace-") for line in profiles)
    except FileNotFoundError:
        if managed and (not APPARMOR_ENABLED.exists() or APPARMOR_ENABLED.read_bytes().strip() != b"N"):
            raise ValueError(f"Cannot read {LOADED_PROFILES}; restore access to securityfs to verify profile removal")
        return False


def removal_blockers(root):
    try:
        contents = read_contents(root / POLICY_PATH.relative_to("/"), MAX_POLICY)
    except FileNotFoundError:
        policy = {}
    else:
        if len(contents) > MAX_POLICY:
            raise ValueError("The launch policy is too large")
        policy = json.loads(contents, object_pairs_hook=unique_fields)
        if not isinstance(policy, dict):
            raise ValueError("The launch policy must be a JSON object")
    enrolled = bool(policy.get("download_intakes")) or "download_withdrawing_uid" in policy
    if enrolled:
        yield "Use all-os-openedr-enroll-intake withdraw for each managed account before removing OpenEDR."

    boot_path = root / BOOT_POLICY.relative_to("/")
    boot = managed_ima_policy(boot_path)
    if os.path.lexists(root / NATIVE_WITHDRAWAL_REBOOT.relative_to("/")):
        yield "Reboot to finish the native IMA withdrawal before removing OpenEDR."
    elif not enrolled and boot is not None:
        if NATIVE_RULE.search(boot):
            yield "Resolve the remaining managed native IMA rules in /etc/ima/ima-policy before removing OpenEDR."
        elif root == Path("/") and changed_since_boot(boot_path):
            # Releases that preceded the marker replaced this file during withdrawal too.
            yield "Reboot to finish the native IMA withdrawal before removing OpenEDR."

    installed_workspace = os.path.lexists(root / WORKSPACE_PROFILE)
    managed = boot is not None or "download_intakes" in policy
    if installed_workspace or (root == Path("/") and workspace_profile_loaded(managed)):
        yield "Unload the OpenEDR workspace AppArmor profiles and remove their boot configuration before removing OpenEDR."


def main(root):
    try:
        blockers = list(removal_blockers(Path(root)))
    except (OSError, ValueError, RecursionError) as error:
        print(f"OpenEDR could not verify safe package removal: {error}", file=sys.stderr)
        return 1
    for blocker in blockers:
        print(blocker, file=sys.stderr)
    return int(bool(blockers))
