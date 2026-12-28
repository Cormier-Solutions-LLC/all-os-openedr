"""Stage and activate offline application containment on Debian 13 amd64."""

import argparse
import ctypes
import fcntl
import grp
import ipaddress
import json
import os
import platform
import pwd
import re
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path

from . import executable_policy
from .apparmor_policy import (
    ATD_PROFILE, CRON_PROFILE, RECOVERY_TRANSITION_DENIAL, WORKSPACE_LAUNCHERS, WORKSPACE_POLICY, WORKSPACE_STANDALONE, active_interpreter_folders, active_workspace_profiles,
    kernel_restricts_folder_reads,
    render_atd_profile, render_cron_profile, workspace_profile_labels,
    render_scheduler_dropin, render_scheduler_pam, render_user_manager_dropin, render_user_manager_profile,
    parse_workspace_interpreters, render_workspace_interpreters, trusted_file, workspace_runtime_grants,
)
from .containment import (
    node_runtime_bindings, perl_runtime_bindings, python_runtime_bindings, ruby_runtime_bindings,
    fish_runtime_bindings, java_runtime_bindings, php_runtime_bindings, runtime_library_bindings,
    trusted_location, zsh_runtime_bindings,
)
from .download_intake import file_identity, intake_mount_flags
from .endpoint_health import broker_health, intake_health, workspace_health
from .executable import SHA256, inspect_descriptor, is_type_2_appimage, read_catalog, unique_fields
from .ima_policy import BOOT_POLICY, boot_policy_bytes, device_number, select_filesystem
from .ima_probe import PROBE_DIR, check_native, prepare_probes, verify_probes
from .launch_broker import (
    DOWNLOAD_FILE_OPTIONS, INTAKE_CATALOG_PATH, MANAGED_BASH, MANAGED_BASH_PATHS, MAX_POLICY, POLICY_PATH,
    TERMINAL_SCOPE_PATH, parse_policy,
)
from .response import stop_containment_account


NATIVE_WITHDRAWAL_REBOOT = Path("/run/all-os-openedr-native-withdrawal-reboot")
CATALOG = INTAKE_CATALOG_PATH
LOG_DIR = Path("/var/log/all-os-openedr-containment")
LOCK = Path("/run/all-os-openedr-intake-enrollment.lock")
LOGIN_SHELL_STATE = Path("/etc/all-os-openedr-login-shells")
DPKG_LOCK = Path("/var/lib/dpkg/lock")
SHELL_REGISTRATION = Path("/usr/share/debianutils/shells.d/all-os-openedr-bash")
STOCK_BASH_PATHS = ("/bin/bash", "/usr/bin/bash")
BROKER = "openedr-broker"
LAUNCH_GROUP = "openedr-launch"
NOLOGIN = "/usr/sbin/nologin"
SOCKETS = ("all-os-openedr-launch.socket", "all-os-openedr-intake.socket")
SYSTEMCTL = "/usr/bin/systemctl"
APPARMOR_PARSER = Path("/usr/sbin/apparmor_parser")
SSHD = Path("/usr/sbin/sshd")
SSHD_CONFIG = Path("/etc/ssh/sshd_config")
SSH_LOGIN_GROUP = "openedr-ssh-login"
SSH_CLIENT_ENV = {"LANG", "LC_*", "COLORTERM", "NO_COLOR", "TERM"}
SFTP_ROOT = Path("/var/lib/all-os-openedr-sftp")
SFTP_KEYS = Path("/etc/ssh/all-os-openedr-sftp.keys")
VOLUME_MOUNT = Path("/srv/openedr/intake")
VOLUME_STATE = Path("/var/lib/all-os-openedr-intake")
WORKSPACE_CHECKPOINT = Path("/var/lib/all-os-openedr-workspace/policy")
VOLUME_UNIT = Path("/etc/systemd/system/srv-openedr-intake.mount")
VOLUME_IMAGE = "intake.ext4"
VOLUME_IDENTITY = "identity.json"
VOLUME_STAGING_PREFIX = ".openedr-intake-"
MIB = 1024 * 1024
VOLUME_FLAGS = os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV


def run(*args, capture=False):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else None,
                          text=True, timeout=45).stdout


def local_record(database, name):
    result = subprocess.run(["/usr/bin/getent", "--service=files", database, name],
                            capture_output=True, text=True, timeout=10)
    if result.returncode == 2:
        return None
    result.check_returncode()
    return result.stdout.rstrip("\n").split(":")


def enrolled_account(username):
    account = pwd.getpwnam(username)
    local = local_record("passwd", account.pw_name)
    if (account.pw_name != username or not account.pw_uid or not account.pw_gid
            or local is None or local[2:4] != [str(account.pw_uid), str(account.pw_gid)]):
        raise ValueError("Select a non-root local account by its exact name")
    return account


def broker_ids(accounts, *, create=False):
    if local_record("passwd", BROKER) is None:
        if not create:
            raise ValueError("Existing policy requires the local openedr-broker account")
        run("/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--shell", NOLOGIN, BROKER)
    broker = pwd.getpwnam(BROKER)
    passwd = local_record("passwd", BROKER)
    shadow = local_record("shadow", BROKER)
    private = local_record("group", BROKER)
    if (not broker.pw_uid or not broker.pw_gid
            or any(broker.pw_uid == account.pw_uid or broker.pw_gid == account.pw_gid for account in accounts)
            or broker.pw_shell != NOLOGIN or passwd is None
            or passwd[2:4] != [str(broker.pw_uid), str(broker.pw_gid)]
            or shadow is None or not shadow[1].startswith(("!", "*"))
            or private is None or private[2:] != [str(broker.pw_gid), ""]):
        raise ValueError("The broker needs a dedicated locked local account and private primary group")
    if local_record("group", LAUNCH_GROUP) is None and create:
        run("/usr/sbin/groupadd", "--system", LAUNCH_GROUP)
    group = grp.getgrnam(LAUNCH_GROUP)
    local = local_record("group", LAUNCH_GROUP)
    if group.gr_gid in (0, broker.pw_gid) or local is None or local[2] != str(group.gr_gid):
        raise ValueError("The launch group needs a separate local group ID")
    return broker, group.gr_gid


def published_file(path, mode, *, gid=0, contents=None, read_group=None, replace_contents=None):
    """Publish a managed file, replacing only explicitly verified previous bytes."""
    trusted_file(path.parent)
    if contents is not None:
        temporary = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with temporary:
                temporary.write(contents)
                temporary.flush()
                os.fchown(temporary.fileno(), 0, gid)
                os.fchmod(temporary.fileno(), mode)
                if read_group is not None:
                    run("/usr/bin/setfacl", "-m", f"g:{read_group}:r--", "--", temporary.name)
                os.fsync(temporary.fileno())
            if replace_contents is not None:
                require_contents(path, replace_contents)
                os.replace(temporary.name, path)
            else:
                try:
                    os.link(temporary.name, path, follow_symlinks=False)
                except FileExistsError:
                    require_contents(path, contents)
        finally:
            Path(temporary.name).unlink(missing_ok=True)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (info.st_uid, info.st_gid) != (0, gid)
            or stat.S_IMODE(info.st_mode) != mode):
        raise ValueError(f"Unexpected ownership or permissions on {path}")
    if read_group is not None:
        acl = run("/usr/bin/getfacl", "-cEnp", "--", path, capture=True).splitlines()
        expected = ["user::rw-", "group::r--", f"group:{read_group}:r--", "mask::r--", "other::---"]
        if [entry for entry in acl if entry] != expected:
            raise ValueError(f"Unexpected ACL on {path}")
    elif "system.posix_acl_access" in os.listxattr(path):
        raise ValueError(f"Unexpected ACL on {path}")
    if contents is not None:
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def read_contents(path, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f"Expected a regular file at {path}")
        return stream.read(limit + 1)


def require_contents(path, expected):
    if read_contents(path, len(expected)) != expected:
        raise ValueError(f"Existing {path} differs from the requested policy")


def stored_policy(*, allow_withdrawal=False):
    contents = read_contents(POLICY_PATH, MAX_POLICY)
    if len(contents) > MAX_POLICY:
        raise ValueError("The launch policy is too large")
    policy = json.loads(contents, object_pairs_hook=unique_fields)
    if isinstance(policy, dict) and "download_withdrawing_uid" in policy and not allow_withdrawal:
        raise ValueError("Repeat the account withdrawal before changing or activating the enrollment")
    return contents, policy


def accounts_for_uids(uids):
    accounts = [enrolled_account(pwd.getpwuid(uid).pw_name) for uid in uids]
    if [account.pw_uid for account in accounts] != uids:
        raise ValueError("Enrollment UIDs must resolve to the same local accounts")
    return accounts


def download_python_uids(downloads):
    return downloads["uids"] if downloads["python"] else downloads.get("python_uids", [])


def managed_intakes(uids):
    return {str(uid): f"intake-{uid}" for uid in uids}


def managed_catalog(catalog, downloads):
    expected = executable_policy.CATALOG if "catalog_target" in downloads else CATALOG
    return catalog == str(expected)


def has_unmanaged_applications(applications):
    return any("intake_document" not in app for app in applications.values())


def set_download_grants(policy, uid, **grants):
    for key, granted in grants.items():
        setting = f"download_{key}_uids"
        uids = set(policy.get(setting, ()))
        uids.discard(uid)
        if granted:
            uids.add(uid)
        if uids:
            policy[setting] = sorted(uids)
        else:
            policy.pop(setting, None)


def launch_policy_contents(policy):
    parse_policy(policy)
    contents = (json.dumps(policy, indent=2) + "\n").encode("utf-8")
    if len(contents) > MAX_POLICY:
        raise ValueError("The launch policy is too large")
    return contents


def write_launch_policy(policy, broker, group, *, previous):
    contents = launch_policy_contents(policy)
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group,
                   contents=contents, replace_contents=previous)
    publish_terminal_scope(policy)
    return contents


def publish_terminal_scope(policy):
    # Publish the UID list after the private policy. A crash between updates leaves a mismatch
    # that fails closed. This scope reveals no paths, catalog contents, or operational settings.
    uids = sorted(policy.get("download_uids", []))
    snapshot = {"policy": file_identity(POLICY_PATH.lstat()), "uids": uids}
    contents = (json.dumps(snapshot, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        published_file(TERMINAL_SCOPE_PATH, 0o644)
        previous = read_contents(TERMINAL_SCOPE_PATH, MAX_POLICY)
    except FileNotFoundError:
        previous = None
    if previous != contents:
        published_file(TERMINAL_SCOPE_PATH, 0o644, contents=contents, replace_contents=previous)


def rename_new_directory(source, destination):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def directory(path, uid, gid, mode):
    trusted_file(path.parent)
    if not os.path.lexists(path):
        with tempfile.TemporaryDirectory(dir=path.parent) as temporary:
            source = Path(temporary) / "directory"
            source.mkdir(mode=0o700)
            os.chown(source, uid, gid)
            os.chmod(source, mode)
            # Commit the finished directory atomically with RENAME_NOREPLACE.
            rename_new_directory(source, path)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, mode)
            or any(name.startswith("system.posix_acl_") for name in os.listxattr(path))):
        raise ValueError(f"Unexpected ownership or permissions on {path}")


def verify_volume_image(image, state):
    published_file(image, 0o600)
    if image.stat().st_size != state["size_mib"] * MIB:
        raise ValueError("The managed intake image size differs from its identity")
    properties = dict(line.split("=", 1) for line in run(
        "/usr/sbin/blkid", "-p", "-s", "TYPE", "-s", "UUID", "-o", "export", image, capture=True,
    ).splitlines())
    if properties.get("TYPE") != "ext4" or properties.get("UUID") != state["uuid"]:
        raise ValueError("The intake image does not match its ext4 identity")


def protected_volume_image(size_mib):
    trusted_file(VOLUME_STATE.parent)
    if VOLUME_STATE.parent.resolve() != VOLUME_STATE.parent:
        raise ValueError("The intake image directory path must not contain symbolic links")
    if not os.path.lexists(VOLUME_STATE):
        unfinished = next(VOLUME_STATE.parent.glob(f"{VOLUME_STAGING_PREFIX}*"), None)
        if unfinished is not None:
            raise ValueError(f"Review and move the unfinished intake staging directory to another filesystem: {unfinished}")
        if size_mib is None:
            size_mib = 1024
        with tempfile.TemporaryDirectory(prefix=VOLUME_STAGING_PREFIX, dir=VOLUME_STATE.parent) as work:
            staged = Path(work)
            image = staged / VOLUME_IMAGE
            identity = str(uuid.uuid4())
            with image.open("xb") as target:
                os.fchmod(target.fileno(), 0o600)
                os.posix_fallocate(target.fileno(), 0, size_mib * MIB)
                run("/usr/sbin/mke2fs", "-q", "-t", "ext4", "-F", "-U", identity,
                    "-E", "nodiscard,root_owner=0:0,root_perms=0755", image)
                # mke2fs can make a regular image sparse while formatting it.
                os.posix_fallocate(target.fileno(), 0, size_mib * MIB)
                os.fsync(target.fileno())
            manifest = {"schema": 1, "size_mib": size_mib, "uuid": identity}
            verify_volume_image(image, manifest)
            published_file(staged / VOLUME_IDENTITY, 0o600, contents=json.dumps(manifest).encode("ascii") + b"\n")
            rename_new_directory(staged, VOLUME_STATE)
            executable_policy.sync_directory(VOLUME_STATE.parent)
            return manifest
    directory(VOLUME_STATE, 0, 0, 0o700)
    manifest = VOLUME_STATE / VOLUME_IDENTITY
    published_file(manifest, 0o600)
    state = json.loads(read_contents(manifest, 512), object_pairs_hook=unique_fields)
    if (not isinstance(state, dict) or set(state) != {"schema", "size_mib", "uuid"}
            or type(state["schema"]) is not int or state["schema"] != 1
            or type(state["size_mib"]) is not int or not 64 <= state["size_mib"] <= 65536
            or not isinstance(state["uuid"], str) or str(uuid.UUID(state["uuid"])) != state["uuid"]
            or not uuid.UUID(state["uuid"]).int):
        raise ValueError("Invalid managed intake volume identity")
    if size_mib is not None and size_mib != state["size_mib"]:
        raise ValueError(f"The existing intake image reserves {state['size_mib']} MiB")
    verify_volume_image(VOLUME_STATE / VOLUME_IMAGE, state)
    return state


def check_managed_intake_mount(state):
    root, device, identity = select_filesystem(VOLUME_MOUNT, require_filesystem_root=True)
    backing = Path("/sys/dev/block") / device_number(device) / "loop/backing_file"
    flags = os.statvfs(root).f_flag
    if (root != VOLUME_MOUNT or str(identity) != state["uuid"]
            or backing.read_text(encoding="utf-8").rstrip("\n") != str(VOLUME_STATE / VOLUME_IMAGE)
            or flags & VOLUME_FLAGS != VOLUME_FLAGS or flags & os.ST_RDONLY):
        raise ValueError("The intake mount does not match the managed image and required mount options")


def prepare_volume(size_mib):
    unit = VOLUME_UNIT.name
    unit_bytes = (
        "[Unit]\nDescription=All OS OpenEDR protected Debian intake\n"
        f"RequiresMountsFor={VOLUME_STATE}\n"
        "Before=all-os-openedr-launch.socket all-os-openedr-intake.socket\n"
        f"\n[Mount]\nWhat={VOLUME_STATE / VOLUME_IMAGE}\nWhere={VOLUME_MOUNT}\n"
        "Type=ext4\nOptions=loop,noexec,nosuid,nodev\nTimeoutSec=30s\n\n[Install]\nWantedBy=local-fs.target\n"
    ).encode("ascii")
    if os.path.lexists(VOLUME_UNIT):
        published_file(VOLUME_UNIT, 0o644)
        require_contents(VOLUME_UNIT, unit_bytes)
    fstab = subprocess.run(
        ["/usr/bin/findmnt", "--fstab", "--mountpoint", VOLUME_MOUNT, "--noheadings", "--output", "TARGET"],
        capture_output=True, text=True, timeout=10,
    )
    if fstab.returncode == 0:
        raise ValueError(f"The operator's fstab already defines {VOLUME_MOUNT}")
    if fstab.returncode != 1 or fstab.stderr:
        raise ValueError("Could not verify the operator's fstab for the intake mount")
    run(SYSTEMCTL, "daemon-reload")
    properties = dict(line.split("=", 1) for line in run(
        SYSTEMCTL, "show", "--property=LoadState,FragmentPath,DropInPaths,SourcePath,ActiveState", unit, capture=True,
    ).splitlines())
    if (properties.get("LoadState") not in {"loaded", "not-found"}
            or properties.get("FragmentPath") not in {"", str(VOLUME_UNIT)}
            or properties.get("DropInPaths") or properties.get("SourcePath")):
        raise ValueError(f"Conflicting systemd configuration for {unit}")
    if VOLUME_MOUNT.parent.resolve() != VOLUME_MOUNT.parent:
        raise ValueError("The managed intake mount path must not contain symbolic links")
    directory(VOLUME_MOUNT.parent, 0, 0, 0o755)
    directory(VOLUME_MOUNT, 0, 0, 0o755)
    mounted = properties.get("ActiveState") == "active" or VOLUME_MOUNT.is_mount()
    if mounted and not os.path.lexists(VOLUME_STATE):
        raise ValueError("The intake mount point already has an unrelated filesystem")
    if not mounted and any(VOLUME_MOUNT.iterdir()):
        raise ValueError("The intake mount point must be empty before mounting")
    state = protected_volume_image(size_mib)
    if mounted:
        check_managed_intake_mount(state)
    published_file(VOLUME_UNIT, 0o644, contents=unit_bytes)
    run(SYSTEMCTL, "daemon-reload")
    run(SYSTEMCTL, "start", unit)
    check_managed_intake_mount(state)
    run(SYSTEMCTL, "enable", unit)
    print(json.dumps({"status": "ready", "mount": str(VOLUME_MOUNT), "size_mib": state["size_mib"], "uuid": state["uuid"]}))


def boot_contents(identity, broker, native_uids=()):
    return boot_policy_bytes(identity, broker.pw_uid, native_uids)


def stage(account, mount, graphical, libraries, *, protect_native=False, additional_accounts=()):
    accounts = [account, *additional_accounts]
    uids = sorted({user.pw_uid for user in accounts})
    if len(uids) != len(accounts):
        raise ValueError("Select each local UID once")
    root, device, identity = select_filesystem(mount, require_filesystem_root=True)
    if root == VOLUME_MOUNT and os.path.lexists(VOLUME_STATE):
        check_managed_intake_mount(protected_volume_image(None))
    if not os.statvfs(root).f_flag & os.ST_NOEXEC:
        raise ValueError("Mount the dedicated intake volume with noexec before staging")
    if any(name.startswith("system.posix_acl_") for name in os.listxattr(root)):
        raise ValueError("The dedicated intake volume root needs plain Unix permissions")
    policy = {
        "schema": 1, "filesystem": str(root), "uuid": str(identity), "catalog": str(CATALOG), "applications": {},
        "download_uids": uids, "download_intakes": managed_intakes(uids),
        "download_pending_uids": uids,
        "download_graphical": graphical, "download_libraries": libraries,
    }
    if libraries:
        runtime_library_bindings(libraries)
    if not Path("/usr/bin/setfacl").is_file() or not Path("/usr/bin/getfacl").is_file():
        raise ValueError("Install the Debian acl package before staging")
    launch_exists = os.path.lexists(POLICY_PATH)
    boot_exists = os.path.lexists(BOOT_POLICY)
    launch_contents = None
    previous_uids = []
    if launch_exists:
        launch_contents, stored = stored_policy()
        filesystem, volume, catalog, applications, downloads = parse_policy(stored)
        previous_uids = sorted(set(downloads["uids"]))
        if (filesystem != str(root) or volume != str(identity) or has_unmanaged_applications(applications)
                or not managed_catalog(catalog, downloads)
                or len(previous_uids) != len(downloads["uids"])
                or not set(previous_uids) <= set(uids)
                or stored.get("download_intakes") != managed_intakes(previous_uids)
                or downloads.get("graphical") != graphical or downloads["libraries"] != libraries):
            raise ValueError(f"Existing {POLICY_PATH} differs from the requested launch policy")
        policy = stored
        if previous_uids != uids:
            if not boot_exists:
                raise ValueError("Restore the previous enrollment boot policy before adding accounts")
            grants = download_python_uids(downloads)
            policy.pop("download_python", None)
            if grants:
                policy["download_python_uids"] = grants
            policy["download_uids"] = uids
            policy["download_intakes"] = managed_intakes(uids)
            policy["download_pending_uids"] = sorted(set(downloads.get("pending_uids", ())) | (set(uids) - set(previous_uids)))
    record_native = protect_native and not policy.get("download_native")
    if protect_native:
        policy["download_native"] = True
    elif policy.get("download_native"):
        raise ValueError("Existing enrollment requires native execution protection. Restage with --protect-native.")
    parse_policy(policy)
    updated = (json.dumps(policy, indent=2) + "\n").encode("utf-8")
    if len(updated) > MAX_POLICY:
        raise ValueError("The launch policy is too large")
    target = policy.get("catalog_target")
    if target is not None and read_catalog(executable_policy.CATALOG, target=target)[0] is None:
        raise ValueError("Restore the applied signed verdict catalog before staging")
    broker, group = broker_ids(accounts, create=not (launch_exists or boot_exists))
    baseline = boot_contents(identity, broker)
    boot = boot_contents(identity, broker, uids) if protect_native else baseline
    if (policy.get("download_graphical_folders") or policy.get("download_workspace_folders")) and not protect_native:
        raise ValueError("Ordinary managed folders require native execution protection")
    replace_boot = None
    if boot_exists:
        published_file(BOOT_POLICY, 0o600)
        current = read_contents(BOOT_POLICY, len(boot))
        if current != boot:
            previous_native = boot_contents(identity, broker, previous_uids)
            if not (protect_native and launch_exists and current in (baseline, previous_native)):
                raise ValueError(f"Existing {BOOT_POLICY} differs from the requested policy")
            replace_boot = current
    if launch_exists:
        published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    directory(BOOT_POLICY.parent, 0, 0, 0o755)
    directory(LOG_DIR, 0, 0, 0o750)
    if target is None:
        empty_catalog = None if os.path.lexists(CATALOG) else b'{"schema":1,"verdicts":{}}\n'
        published_file(CATALOG, 0o644, contents=empty_catalog)
        if read_catalog(CATALOG)[0] is None:
            raise ValueError(f"Invalid verdict catalog at {CATALOG}")
    for user in accounts:
        intake = policy["download_intakes"][str(user.pw_uid)]
        directory(root / intake, user.pw_uid, user.pw_gid, 0o700)
        if not intake_mount_flags(root, device, intake) & os.ST_NOEXEC:
            raise ValueError("Each account's intake must be on the enrolled noexec mount")
    directory(root / PROBE_DIR, 0, 0, 0o755)
    prepare_probes(root)
    verify_probes(root, device, plain_permissions=True)
    for user in accounts:
        if group not in os.getgrouplist(user.pw_name, user.pw_gid):
            run("/usr/sbin/usermod", "-aG", LAUNCH_GROUP, "--", user.pw_name)
    if not boot_exists or replace_boot is not None:
        published_file(BOOT_POLICY, 0o600, contents=boot, replace_contents=replace_boot)
    if previous_uids != uids or record_native:
        published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group,
                       contents=updated, replace_contents=launch_contents)
    publish_terminal_scope(policy)
    directories = {user.pw_name: str(root / policy["download_intakes"][str(user.pw_uid)]) for user in accounts}
    report = {"status": "staged", "directory": directories[account.pw_name], "boot_policy": str(BOOT_POLICY)}
    if additional_accounts:
        report["directories"] = directories
    if protect_native:
        report["native_execution"] = "staged"
    print(json.dumps(report))


def activate(account):
    contents, policy = stored_policy()
    filesystem, volume, catalog, _, downloads = parse_policy(policy)
    if (filesystem is None or not managed_catalog(catalog, downloads)
            or read_catalog(catalog, target=downloads.get("catalog_target"))[0] is None):
        raise ValueError("Stage a valid intake launch policy and catalog before activation")
    uids = sorted(map(int, downloads.get("intakes", {})))
    if account.pw_uid not in uids:
        raise ValueError("Stage the selected account's intake before activation")
    accounts = accounts_for_uids(uids)
    broker, group = broker_ids(accounts)
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    published_file(BOOT_POLICY, 0o600)
    native_policy = boot_contents(volume, broker, uids)
    boot = read_contents(BOOT_POLICY, len(native_policy))
    if boot not in (boot_contents(volume, broker), native_policy):
        raise ValueError(f"Existing {BOOT_POLICY} differs from the staged account policy")
    if (downloads.get("native") or downloads.get("folders")) and boot != native_policy:
        raise ValueError("This enrollment requires the native execution boot policy")
    reports = {}
    for user in accounts:
        if group not in os.getgrouplist(user.pw_name, user.pw_gid):
            raise ValueError(f"Stage launch group membership for {user.pw_name} before activation")
        report = intake_health(user.pw_name)
        if report["status"] != "ready":
            raise ValueError(f"Intake protection for {user.pw_name} is degraded. Check the boot policy and reboot: {json.dumps(report)}")
        if boot == native_policy:
            native = check_native(user, broker)
            if native["status"] != "ready":
                raise ValueError(f"Native execution protection for {user.pw_name} is degraded. Check the boot policy and reboot: {json.dumps(native)}")
            report["native_execution"] = native
        reports[user.pw_name] = report
    activate_sockets()
    if "download_pending_uids" in policy:
        del policy["download_pending_uids"]
        write_launch_policy(policy, broker, group, previous=contents)
    else:
        publish_terminal_scope(policy)
    result = {**reports[account.pw_name], "broker": "ready"}
    if len(reports) > 1:
        result["accounts"] = reports
    print(json.dumps(result))


def withdraw(account):
    if account.pw_shell in MANAGED_BASH_PATHS:
        raise ValueError("Restore the account's login shell with login-shell --remove before withdrawing it")
    contents, policy = stored_policy(allow_withdrawal=True)
    filesystem, volume, catalog, applications, downloads = parse_policy(policy)
    uids = sorted(set(downloads["uids"]))
    if (filesystem is None or not managed_catalog(catalog, downloads) or has_unmanaged_applications(applications)
            or len(uids) != len(downloads["uids"])
            or policy.get("download_intakes") != managed_intakes(uids)):
        raise ValueError("Account withdrawal requires a managed local intake enrollment")
    uid = account.pw_uid
    withdrawing = policy.get("download_withdrawing_uid")
    if withdrawing is not None and withdrawing != uid:
        raise ValueError("Finish the previous account withdrawal before starting another")
    broker, group = broker_ids(accounts_for_uids(uids) if uids else [account])
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    if uid not in uids:
        print(json.dumps({"status": "not_enrolled", "user": account.pw_name}))
        return

    baseline = boot_contents(volume, broker)
    native = boot_contents(volume, broker, uids)
    remaining = [user for user in uids if user != uid]
    reduced = boot_contents(volume, broker, remaining)
    published_file(BOOT_POLICY, 0o600)
    boot = read_contents(BOOT_POLICY, len(native))
    if boot not in (baseline, native) and not (withdrawing == uid and boot == reduced):
        raise ValueError(f"Existing {BOOT_POLICY} differs from the managed enrollment")
    if boot == baseline and (downloads.get("native") or downloads.get("folders")) and not (
        withdrawing == uid and not remaining
    ):
        raise ValueError("This enrollment requires the native execution boot policy")

    pending = [user for user in downloads.get("pending_uids", ()) if user != uid]
    if withdrawing is None:
        # Block new requests before altering boot-time protection. This marker survives a partial update.
        policy["download_pending_uids"] = sorted([*pending, uid])
        policy["download_withdrawing_uid"] = uid
        contents = write_launch_policy(policy, broker, group, previous=contents)
    stops = stop_containment_account(uid)
    if stops["unconfirmed"]:
        launches = ", ".join(stops["unconfirmed"])
        raise ValueError(f"Account launch access stays blocked. Retry withdrawal after checking these launches: {launches}")
    if boot == native and boot != reduced:
        # The running kernel retains these rules until reboot. Publish the barrier before changing disk state.
        published_file(NATIVE_WITHDRAWAL_REBOOT, 0o600, contents=b"native withdrawal requires reboot\n")
        published_file(BOOT_POLICY, 0o600, contents=reduced, replace_contents=boot)
    if account.pw_name in local_record("group", LAUNCH_GROUP)[3].split(","):
        run("/usr/bin/gpasswd", "--delete", account.pw_name, LAUNCH_GROUP)
    if not remaining:
        run(SYSTEMCTL, "disable", "--now", *SOCKETS)

    policy.pop("download_withdrawing_uid")
    if pending:
        policy["download_pending_uids"] = pending
    else:
        policy.pop("download_pending_uids")
    policy["download_uids"] = remaining
    if not remaining:
        policy.pop("download_native", None)
    intake = policy["download_intakes"].pop(str(uid))
    for key in ("download_graphical_folders", "download_workspace_folders", "download_desktop_native",
                "download_node_project_folders", "download_ruby_project_folders"):
        if key in policy:
            policy[key].pop(str(uid), None)
            if not policy[key]:
                del policy[key]
    grants = [user for user in download_python_uids(downloads) if user != uid]
    policy.pop("download_python", None)
    policy.pop("download_python_uids", None)
    if grants:
        policy["download_python_uids"] = grants
    for key in ("node_uids", "perl_uids", "ruby_uids", "zsh_uids", "java_uids", "fish_uids", "php_uids", "x11_uids"):
        scoped_grants = [user for user in downloads.get(key, ()) if user != uid]
        if scoped_grants:
            policy[f"download_{key}"] = scoped_grants
        else:
            policy.pop(f"download_{key}", None)
    set_download_grants(policy, uid, document=False, export=False, shell_tools=False)
    for viewer in applications.values():
        viewer["uids"] = [allowed for allowed in viewer["uids"] if allowed != uid]
    write_launch_policy(policy, broker, group, previous=contents)
    print(json.dumps({"status": "withdrawn", "user": account.pw_name,
                      "stopped_launches": stops["stopped"],
                      "retained_intake": str(Path(filesystem) / intake), "boot_policy": str(BOOT_POLICY)}))


def configure_desktop_native(account, program, *, remove=False):
    broker, group = broker_ids([account])
    previous, policy = stored_policy()
    _, _, _, _, downloads = parse_policy(policy)
    uid = str(account.pw_uid)
    if (uid not in downloads.get("intakes", {}) or account.pw_uid in downloads.get("pending_uids", ())
            or not downloads.get("native") or not downloads.get("graphical")):
        raise ValueError("Activate native and graphical protection before configuring a desktop approval")
    registry = policy.setdefault("download_desktop_native", {})
    entries = registry.setdefault(uid, {})
    if remove:
        digest = program
        if not SHA256.fullmatch(digest) or digest not in entries:
            raise ValueError("Choose a registered SHA-256 for this account")
        del entries[digest]
        if not entries:
            del registry[uid]
        if not registry:
            del policy["download_desktop_native"]
    else:
        path = Path(program)
        if not path.is_absolute() or str(path) != program or path.resolve(strict=True) != path:
            raise ValueError("Choose a canonical installed executable path")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as executable:
            metadata = os.fstat(executable.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & (stat.S_ISUID | stat.S_ISGID)
                    or not os.access(path, os.X_OK) or not trusted_location(path, metadata)):
                raise ValueError("Desktop approval requires administrator-controlled, executable code")
            evidence = inspect_descriptor(executable.fileno(), appimage_limit=0)
            digest = evidence.get("openedr_executable_sha256")
            if (not digest or evidence.get("openedr_executable_format") != "elf"
                    or is_type_2_appimage(executable.fileno()) or not trusted_location(path, metadata)):
                raise ValueError("Desktop approval requires a stable installed ELF")
        entries[digest] = program
    write_launch_policy(policy, broker, group, previous=previous)
    print(json.dumps({"status": "removed" if remove else "registered", "sha256": digest, "user": account.pw_name}))


def configure_ordinary_folder(account, folder, *, allow_python=False, allow_node=None, allow_node_project=None,
                              allow_perl=None, allow_ruby=None, allow_ruby_project=None, allow_zsh=None, allow_java=None,
                              allow_fish=None, allow_php=None, workspace=False, remove=False):
    broker, group = broker_ids([account])
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    contents, policy = stored_policy()
    filesystem, volume, catalog, _, downloads = parse_policy(policy)
    uid = str(account.pw_uid)
    path = Path(folder)
    enabled = downloads.get("graphical") or (workspace and downloads.get("native"))
    if (filesystem is None or not managed_catalog(catalog, downloads) or uid not in downloads.get("intakes", {})
            or account.pw_uid in downloads.get("pending_uids", ())
            or not enabled or path.is_relative_to(filesystem)):
        scope = "native or graphical" if workspace else "graphical"
        raise ValueError(f"Stage and activate a {scope} protected intake before changing ordinary folders")
    if not remove:
        home = Path(account.pw_dir).resolve(strict=True)
        if (folder != str(path) or not path.is_absolute() or path.resolve(strict=True) != path
                or not path.is_relative_to(home) or path == home):
            raise ValueError("Select an existing canonical directory below the enrolled account's home")
        metadata = path.stat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != account.pw_uid:
            raise ValueError("An ordinary managed directory must be owned by the enrolled account")
        published_file(BOOT_POLICY, 0o600)
        require_contents(BOOT_POLICY, boot_contents(volume, broker, sorted(map(int, downloads["intakes"]))))
        if check_native(account, broker)["status"] != "ready" or intake_health(account.pw_name)["status"] != "ready":
            raise ValueError("The native and intake kernel protections must be active. Reboot and activate the enrollment")

    key = "download_workspace_folders" if workspace else "download_graphical_folders"
    folders = policy.setdefault(key, {})
    before = folders.get(uid)
    if workspace:
        paths = list(before or ())
        if remove:
            if folder not in paths:
                raise ValueError("The selected folder is not an enrolled workspace")
            paths.remove(folder)
        elif folder not in paths:
            paths.append(folder)
        if paths:
            folders[uid] = paths
        else:
            folders.pop(uid, None)
    else:
        if before is not None and before != folder:
            raise ValueError("The account already has a different configured graphical downloads directory")
        folders[uid] = folder
    if not folders:
        del policy[key]
    grants = download_python_uids(downloads)
    enable_python = allow_python and account.pw_uid not in grants
    if enable_python:
        python_runtime_bindings()
        policy.pop("download_python", None)
        policy["download_python_uids"] = sorted([*grants, account.pw_uid])
    node_grants = set(downloads.get("node_uids", ()))
    if allow_node_project is True:
        allow_node = True
    update_node = allow_node is not None and allow_node != (account.pw_uid in node_grants)
    if update_node:
        if allow_node:
            node_runtime_bindings()
            node_grants.add(account.pw_uid)
        else:
            node_grants.remove(account.pw_uid)
        if node_grants:
            policy["download_node_uids"] = sorted(node_grants)
        else:
            policy.pop("download_node_uids", None)
    if allow_ruby_project is True:
        allow_ruby = True
    optional_grants = {}
    update_optional = False
    for runtime, allowed, verify_runtime in (("perl", allow_perl, perl_runtime_bindings),
                                             ("ruby", allow_ruby, ruby_runtime_bindings),
                                             ("zsh", allow_zsh, zsh_runtime_bindings),
                                             ("java", allow_java, java_runtime_bindings),
                                             ("fish", allow_fish, fish_runtime_bindings),
                                             ("php", allow_php, php_runtime_bindings)):
        current_grants = set(downloads.get(f"{runtime}_uids", ()))
        granted = account.pw_uid in current_grants
        optional_grants[runtime] = granted if allowed is None else allowed
        if allowed is None or allowed == granted:
            continue
        update_optional = True
        if allowed:
            verify_runtime()
            current_grants.add(account.pw_uid)
        else:
            current_grants.remove(account.pw_uid)
        key = f"download_{runtime}_uids"
        if current_grants:
            policy[key] = sorted(current_grants)
        else:
            policy.pop(key, None)
    update_projects = False
    enrolled_projects = {}
    for runtime, allowed, allow_project in (("node", allow_node, allow_node_project),
                                            ("ruby", allow_ruby, allow_ruby_project)):
        key = f"download_{runtime}_project_folders"
        projects = policy.get(key, {})
        old_paths = projects.get(uid, [])
        paths = list(old_paths)
        if allowed is False:
            paths.clear()
        elif (remove or allow_project is False) and folder in paths:
            paths.remove(folder)
        elif allow_project is True and folder not in paths:
            paths.append(folder)
        if paths:
            projects[uid] = paths
        else:
            projects.pop(uid, None)
        if projects:
            policy[key] = projects
        else:
            policy.pop(key, None)
        update_projects |= old_paths != paths
        enrolled_projects[runtime] = folder in paths
    enforce = not remove
    if enforce:
        launch_policy_contents(policy)
        # Apply denials before allowing the broker to serve the new path.
        # Keep earlier denials if the broker update fails or a removal awaits explicit refresh.
        workspace_folders, runtimes = workspace_apparmor_scope(policy)
        install_workspace_apparmor(workspace_folders, include_node="node" in runtimes, include_perl="perl" in runtimes,
                                   include_ruby="ruby" in runtimes, include_zsh="zsh" in runtimes,
                                   include_java="java" in runtimes, include_fish="fish" in runtimes,
                                   include_php="php" in runtimes,
                               preserve_folders=True)
    if before != folders.get(uid) or enable_python or update_node or update_optional or update_projects:
        write_launch_policy(policy, broker, group, previous=contents)
    elif enforce:
        # Repair the terminal scope if an earlier attempt saved the policy and stopped before publishing it.
        publish_terminal_scope(policy)
    print(json.dumps({"status": "removed" if remove else "ready", "workspace" if workspace else "desktop_downloads": folder,
                      "download_python": enable_python or account.pw_uid in grants,
                      "download_node": account.pw_uid in node_grants, "node_project": enrolled_projects["node"],
                      "download_perl": optional_grants["perl"], "download_ruby": optional_grants["ruby"],
                      "ruby_project": enrolled_projects["ruby"], "download_zsh": optional_grants["zsh"],
                      "download_java": optional_grants["java"], "download_fish": optional_grants["fish"],
                      "download_php": optional_grants["php"]}))


def use_signed_catalog():
    contents, policy = stored_policy()
    filesystem, _, catalog, applications, downloads = parse_policy(policy)
    uids = sorted(set(downloads["uids"]))
    if (filesystem is None or has_unmanaged_applications(applications) or not uids or len(uids) != len(downloads["uids"])
            or not managed_catalog(catalog, downloads) or policy.get("download_intakes") != managed_intakes(uids)):
        raise ValueError("Stage a managed intake enrollment before switching catalogs")
    broker, group = broker_ids(accounts_for_uids(uids))
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    executable_policy.protected_directory(executable_policy.CONFIG.parent)
    target = executable_policy.local_target()
    previous_target = downloads.get("catalog_target")
    if previous_target is not None and previous_target != target:
        raise ValueError("The managed enrollment already requires a different signed policy target")
    digest, signed = executable_policy.current_catalog(target)
    if signed.get("schema") != 2:
        raise ValueError("Apply a signed executable policy revision for this endpoint before switching catalogs")
    executable_policy.publish_sensor_target(target)
    if previous_target is None:
        policy.update(catalog=str(executable_policy.CATALOG), catalog_target=target)
        write_launch_policy(policy, broker, group, previous=contents)
    print(json.dumps({"status": "signed_catalog_active", "target": target,
                      "revision": signed["revision"], "sha256": digest}))


def workspace_apparmor_scope(policy=None):
    if policy is None:
        _, policy = stored_policy()
    _, volume, _, _, downloads = parse_policy(policy)
    managed_folders = active_interpreter_folders(downloads)
    if not managed_folders:
        raise ValueError("Activate a managed Downloads folder or workspace before rendering interpreter protection")
    uids = sorted(map(int, downloads["intakes"]))
    accounts = accounts_for_uids(uids)
    broker, _ = broker_ids(accounts)
    published_file(BOOT_POLICY, 0o600)
    require_contents(BOOT_POLICY, boot_contents(volume, broker, uids))
    for _, path, _ in WORKSPACE_LAUNCHERS:
        trusted_file(Path(path))
    folders = []
    for account in accounts:
        selected = managed_folders.get(account.pw_uid, ())
        if not selected:
            continue
        if check_native(account, broker)["status"] != "ready":
            raise ValueError(f"Native protection for {account.pw_name} must be active")
        home = Path(account.pw_dir).resolve(strict=True)
        for folder in selected:
            path = Path(folder)
            if (not path.is_relative_to(home) or path == home or path.resolve(strict=True) != path
                    or not path.is_dir() or path.stat().st_uid != account.pw_uid):
                raise ValueError(f"Managed folder ownership or path changed: {folder}")
            folders.append(folder)
    return folders, workspace_runtime_grants(downloads)


def refresh_workspace_apparmor():
    if not os.path.lexists(POLICY_PATH):
        return
    _, policy = stored_policy()
    if not active_interpreter_folders(parse_policy(policy)[-1]):
        return
    health = workspace_health()
    if health == "enforcing":
        if RECOVERY_TRANSITION_DENIAL.encode() in read_contents(WORKSPACE_POLICY, MAX_POLICY):
            return
    elif health not in {"workspace_not_covered", "interpreter_not_covered", "profile_not_enforced"}:
        raise ValueError(f"Cannot verify the existing interpreter policy ({health})")
    folders, runtimes = workspace_apparmor_scope(policy)
    install_workspace_apparmor(folders, include_node="node" in runtimes, include_perl="perl" in runtimes,
                               include_ruby="ruby" in runtimes, include_zsh="zsh" in runtimes,
                               include_java="java" in runtimes, include_fish="fish" in runtimes,
                               include_php="php" in runtimes,
                               preserve_folders=True)


def load_workspace_policy(operation, contents):
    subprocess.run([APPARMOR_PARSER, operation, "--skip-cache"], input=contents, check=True, timeout=45)


def workspace_apparmor_mode_override():
    for directory in ("disable", "force-complain"):
        if os.path.lexists(WORKSPACE_POLICY.parent / directory / WORKSPACE_POLICY.name):
            return directory
    return None


def restore_workspace_apparmor():
    if not os.path.lexists(POLICY_PATH) or workspace_apparmor_mode_override():
        return
    restore_file = not os.path.lexists(WORKSPACE_POLICY)
    checkpoint_exists = os.path.lexists(WORKSPACE_CHECKPOINT)
    if restore_file and not checkpoint_exists:
        return
    active = active_workspace_profiles()
    expected = workspace_profile_labels()
    if not active <= expected:
        raise ValueError("Existing workspace AppArmor profiles need operator review before recovery")
    if active == expected and checkpoint_exists and not restore_file:
        return
    source = WORKSPACE_CHECKPOINT if restore_file else WORKSPACE_POLICY
    published_file(source, 0o600 if restore_file else 0o644)
    contents = read_contents(source, MAX_POLICY)
    if len(contents) > MAX_POLICY:
        raise ValueError("Saved workspace AppArmor policy is too large")
    saved = contents.decode("utf-8").removesuffix("\n")
    folders, node, perl, ruby, zsh, java, fish, php = parse_workspace_interpreters(saved)
    current = render_workspace_interpreters(folders, include_node=node, include_perl=perl, include_ruby=ruby,
                                            include_zsh=zsh, include_java=java, include_fish=fish, include_php=php)
    if saved not in (current, current.replace(RECOVERY_TRANSITION_DENIAL + "\n", "", 1)):
        raise ValueError("Refresh the saved workspace policy before automatic recovery")
    _, policy = stored_policy()
    if not active_interpreter_folders(parse_policy(policy)[-1]):
        return
    active_folders, runtimes = workspace_apparmor_scope(policy)
    protected = set(map(Path, folders))
    included = {name for name, enabled in (("node", node), ("perl", perl), ("ruby", ruby), ("zsh", zsh), ("java", java),
                                          ("fish", fish), ("php", php)) if enabled}
    if not runtimes <= included or any(
        protected.isdisjoint((path, *path.parents)) for path in map(Path, active_folders)
    ):
        raise ValueError("The saved workspace policy does not cover the active enrollment")
    if active == expected and not kernel_restricts_folder_reads(protected, standalone=True):
        raise ValueError("Loaded workspace AppArmor rules differ from the saved protection")
    # The canonical policy above contains only top-level profiles separated by
    # blank lines. Load only missing profiles so recovery cannot replace an
    # already loaded profile.
    header, *sections = saved.split("\n\n")
    missing = expected - active
    restore = [section for section in sections if f"{section.split()[1]} (enforce)" in missing]
    recovery = ("\n\n".join((header, *restore)) + "\n").encode("utf-8") if missing else None
    if recovery is not None:
        load_workspace_policy("--skip-kernel-load", recovery)
    require_contents(source, contents)
    if workspace_apparmor_mode_override():
        return
    if active_workspace_profiles() != active:
        raise ValueError("Workspace AppArmor profiles changed during recovery")
    if restore_file:
        published_file(WORKSPACE_POLICY, 0o644, contents=contents)
    if recovery is not None:
        load_workspace_policy("--add", recovery)
    health = workspace_health()
    if health != "enforcing":
        raise ValueError(f"Could not verify restored workspace AppArmor protection ({health})")
    if not checkpoint_exists:
        save_workspace_checkpoint(contents)
    if restore_file or recovery is not None:
        print(json.dumps({"status": "workspace_protection_restored"}))


def save_workspace_checkpoint(contents):
    directory(WORKSPACE_CHECKPOINT.parent, 0, 0, 0o700)
    published_file(WORKSPACE_CHECKPOINT, 0o600, contents=contents)


def invalidate_workspace_checkpoint(contents):
    if not os.path.lexists(WORKSPACE_CHECKPOINT):
        return
    published_file(WORKSPACE_CHECKPOINT, 0o600)
    if read_contents(WORKSPACE_CHECKPOINT, MAX_POLICY) == contents:
        return
    WORKSPACE_CHECKPOINT.unlink()
    descriptor = os.open(WORKSPACE_CHECKPOINT.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def install_workspace_apparmor(folders, *, include_node=False, include_perl=False, include_ruby=False,
                               include_zsh=False, include_java=False, include_fish=False, include_php=False,
                               preserve_folders=False):
    trusted_file(WORKSPACE_POLICY.parent)
    if WORKSPACE_POLICY.parent.resolve(strict=True) != WORKSPACE_POLICY.parent:
        raise ValueError(f"Use a real AppArmor policy directory: {WORKSPACE_POLICY.parent}")
    if directory := workspace_apparmor_mode_override():
        raise ValueError(f"Remove the workspace profile entry from AppArmor's {directory} directory before installing")
    run(SYSTEMCTL, "is-enabled", "--quiet", "apparmor.service")

    previous = None
    if os.path.lexists(WORKSPACE_POLICY):
        published_file(WORKSPACE_POLICY, 0o644)
        previous = read_contents(WORKSPACE_POLICY, MAX_POLICY)
        if len(previous) > MAX_POLICY:
            raise ValueError("Existing workspace AppArmor policy is too large")
        previous_folders, node, perl, ruby, zsh, java, fish, php = (
            parse_workspace_interpreters(previous.decode("utf-8").removesuffix("\n"))
        )
        if preserve_folders:
            folders = [*folders, *previous_folders]
        include_node |= node
        include_perl |= perl
        include_ruby |= ruby
        include_zsh |= zsh
        include_java |= java
        include_fish |= fish
        include_php |= php

    existing = workspace_profile_labels(standalone=False)
    standalone_label = f"{WORKSPACE_STANDALONE} (enforce)"
    enforcing = workspace_profile_labels()
    active = active_workspace_profiles()
    expected_previous = enforcing if previous and f"profile {WORKSPACE_STANDALONE} ".encode() in previous else existing
    if active and (previous is None or active != expected_previous):
        raise ValueError("Existing workspace AppArmor profiles need operator review before replacement")
    profile = render_workspace_interpreters(folders, include_node=include_node, include_perl=include_perl,
                                            include_ruby=include_ruby, include_zsh=include_zsh,
                                            include_java=include_java, include_fish=include_fish, include_php=include_php)
    contents = (profile + "\n").encode("utf-8")
    if len(contents) > MAX_POLICY:
        raise ValueError("Workspace AppArmor policy is too large")
    # Compile before changing kernel state. Replacement keeps the current profiles attached.
    load_workspace_policy("--skip-kernel-load", contents)
    invalidate_workspace_checkpoint(contents)
    try:
        load_workspace_policy("--replace" if previous is not None else "--add", contents)
        if active_workspace_profiles() != enforcing:
            raise ValueError("The kernel did not report all OpenEDR workspace AppArmor profiles in enforce mode")
        published_file(WORKSPACE_POLICY, 0o644, contents=contents,
                       replace_contents=None if previous == contents else previous)
    except (KeyboardInterrupt, OSError, ValueError, subprocess.SubprocessError):
        try:
            saved = read_contents(WORKSPACE_POLICY, MAX_POLICY)
        except FileNotFoundError:
            saved = None
        # Publication can fail during its checks even after making the new file visible.
        if saved == contents and saved != previous:
            if previous is None:
                WORKSPACE_POLICY.unlink()
            else:
                try:
                    published_file(WORKSPACE_POLICY, 0o644, contents=previous, replace_contents=contents)
                except OSError:
                    # A directory sync error can also occur after restoring the file.
                    require_contents(WORKSPACE_POLICY, previous)
        if active:
            load_workspace_policy("--replace", previous)
            # Replacement does not remove a named profile missing from the old file.
            if standalone_label not in active and standalone_label in active_workspace_profiles():
                load_workspace_policy("--remove", f"abi <abi/4.0>,\nprofile {WORKSPACE_STANDALONE} {{}}\n".encode())
        elif active_workspace_profiles():
            load_workspace_policy("--remove", contents)
        if active_workspace_profiles() != active:
            raise ValueError("Could not restore the prior kernel workspace AppArmor profiles")
        raise
    save_workspace_checkpoint(contents)
    return {"status": "enforcing", "profile": str(WORKSPACE_POLICY),
            "workspaces": len(set(folders)), "node": include_node, "perl": include_perl,
            "ruby": include_ruby, "zsh": include_zsh, "java": include_java, "fish": include_fish, "php": include_php}


def update_download_grants(account, **grants):
    contents, policy = stored_policy()
    filesystem, _, catalog, applications, downloads = parse_policy(policy)
    uids = sorted(set(downloads["uids"]))
    uid = account.pw_uid
    if (filesystem is None or has_unmanaged_applications(applications) or len(uids) != len(downloads["uids"])
            or not managed_catalog(catalog, downloads) or policy.get("download_intakes") != managed_intakes(uids)
            or uid not in uids or uid in downloads.get("pending_uids", ())):
        raise ValueError("Activate the selected account in a managed intake enrollment before setting download grants")
    broker, group = broker_ids(accounts_for_uids(uids))
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    previous = policy.copy()
    set_download_grants(policy, uid, **grants)
    if previous != policy:
        write_launch_policy(policy, broker, group, previous=contents)
    print(json.dumps({"status": "ready", "user": account.pw_name, **grants}))


def require_ready_brokers():
    for intake, name in ((False, "launch"), (True, "protected intake")):
        status, _ = broker_health(intake=intake)
        if status != "ready":
            raise ValueError(f"The {name} broker returned {status}. Check the installed runtime and retry")


def activate_sockets():
    disabled = []
    for unit in SOCKETS:
        state = subprocess.run([SYSTEMCTL, "is-enabled", unit], capture_output=True, text=True, timeout=10).stdout.strip()
        if state not in ("enabled", "disabled"):
            raise ValueError(f"Expected a persistent enabled or disabled state for {unit}, got {state!r}")
        if state == "disabled":
            disabled.append(unit)
    stopped = [unit for unit in SOCKETS if subprocess.run(
        [SYSTEMCTL, "is-active", "--quiet", unit], timeout=10).returncode != 0]
    enabling = False
    try:
        if stopped:
            run(SYSTEMCTL, "start", *stopped)
        require_ready_brokers()
        if disabled:
            enabling = True
            run(SYSTEMCTL, "enable", *disabled)
    except (KeyboardInterrupt, OSError, ValueError, subprocess.SubprocessError) as error:
        rollback_errors = []
        for action, units in (("stop", stopped), ("disable", disabled if enabling else [])):
            if units:
                try:
                    run(SYSTEMCTL, action, *units)
                except (OSError, subprocess.SubprocessError) as failure:
                    rollback_errors.append(str(failure))
        if rollback_errors:
            raise RuntimeError(f"Activation failed ({error}). Socket rollback also failed: {', '.join(rollback_errors)}") from error
        raise


def require_login_enrollment(account):
    _, policy = stored_policy()
    filesystem, volume, catalog, _, downloads = parse_policy(policy)
    uids = sorted(map(int, downloads.get("intakes", {})))
    uid = account.pw_uid
    if (filesystem is None or not managed_catalog(catalog, downloads) or uid not in uids
            or uid not in downloads["uids"] or uid in downloads.get("pending_uids", ())):
        raise ValueError("Activate the account's managed intake before assigning its login shell")
    broker, group = broker_ids(accounts_for_uids(uids))
    published_file(POLICY_PATH, 0o640, gid=broker.pw_gid, read_group=group)
    published_file(BOOT_POLICY, 0o600)
    require_contents(BOOT_POLICY, boot_contents(volume, broker, uids))
    if (group not in os.getgrouplist(account.pw_name, account.pw_gid)
            or intake_health(account.pw_name)["status"] != "ready"
            or check_native(account, broker)["status"] != "ready"):
        raise ValueError("Activate intake and native execution protection before assigning the login shell")
    require_ready_brokers()


def set_login_shell(account, *, remove):
    # Hold the same database lock used by dpkg so package removal cannot race assignment.
    trusted_file(DPKG_LOCK)
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(DPKG_LOCK, flags), "r+b") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Expected the regular dpkg database lock")
        fcntl.lockf(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        change_login_shell(account, remove=remove)


def change_login_shell(account, *, remove):
    username, current = account.pw_name, account.pw_shell
    local = local_record("passwd", username)
    if local is None or local[2:4] != [str(account.pw_uid), str(account.pw_gid)] or local[5:] != [account.pw_dir, current]:
        raise ValueError("The local account changed before the login shell was selected")
    if not remove:
        require_login_enrollment(account)
        shell = Path(MANAGED_BASH)
        shell_list = Path("/etc/shells")
        trusted_file(shell)
        trusted_file(SHELL_REGISTRATION)
        trusted_file(shell_list)
        require_contents(SHELL_REGISTRATION, f"{MANAGED_BASH}\n".encode("ascii"))
        if (not stat.S_ISREG(shell.lstat().st_mode) or not os.access(shell, os.X_OK)
                or MANAGED_BASH not in shell_list.read_text(encoding="utf-8").splitlines()):
            raise ValueError("Install and configure the matching OpenEDR Bash package first")
        LOGIN_SHELL_STATE.mkdir(mode=0o700, exist_ok=True)
    backup = LOGIN_SHELL_STATE / f"{account.pw_uid}.json"
    identity = {"uid": account.pw_uid}
    try:
        executable_policy.protected_directory(LOGIN_SHELL_STATE)
        published_file(backup, 0o600)
    except FileNotFoundError:
        if current in MANAGED_BASH_PATHS:
            raise ValueError("The assigned login shell has no OpenEDR restore record") from None
        if remove:
            print(json.dumps({"status": "login_unmanaged", "user": username, "shell": current}))
            return
        if current not in STOCK_BASH_PATHS:
            raise ValueError("Login shell enrollment requires the account's existing stock Debian Bash") from None
        published_file(backup, 0o600, contents=json.dumps({**identity, "shell": current}).encode("utf-8"))
    saved = json.loads(read_contents(backup, MAX_POLICY), object_pairs_hook=unique_fields)
    previous = saved.get("shell") if isinstance(saved, dict) else None
    if (previous not in STOCK_BASH_PATHS or saved != {**identity, "shell": previous}
            or current not in (previous, *MANAGED_BASH_PATHS)):
        raise ValueError("The account or its login shell differs from the OpenEDR restore record")
    desired = previous if remove else MANAGED_BASH
    trusted_file(Path(desired))
    if not Path(desired).is_file() or not os.access(desired, os.X_OK):
        raise ValueError("The selected login shell is not an executable regular file")
    if current != desired:
        run("/usr/sbin/usermod", "--shell", desired, "--", username)
        changed = local_record("passwd", username)
        if changed != [*local[:-1], desired]:
            raise ValueError("Could not verify the local login shell change")
    if remove:
        backup.unlink()
    print(json.dumps({"status": "login_restored" if remove else "login_configured", "user": username, "shell": desired}))


def require_ssh_account(account):
    if account.pw_shell not in MANAGED_BASH_PATHS:
        raise ValueError("Assign the account's OpenEDR login shell before preparing its SSH policy")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", account.pw_name):
        raise ValueError("The account name cannot be used as a literal OpenSSH user")


def ssh_login_policy(account, connection, config, *, separate_sftp=False):
    require_ssh_account(account)
    username = account.pw_name
    group = local_record("group", SSH_LOGIN_GROUP)
    group_id = int(group[2]) if group is not None else 0
    if (not group_id or grp.getgrnam(SSH_LOGIN_GROUP).gr_gid != group_id
            or group_id not in os.getgrouplist(username, account.pw_gid)):
        raise ValueError(f"Add the assigned local account to the dedicated {SSH_LOGIN_GROUP} group")
    if connection is None:
        print(f"Match Group {SSH_LOGIN_GROUP}\n    PermitUserRC no")
        return

    fields = {}
    for entry in connection.split(","):
        name, _, value = entry.partition("=")
        if name not in {"host", "addr", "laddr", "lport", "rdomain"} or name in fields or not value:
            raise ValueError("Use one value per OpenSSH connection field and omit the user field")
        fields[name] = value
    if not {"host", "addr", "laddr", "lport"} <= fields.keys():
        raise ValueError("Specify host, addr, laddr and lport for the expected OpenSSH connection")
    trusted_file(SSHD)
    effective = run(SSHD, "-T", "-f", config, "-C", f"user={username},{connection}", capture=True).splitlines()
    if "permituserrc no" not in effective:
        raise ValueError(f"OpenSSH still permits user startup hooks for {username} on this connection")
    if "permituserenvironment no" not in effective:
        raise ValueError("The OpenSSH daemon must use PermitUserEnvironment no")
    accepted = {name for line in effective if line.startswith("acceptenv ") for name in line.split()[1:]}
    if accepted - SSH_CLIENT_ENV:
        raise ValueError("Limit OpenSSH AcceptEnv to Debian's default entries and TERM")
    if separate_sftp and (any(line.startswith("subsystem ") for line in effective)
                          or any(line.split()[:2] == ["forcecommand", "internal-sftp"] for line in effective)):
        # With no subsystem request, OpenSSH treats a key-forced internal-sftp as a session error.
        raise ValueError("Remove subsystems and internal-sftp forced commands from the managed shell listener")
    status = "ssh_shell_listener_checked" if separate_sftp else "ssh_user_rc_disabled"
    print(json.dumps({"status": status, "user": username}))


def verify_sftp_volume():
    root, device, _ = select_filesystem(SFTP_ROOT, require_filesystem_root=True)
    if root != SFTP_ROOT:
        raise ValueError("Mount the dedicated transfer volume at its canonical path")
    mounts = json.loads(run("/usr/bin/findmnt", "--list", "--json", "--output", "TARGET,MAJ:MIN", capture=True))
    if any(Path(mount["target"]) != root and (mount["maj:min"] == device_number(device)
                                            or Path(mount["target"]).is_relative_to(root))
           for mount in mounts["filesystems"]):
        raise ValueError("Use the transfer volume exclusively and remove mounts inside it")
    return root


def ssh_sftp_policy(account, bind, port, *, prepare=False, config=None):
    require_ssh_account(account)
    address = ipaddress.ip_address(bind)
    if "%" in bind or not 1 <= port <= 65535:
        raise ValueError("Use a literal listener address and TCP port between 1 and 65535")
    root = verify_sftp_volume()
    identity = f"{account.pw_uid}-{account.pw_name}"
    jail = root / identity
    transfer = jail / "transfer"
    if not prepare and not transfer.is_dir():
        raise ValueError("Prepare the account's transfer directory before rendering or checking its configuration")
    directory(jail, 0, 0, 0o755)
    trusted_file(jail)
    directory(transfer, account.pw_uid, account.pw_gid, 0o700)
    if set(jail.iterdir()) != {transfer}:
        raise ValueError("Keep only the approved transfer directory inside the SFTP jail")
    keys = SFTP_KEYS / identity
    if keys != keys.resolve(strict=True):
        raise ValueError("Use the dedicated SFTP key path without symbolic links")
    published_file(keys, 0o644)
    contents = (
        f"Port {port}\nListenAddress {address}\nPidFile /run/all-os-openedr-sftp-{identity}.pid\n"
        f"AllowUsers {account.pw_name}\nAuthorizedKeysFile {keys}\nAuthenticationMethods publickey\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nUsePAM yes\n"
        "PermitUserEnvironment no\nPermitUserRC no\nPermitTTY no\nDisableForwarding yes\nLogLevel VERBOSE\n"
        f"ChrootDirectory {jail}\nSubsystem sftp internal-sftp\n"
        "ForceCommand internal-sftp -d /transfer -u 0077\n"
    )
    if config is None:
        print(contents, end="")
    else:
        if config != config.resolve(strict=True):
            raise ValueError("Use the canonical absolute path to the installed SFTP configuration")
        trusted_file(config)
        require_contents(config, contents.encode("ascii"))
        trusted_file(SSHD)
        run(SSHD, "-t", "-f", config)
        print(json.dumps({"status": "ssh_sftp_listener_checked", "user": account.pw_name, "port": port}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scheduler_policies = {
        "cron-policy": (CRON_PROFILE, render_cron_profile),
        "atd-policy": (ATD_PROFILE, render_atd_profile),
    }
    volume = commands.add_parser("prepare-volume", help="Create and mount the managed Debian intake image")
    volume.add_argument("--size-mib", type=int, help="image size in MiB at creation (default 1024)")
    staging = commands.add_parser("stage", help="Prepare the local launch and boot policy for the selected accounts")
    staging.add_argument("user")
    staging.add_argument("mount", nargs="?", default=str(VOLUME_MOUNT), help=f"intake mount (default {VOLUME_MOUNT})")
    staging.add_argument("--additional-user", action="append", default=[], help="Include another local account")
    staging.add_argument("--graphical", action="store_true")
    staging.add_argument("--library", action="append", default=[])
    staging.add_argument("--protect-native", action="store_true", help="Require IMA signatures for user-owned native code")
    commands.add_parser("activate", help="Verify the booted kernel policy and start the launch sockets").add_argument("user")
    commands.add_parser("withdraw", help="Revoke new launches for one account and retain its intake").add_argument("user")
    login = commands.add_parser("login-shell", help="Assign or restore the active local account's login shell")
    login.add_argument("user")
    login.add_argument("--remove", action="store_true", help="restore the shell saved at enrollment")
    ssh_login = commands.add_parser("ssh-login-policy", help="Render or verify per-account OpenSSH startup protection")
    ssh_login.add_argument("user")
    ssh_login.add_argument("--check", metavar="CONNECTION", help="verify effective policy with sshd -T for host, addr, laddr and lport")
    ssh_login.add_argument("--config", type=Path, help="OpenSSH daemon configuration to verify (default: /etc/ssh/sshd_config)")
    ssh_login.add_argument("--separate-sftp", action="store_true", help="require the managed shell listener to run without subsystems")
    sftp = commands.add_parser("ssh-sftp-policy", help="Render or verify a dedicated SFTP listener for a managed local account")
    sftp.add_argument("user")
    sftp.add_argument("--bind", required=True, help="listener IP address")
    sftp.add_argument("--port", required=True, type=int, help="listener TCP port")
    sftp_action = sftp.add_mutually_exclusive_group()
    sftp_action.add_argument("--prepare", action="store_true", help="create the account's transfer directory on the mounted SFTP volume")
    sftp_action.add_argument("--config", type=Path, help="verify an installed listener configuration")
    commands.add_parser("use-signed-catalog", help="Use the applied signed executable policy for managed containment")
    workspace_apparmor = commands.add_parser(
        "workspace-apparmor-profile", help="Render stock interpreter protection for enrolled Downloads folders and workspaces",
    )
    workspace_apparmor.add_argument("--include-node", action="store_true", help="also restrict reads by Debian Node.js")
    workspace_apparmor.add_argument("--include-ruby", action="store_true", help="also restrict reads by Debian Ruby")
    workspace_apparmor.add_argument("--include-php", action="store_true", help="also restrict reads by Debian PHP CLI")
    workspace_apparmor.add_argument("--include-fish", action="store_true", help="also restrict reads by Debian Fish")
    workspace_apparmor.add_argument("--include-zsh", action="store_true", help="also restrict reads by Debian Zsh")
    workspace_apparmor.add_argument("--include-java", action="store_true", help="also restrict reads by Debian OpenJDK 21")
    workspace_apparmor.add_argument("--include-perl", action="store_true", help="also restrict reads by Debian Perl")
    apply_profile = workspace_apparmor.add_mutually_exclusive_group()
    apply_profile.add_argument("--install", action="store_true", help="install or replace the active workspace policy")
    apply_profile.add_argument("--refresh-on-upgrade", action="store_true",
                               help="refresh missing protection for enrolled folders during a live package upgrade")
    apply_profile.add_argument("--restore-unloaded", action="store_true",
                               help="reload a verified saved policy when no workspace profiles are loaded")
    services = commands.add_parser("user-service-policy", help="Render per-account systemd user service execution policy")
    services.add_argument("user")
    services.add_argument("--allow-executable", action="append", default=[], help="allow an approved root-controlled ELF program")
    services.add_argument("--allow-library", action="append", default=[], help="map an approved ELF library outside Debian's runtime directory")
    services.add_argument("--protect-tree", action="append", default=[], help="deny service writes under this directory")
    services.add_argument("--drop-in", action="store_true", help="render the corresponding systemd user manager drop-in")
    for command in scheduler_policies:
        scheduler = command.removesuffix("-policy")
        scheduled = commands.add_parser(command, help=f"Render {scheduler} policy for selected local accounts")
        scheduled.add_argument("user")
        scheduled.add_argument("--additional-user", action="append", default=[], help="include another local account")
        scheduled.add_argument("--allow-executable", action="append", default=[], help="allow a root-controlled ELF program")
        scheduled.add_argument("--allow-library", action="append", default=[],
                               help="map an ELF library outside Debian's runtime directory")
        scheduled.add_argument("--protect-tree", action="append", default=[], help="deny job writes under this directory")
        scheduled.add_argument("--format", choices=("profile", "pam", "systemd"), default="profile",
                               help="choose the configuration to render")
    files = commands.add_parser("download-files", help="Set or clear the selected account's download file grants")
    files.add_argument("user")
    for option in DOWNLOAD_FILE_OPTIONS:
        files.add_argument(f"--{option}", action="store_true", help=f"grant selected file {option} for contained downloads")
    tools = commands.add_parser("download-shell-tools", help="Grant cat, sort, and wc inside contained shell scripts")
    tools.add_argument("user")
    tools.add_argument("--disable", action="store_true", help="withdraw the shell tool grant")
    desktop = commands.add_parser("desktop-downloads", help="Enable automatic desktop containment in one folder")
    desktop.add_argument("user")
    desktop.add_argument("folder")
    desktop.add_argument("--allow-python", action="store_true", help="allow sandboxed Python for the enrolled download account")
    native_desktop = commands.add_parser("desktop-native", help="Register an installed ELF for native desktop approval")
    native_desktop.add_argument("user")
    approval = native_desktop.add_mutually_exclusive_group(required=True)
    approval.add_argument("--program", help="canonical administrator-controlled installed ELF")
    approval.add_argument("--remove", metavar="SHA256", help="withdraw a registered digest for this account")
    workspace = commands.add_parser("workspace", help="Add or remove a managed desktop and shell folder")
    workspace.add_argument("user")
    workspace.add_argument("folder")
    scope_action = workspace.add_mutually_exclusive_group()
    scope_action.add_argument("--remove", action="store_true", help="remove the configured workspace path")
    scope_action.add_argument("--allow-python", action="store_true", help="allow sandboxed Python for the enrolled account")
    scope_action.add_argument("--allow-node", action="store_true", default=None,
                              help="allow sandboxed Node.js for all enrolled downloads by this account")
    scope_action.add_argument("--deny-node", dest="allow_node", action="store_false",
                              help="withdraw this account's sandboxed Node.js permission")
    scope_action.add_argument("--allow-node-project", action="store_true", default=None,
                              help="allow automatic Node.js project snapshots from this workspace root")
    scope_action.add_argument("--deny-node-project", dest="allow_node_project", action="store_false",
                              help="withdraw Node.js project snapshot permission for this workspace")
    scope_action.add_argument("--allow-ruby-project", action="store_true", default=None,
                              help="allow Ruby source snapshots from this workspace root")
    scope_action.add_argument("--deny-ruby-project", dest="allow_ruby_project", action="store_false",
                              help="withdraw Ruby project snapshot permission for this workspace")
    scope_action.add_argument("--allow-perl", action="store_true", default=None,
                              help="allow sandboxed base Perl for this enrolled account")
    scope_action.add_argument("--deny-perl", dest="allow_perl", action="store_false",
                              help="withdraw this account's sandboxed Perl permission")
    for action in (scope_action, desktop.add_mutually_exclusive_group()):
        action.add_argument("--allow-ruby", action="store_true", default=None,
                            help="allow sandboxed Ruby for this enrolled account")
        action.add_argument("--deny-ruby", dest="allow_ruby", action="store_false",
                            help="withdraw this account's sandboxed Ruby permission")
        action.add_argument("--allow-zsh", action="store_true", default=None,
                            help="allow sandboxed Zsh scripts for this enrolled account")
        action.add_argument("--deny-zsh", dest="allow_zsh", action="store_false",
                            help="withdraw this account's sandboxed Zsh permission")
        action.add_argument("--allow-php", action="store_true", default=None,
                            help="allow sandboxed PHP CLI scripts for this enrolled account")
        action.add_argument("--deny-php", dest="allow_php", action="store_false",
                            help="withdraw this account's sandboxed PHP CLI permission")
        action.add_argument("--allow-fish", action="store_true", default=None,
                            help="allow sandboxed Fish scripts for this enrolled account")
        action.add_argument("--deny-fish", dest="allow_fish", action="store_false",
                            help="withdraw this account's sandboxed Fish permission")
        action.add_argument("--allow-java", action="store_true", default=None,
                            help="allow sandboxed Java archives for this enrolled account")
        action.add_argument("--deny-java", dest="allow_java", action="store_false",
                            help="withdraw this account's sandboxed Java permission")
    args = parser.parse_args()
    if args.command == "prepare-volume" and args.size_mib is not None and not 64 <= args.size_mib <= 65536:
        parser.error("--size-mib must be between 64 and 65536")
    if args.command == "ssh-login-policy" and args.config is not None and args.check is None:
        parser.error("--config requires --check")
    if args.command == "ssh-login-policy" and args.separate_sftp and args.check is None:
        parser.error("--separate-sftp requires --check")
    if args.command == "user-service-policy" and args.drop_in and (args.allow_executable or args.allow_library or args.protect_tree):
        parser.error("Render the AppArmor profile separately from the systemd drop-in")
    if args.command in scheduler_policies and args.format != "profile":
        if args.allow_executable or args.allow_library or args.protect_tree:
            parser.error("Specify executable, library, and directory rules when rendering the AppArmor profile")
    try:
        if os.geteuid() != 0 or platform.machine() != "x86_64":
            raise ValueError("Run this command as root on Debian 13 amd64")
        release = platform.freedesktop_os_release()
        if (release.get("ID"), release.get("VERSION_ID")) != ("debian", "13"):
            raise ValueError("This enrollment workflow requires Debian 13")
        os.umask(0o077)
        flags = os.O_CREAT | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(LOCK, flags, 0o600), "wb") as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError("The enrollment lock must be a private root-owned file")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.command == "prepare-volume":
                prepare_volume(args.size_mib)
                return 0
            if args.command == "use-signed-catalog":
                use_signed_catalog()
                return 0
            if args.command == "workspace-apparmor-profile":
                if args.restore_unloaded:
                    restore_workspace_apparmor()
                    return 0
                if args.refresh_on_upgrade:
                    refresh_workspace_apparmor()
                    return 0
                folders, runtimes = workspace_apparmor_scope()
                options = {"include_node": args.include_node or "node" in runtimes,
                           "include_perl": args.include_perl or "perl" in runtimes,
                           "include_ruby": args.include_ruby or "ruby" in runtimes,
                           "include_zsh": args.include_zsh or "zsh" in runtimes,
                           "include_java": args.include_java or "java" in runtimes,
                           "include_fish": args.include_fish or "fish" in runtimes,
                           "include_php": args.include_php or "php" in runtimes}
                if args.install:
                    print(json.dumps(install_workspace_apparmor(folders, **options)))
                else:
                    print(render_workspace_interpreters(folders, **options))
                return 0
            account = enrolled_account(args.user)
            if args.command == "stage":
                additional_accounts = [enrolled_account(name) for name in args.additional_user]
                stage(account, args.mount, args.graphical, args.library, protect_native=args.protect_native,
                      additional_accounts=additional_accounts)
            elif args.command == "activate":
                activate(account)
            elif args.command == "withdraw":
                withdraw(account)
            elif args.command == "login-shell":
                set_login_shell(account, remove=args.remove)
            elif args.command == "ssh-login-policy":
                ssh_login_policy(account, args.check, args.config or SSHD_CONFIG, separate_sftp=args.separate_sftp)
            elif args.command == "ssh-sftp-policy":
                ssh_sftp_policy(account, args.bind, args.port, prepare=args.prepare, config=args.config)
            elif args.command == "user-service-policy":
                if args.drop_in:
                    print(render_user_manager_dropin(account.pw_uid))
                else:
                    print(render_user_manager_profile(account.pw_uid, args.allow_executable, args.protect_tree,
                                                      libraries=args.allow_library))
            elif args.command in scheduler_policies:
                profile, render_profile = scheduler_policies[args.command]
                names = [account.pw_name, *(enrolled_account(name).pw_name for name in args.additional_user)]
                if args.format == "pam":
                    print(render_scheduler_pam(profile, names))
                elif args.format == "systemd":
                    print(render_scheduler_dropin(profile))
                else:
                    print(render_profile(names, args.allow_executable, args.protect_tree, libraries=args.allow_library))
            elif args.command == "download-files":
                update_download_grants(account, document=args.document, export=args.export)
            elif args.command == "download-shell-tools":
                update_download_grants(account, shell_tools=not args.disable)
            elif args.command == "desktop-downloads":
                configure_ordinary_folder(account, args.folder, allow_python=args.allow_python,
                                          allow_ruby=args.allow_ruby, allow_zsh=args.allow_zsh,
                                          allow_java=args.allow_java, allow_fish=args.allow_fish, allow_php=args.allow_php)
            elif args.command == "desktop-native":
                configure_desktop_native(account, args.remove if args.remove is not None else args.program,
                                         remove=args.remove is not None)
            else:
                configure_ordinary_folder(account, args.folder, allow_python=args.allow_python, allow_node=args.allow_node,
                                          allow_node_project=args.allow_node_project, allow_perl=args.allow_perl,
                                          allow_ruby=args.allow_ruby, allow_ruby_project=args.allow_ruby_project,
                                          allow_zsh=args.allow_zsh, allow_java=args.allow_java,
                                          allow_fish=args.allow_fish, allow_php=args.allow_php, workspace=True, remove=args.remove)
    except KeyboardInterrupt:
        parser.exit(130, "all-os-openedr-enroll-intake: interrupted\n")
    except (argparse.ArgumentTypeError, KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"all-os-openedr-enroll-intake: {error}\n")
    return 0
