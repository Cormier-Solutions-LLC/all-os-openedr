"""Render or verify a Debian AppArmor policy for a managed workload."""

import argparse
from itertools import product
import ctypes
import os
import platform
import re
from functools import partial
from pathlib import Path


WORKSPACE_POLICY = Path("/etc/apparmor.d/all-os-openedr-workspace")
APPARMOR_PROFILES = Path("/sys/kernel/security/apparmor/profiles")
JAVA_RUNTIME_EXECUTABLE = "/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
DEBIAN_AMD64_LOADER = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
WORKSPACE_STOCK = "all-os-openedr-workspace-stock"
AA_MAY_WRITE = 1 << 1
AA_MAY_READ = 1 << 2
AA_MAY_APPEND = 1 << 3
RECOVERY_TRANSITION_DENIAL = "  deny change_profile -> all-os-openedr-policy-recovery,"
WORKSPACE_STANDALONE = "all-os-openedr-workspace-standalone"
STANDALONE_LAUNCH_TRANSITION = f"  priority=10 /usr/bin/all-os-openedr-launch Px -> {WORKSPACE_STANDALONE},"
WORKSPACE_LAUNCHERS = (
    ("all-os-openedr-workspace-client", "/usr/bin/all-os-openedr-run", "enforce"),
    ("all-os-openedr-workspace-desktop", "/usr/lib/all-os-openedr/all-os-openedr-desktop-download", "enforce"),
    ("all-os-openedr-workspace-broker", "/usr/lib/all-os-openedr/all-os-openedr-launch-broker",
     "enforce,attach_disconnected,mediate_deleted"),
)
CRON_PROFILE = "all-os-openedr-cron"
ATD_PROFILE = "all-os-openedr-atd"
SCHEDULER_RUNTIME = Path("/usr/lib/x86_64-linux-gnu")
SCHEDULER_PAM_PERMISSIONS = (
    "    capability setuid,",
    "    capability setgid,",
    "    capability audit_write,",
    "    capability dac_override,",
    "    signal (send, receive),",
    "    network unix dgram,",
    "    network netlink raw,",
)


def profile_name(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", value):
        raise argparse.ArgumentTypeError("Use 1 to 48 lowercase letters, digits or hyphens")
    return f"all-os-openedr-{value}"


def policy_path(value, *, directory=False):
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("Use an absolute path")
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(path)):
        raise argparse.ArgumentTypeError(f"Use a literal AppArmor path below the root directory: {path}")
    if directory and not path.is_dir():
        raise argparse.ArgumentTypeError(f"Use an existing directory: {path}")
    if not directory and not path.is_file():
        raise argparse.ArgumentTypeError(f"Use an existing regular file: {path}")
    return path


def trusted_file(path):
    for component in (path, *path.parents):
        metadata = component.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise ValueError(f"Approved code requires root ownership and root-only write access: {component}")


def render_profile(name, executables, libraries, reads, writes, protected_trees=(), write_directories=()):
    code_files = (*executables, *libraries)
    for path in executables:
        if not os.access(path, os.X_OK):
            raise ValueError(f"Approved executable lacks execute permission: {path}")
    for path in code_files:
        trusted_file(path)
    for path in writes:
        if any(path.samefile(code) for code in code_files):
            raise ValueError(f"An approved code file cannot also be writable: {path}")
        if any(path.is_relative_to(tree) for tree in protected_trees):
            raise ValueError(f"Writable file is inside a protected tree: {path}")
    for directory in write_directories:
        if any(code.parent == directory for code in code_files):
            raise ValueError(f"Writable directory contains approved code: {directory}")
        if any(tree.is_relative_to(directory) or directory.is_relative_to(tree) for tree in protected_trees):
            raise ValueError(f"Writable directory overlaps a protected tree: {directory}")

    lines = [
        "abi <abi/4.0>,",
        "",
        f"profile {name} {{",
        "  signal (receive) set=(hup, int, quit, abrt, kill, term, cont) peer=unconfined,",
        f"  signal (send, receive) peer={name},",
    ]
    for paths, permissions in (
        (executables, "rix"),
        (libraries, "mr"),
        (reads, "r"),
        (writes, "rw"),
    ):
        lines.extend(f'  "{path}" {permissions},' for path in sorted(set(paths)))
    for path in sorted(set(protected_trees)):
        for suffix in ("/", "/**"):
            lines.append(f'  "{path}{suffix}" r,')
            lines.append(f'  audit deny "{path}{suffix}" wl,')
            lines.append(f'  audit deny "{path}{suffix}" a,')
    for path in sorted(set(write_directories)):
        lines.append(f'  "{path}/" r,')
        lines.append(f'  "{path}/*" rw,')
    lines.append("}")
    return "\n".join(lines)


def render_workspace_interpreters(folders, *, include_node=False, include_perl=False, include_ruby=False,
                                  include_zsh=False, include_java=False, include_fish=False, include_php=False, standalone=True):
    node = ",node,nodejs" if include_node else ""
    perl = ",perl,perl5.40.1,perl5.40-x86_64-linux-gnu" if include_perl else ""
    ruby = ",ruby,ruby3.3" if include_ruby else ""
    zsh = ",zsh,zsh5" if include_zsh else ""
    fish = ",fish" if include_fish else ""
    php = ",php,php8.4" if include_php else ""
    interpreters = f"/{{usr/,}}bin/{{bash,dash,python3.13{node}{perl}{ruby}{zsh}{fish}{php}}}"
    if include_java or include_fish or include_php:
        # A loader started as a program must enter the same read restrictions.
        # The kernel's normal ELF interpreter does not change the executable attachment.
        paths = (interpreters, JAVA_RUNTIME_EXECUTABLE) if include_java else (interpreters,)
        paths = (*paths, DEBIAN_AMD64_LOADER)
        interpreters = "/{" + ",".join(path[1:] for path in paths) + "}"
    lines = [
        "abi <abi/4.0>,",
        "",
        f"profile {WORKSPACE_STOCK} {interpreters} flags=(enforce) {{",
        "  allow all,",
        "  /** pux,",
    ]
    # A profiled parent must enter the same package launcher profile as an unconfined parent.
    for name, path, _ in WORKSPACE_LAUNCHERS:
        lines.append(f"  priority=10 {path} Px -> {name},")
    restrictions = []
    for folder in sorted(set(folders)):
        # The folder goes into a quoted AppArmor glob. Keep expansion characters out.
        if not re.fullmatch(r"/[A-Za-z0-9_./ +%-]+", folder):
            raise ValueError(f"Use a literal AppArmor workspace path: {folder}")
        restrictions.append(f'  deny "{folder}/**" r,')
    if standalone:
        lines.append(STANDALONE_LAUNCH_TRANSITION)
        lines.append(f"  deny change_profile -> {WORKSPACE_STANDALONE},")
    lines.append(RECOVERY_TRANSITION_DENIAL)
    lines.extend(restrictions)
    lines.append("}")
    for name, path, flags in WORKSPACE_LAUNCHERS:
        lines.extend((
            "",
            f"profile {name} {path} flags=({flags}) {{",
            "  allow all,",
            f"  /{{usr/,}}bin/{{sh,dash,python3,python3.13{node}}} ix,",
        ))
        if standalone and name in ("all-os-openedr-workspace-client", "all-os-openedr-workspace-desktop"):
            lines.append(STANDALONE_LAUNCH_TRANSITION)
        lines.append("}")
    if standalone:
        # A system unit or the exact packaged launcher can select this profile.
        # Do not attach it to a general-purpose interpreter.
        lines.extend((
            "",
            f"profile {WORKSPACE_STANDALONE} flags=(enforce,attach_disconnected,mediate_deleted) {{",
            "  allow all,",
            "  /** ix,",
            "  deny change_profile,",
            *restrictions,
            "}",
        ))
    return "\n".join(lines)


def parse_workspace_interpreters(profile):
    folders = sorted(set(re.findall(r'^  deny "([^"\n]+)/\*\*" r,$', profile, re.MULTILINE)))
    for node, perl, ruby, zsh, java, fish, php in product((False, True), repeat=7):
        included = {"include_node": node, "include_perl": perl, "include_ruby": ruby,
                    "include_zsh": zsh, "include_java": java, "include_fish": fish, "include_php": php}
        current = render_workspace_interpreters(folders, **included)
        transition = STANDALONE_LAUNCH_TRANSITION + "\n"
        stock_only = "".join(current.rsplit(transition, 2))
        previous_standalone = current.replace(transition, "")
        prior = render_workspace_interpreters(folders, standalone=False, **included)
        # The oldest generated profile lacked mediation for sealed ELF snapshots.
        legacy = prior.replace(",attach_disconnected,mediate_deleted)", ",attach_disconnected)", 1)
        formats = (current, stock_only, previous_standalone, prior, legacy)
        if java and not fish and not php:
            formats += tuple(candidate.replace(f",{DEBIAN_AMD64_LOADER[1:]}", "", 1) for candidate in formats)
        if folders and any(profile in (candidate, candidate.replace(RECOVERY_TRANSITION_DENIAL + "\n", "", 1))
                           for candidate in formats):
            return folders, node, perl, ruby, zsh, java, fish, php
    raise ValueError("Existing workspace AppArmor policy differs from the generated policy")


def active_interpreter_folders(downloads):
    pending = set(downloads.get("pending_uids", ()))
    return {int(uid): folders for uid, folders in downloads.get("folders", {}).items() if int(uid) not in pending}


def workspace_runtime_grants(downloads):
    accounts = active_interpreter_folders(downloads).keys()
    return {runtime for runtime in ("node", "perl", "ruby", "zsh", "java", "fish", "php")
            if not accounts.isdisjoint(downloads.get(f"{runtime}_uids", ()))}


def workspace_profile_labels(*, standalone=True):
    names = (WORKSPACE_STOCK, *(entry[0] for entry in WORKSPACE_LAUNCHERS))
    if standalone:
        names += (WORKSPACE_STANDALONE,)
    return {f"{name} (enforce)" for name in names}


def file_permission_query():
    libapparmor = ctypes.CDLL("libapparmor.so.1", use_errno=True)
    query = libapparmor.aa_query_file_path
    query.argtypes = (ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
    query.restype = ctypes.c_int
    return query


def file_permission_allowed(query, profile, path, permission):
    allowed, audited = ctypes.c_int(-1), ctypes.c_int()
    if query(permission, profile.encode("ascii"), os.fsencode(path),
             ctypes.byref(allowed), ctypes.byref(audited)) != 0:
        raise OSError(ctypes.get_errno(), f"Cannot query loaded AppArmor profile {profile}")
    if allowed.value not in (0, 1):
        raise ValueError("Invalid AppArmor query result")
    return bool(allowed.value)


def kernel_restricts_folder_reads(folders, *, standalone):
    """Query loaded file rules without creating or reading a file in the enrolled folders."""
    if not folders:
        return True
    query = file_permission_query()
    profiles = (WORKSPACE_STOCK, WORKSPACE_STANDALONE) if standalone else (WORKSPACE_STOCK,)
    for profile in profiles:
        for folder in folders:
            if file_permission_allowed(query, profile, folder / ".openedr-policy-probe", AA_MAY_READ):
                return False
    return True


def verify_write_denial(profile, paths):
    with APPARMOR_PROFILES.open(encoding="utf-8", errors="surrogateescape") as profiles:
        if not any(line.rstrip("\n") == f"{profile} (enforce)" for line in profiles):
            raise ValueError(f"AppArmor profile is not loaded in enforce mode: {profile}")
    query = file_permission_query()
    verified = True
    for path in dict.fromkeys(paths):
        write = file_permission_allowed(query, profile, path, AA_MAY_WRITE)
        append = file_permission_allowed(query, profile, path, AA_MAY_APPEND)
        print(f"{path}: write={'allowed' if write else 'denied'} append={'allowed' if append else 'denied'}")
        verified = verified and not (write or append)
    return 0 if verified else 1


def active_workspace_profiles():
    with APPARMOR_PROFILES.open(encoding="utf-8", errors="surrogateescape") as profiles:
        return {line.rstrip("\n") for line in profiles if line.startswith("all-os-openedr-workspace-")}


def user_manager_profile_name(uid):
    return f"all-os-openedr-user-manager-{uid}"


def render_user_manager_profile(uid, executables, protected_trees, *, libraries=()):
    if not executables or not protected_trees:
        raise ValueError("Select approved executables and protected directory trees for the user manager")
    runtime = Path("/usr/lib/x86_64-linux-gnu")
    trusted_file(runtime)
    helpers = (
        "/usr/lib/systemd/systemd",
        "/usr/lib/systemd/systemd-executor",
        "/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator",
        "/usr/lib/systemd/user-generators/systemd-xdg-autostart-generator",
        "/usr/bin/dbus-daemon",
        "/usr/bin/dbus-broker",
        "/usr/bin/dbus-broker-launch",
    )
    programs = {policy_path(str(path)) for path in executables}
    programs.update(policy_path(path) for path in helpers if Path(path).is_file())
    libraries = {policy_path(str(path)) for path in libraries}
    for path in programs | libraries:
        trusted_file(path)
        with path.open("rb") as binary:
            if binary.read(4) != b"\x7fELF" or (path in programs and not os.access(path, os.X_OK)):
                raise ValueError(f"Approved user service code must be a root-controlled ELF file: {path}")
    trees = {policy_path(str(path), directory=True) for path in protected_trees}
    lines = [
        "abi <abi/4.0>,",
        "",
        f"profile {user_manager_profile_name(uid)} flags=(enforce) {{",
        "  capability,",
        "  signal,",
        "  network,",
        "  unix,",
        "  dbus,",
        "  ptrace (read, readby),",
        "  /** rwlk,",
        f'  "{runtime}/**" mr,',
    ]
    lines.extend(f'  "{program}" rix,' for program in sorted(programs))
    lines.extend(f'  "{library}" mr,' for library in sorted(libraries))
    for tree in sorted(trees):
        for suffix in ("/", "/**"):
            lines.append(f'  audit deny "{tree}{suffix}" wkl,')
            lines.append(f'  audit deny "{tree}{suffix}" a,')
    lines.append("}")
    return "\n".join(lines)


def render_user_manager_dropin(uid):
    name = user_manager_profile_name(uid)
    return ("[Service]\n"
            f'ExecStartPre=+/usr/bin/grep -Fxq "{name} (enforce)" /sys/kernel/security/apparmor/profiles\n'
            f"AppArmorProfile={name}\n"
            "NoNewPrivileges=yes")


def scheduler_accounts(names):
    accounts = sorted(set(names))
    if not accounts or any(name == "root" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)
                           for name in accounts):
        raise ValueError("Select named local scheduler accounts beginning with a letter or digit")
    return accounts


def scheduler_paths(executables, libraries, protected_trees):
    if not protected_trees:
        raise ValueError("Select protected directory trees for scheduled jobs")
    trusted_file(SCHEDULER_RUNTIME)
    programs = {policy_path(str(path)) for path in executables}
    libraries = {policy_path(str(path)) for path in libraries}
    for path in programs | libraries:
        trusted_file(path)
        with path.open("rb") as binary:
            if binary.read(4) != b"\x7fELF":
                raise ValueError(f"Approved scheduler code must be a root-controlled ELF file: {path}")
        if path in programs and (not os.access(path, os.X_OK) or path.stat().st_mode & 0o6000
                                 or "security.capability" in os.listxattr(path)):
            raise ValueError(f"Approved scheduler commands must be executable and grant no privileges: {path}")
    trees = {policy_path(str(path), directory=True) for path in protected_trees}
    return programs, libraries, trees


def scheduler_job_rules(programs, libraries, trees, indent):
    yield f'{indent}/** rwlk,'
    yield f'{indent}"{SCHEDULER_RUNTIME}/**" mr,'
    for program in sorted(programs):
        yield f'{indent}"{program}" rix,'
    for library in sorted(libraries):
        yield f'{indent}"{library}" mr,'
    for tree in sorted(trees):
        for suffix in ("/", "/**"):
            yield f'{indent}audit deny "{tree}{suffix}" wkl,'
            yield f'{indent}audit deny "{tree}{suffix}" a,'


def render_cron_profile(names, executables, protected_trees, *, libraries=()):
    paths = scheduler_paths((*executables, "/usr/bin/dash", "/usr/bin/grep"), libraries, protected_trees)
    lines = ["abi <abi/4.0>,", "", f"profile {CRON_PROFILE} flags=(enforce) {{", "  allow all,", "  /** pux,"]
    for name in scheduler_accounts(names):
        lines.extend((f"  hat {name} flags=(enforce) {{", *SCHEDULER_PAM_PERMISSIONS,
                      *scheduler_job_rules(*paths, indent="    "), "  }"))
    lines.append("}")
    return "\n".join(lines)


def render_atd_profile(names, executables, protected_trees, *, libraries=()):
    paths = scheduler_paths(executables, libraries, protected_trees)
    accounts = scheduler_accounts(names)
    shell = policy_path("/usr/bin/dash")
    verifier = policy_path("/usr/bin/grep")
    for path in (shell, verifier):
        trusted_file(path)
    sendmail = Path("/usr/sbin/sendmail")
    mail_rule = ()
    if sendmail.exists():
        mailer = policy_path(str(sendmail))
        trusted_file(mailer)
        if mailer in (shell, verifier) or not os.access(mailer, os.X_OK):
            raise ValueError(f"Select a runnable system mail transport through /usr/sbin/sendmail: {mailer}")
        # Only the daemon's post-job path can hand output to the existing mailer.
        mail_rule = (f'    "{mailer}" PUx,',)
    lines = ["abi <abi/4.0>,", "", f"profile {ATD_PROFILE} flags=(enforce) {{", "  allow all,", "  /** pux,"]
    for name in accounts:
        lines.extend((
            f"  hat {name} flags=(enforce) {{", *SCHEDULER_PAM_PERMISSIONS,
            "    /** rwlk,", f'    "{SCHEDULER_RUNTIME}/**" mr,',
            f'    "{verifier}" rix,', f'    "{shell}" Px -> {ATD_PROFILE}-job-{name},', *mail_rule, "  }",
        ))
    lines.append("}")
    for name in accounts:
        lines.extend(("", f"profile {ATD_PROFILE}-job-{name} flags=(enforce) {{", "  signal (receive),",
                      *scheduler_job_rules(*paths, indent="  "), "}"))
    return "\n".join(lines)


def render_scheduler_pam(profile, names):
    lines = []
    for name in scheduler_accounts(names):
        lines.extend((
            f"session [success=2 auth_err=ignore default=die] pam_succeed_if.so quiet user != {name}",
            "session requisite pam_apparmor.so order=user",
            f"session requisite pam_exec.so type=open_session /usr/bin/grep -Fxq "
            f"[{profile}//{name} (enforce)] /proc/self/attr/apparmor/current",
        ))
    return "\n".join(lines)


def render_scheduler_dropin(profile):
    return f"[Unit]\nAfter=apparmor.service\n\n[Service]\nAppArmorProfile=-{profile}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, type=profile_name)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--allow-executable", action="append", type=policy_path)
    mode.add_argument("--verify-write-denial", action="append", type=policy_path, metavar="FILE",
                      help="verify that the loaded profile denies writes and appends to this file")
    for option in ("--allow-library", "--read-file", "--write-file"):
        parser.add_argument(option, action="append", default=[], type=policy_path)
    directory_path = partial(policy_path, directory=True)
    parser.add_argument("--protect-tree", action="append", default=[], type=directory_path,
                        help="allow reading a directory tree and audit denied writes and hard links")
    parser.add_argument("--write-directory", action="append", default=[], type=directory_path,
                        help="allow writes to files directly in an approved output directory")
    options = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("AppArmor requires Linux")
    if options.verify_write_denial and any((options.allow_library, options.read_file, options.write_file,
                                            options.protect_tree, options.write_directory)):
        parser.error("--verify-write-denial cannot be combined with profile generation options")
    try:
        if options.verify_write_denial:
            return verify_write_denial(options.name, options.verify_write_denial)
        print(render_profile(
            options.name, options.allow_executable, options.allow_library,
            options.read_file, options.write_file, options.protect_tree, options.write_directory,
        ))
    except (AttributeError, OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
