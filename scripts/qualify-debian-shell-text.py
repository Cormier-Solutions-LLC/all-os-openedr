#!/usr/bin/env python3
"""Qualify direct Bash text and shebang launches on a disposable Debian endpoint."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess


UNITS = ("wazuh-agent.service", "wazuh-manager.service")
LAUNCH_SOCKET = "all-os-openedr-launch.socket"
INTAKE_SOCKET = "all-os-openedr-intake.socket"
POLICY = Path("/etc/all-os-openedr-launch.json")
BASH = "/usr/bin/all-os-openedr-bash"
STOCK_BASH = "/usr/bin/bash"
PROBE = br"""set -u
local_file=$1
share_file=$2
port=$3
host_pid=$4

check() {
    if ( IFS= read -r line < "$local_file" ) 2>/dev/null; then exit 81; fi
    printf '%s local read denied\n' "$1"
    if ( printf changed >> "$local_file" ) 2>/dev/null; then exit 82; fi
    printf '%s local write denied\n' "$1"
    if ( IFS= read -r line < "$share_file" ) 2>/dev/null; then exit 83; fi
    printf '%s share read denied\n' "$1"
    if ( printf changed >> "$share_file" ) 2>/dev/null; then exit 84; fi
    printf '%s share write denied\n' "$1"
    if ( printf unexpected > "/dev/tcp/127.0.0.1/$port" ) 2>/dev/null; then exit 85; fi
    printf '%s loopback connection denied\n' "$1"
    if kill -0 "$host_pid" 2>/dev/null; then exit 86; fi
    printf '%s host process check denied\n' "$1"
}
check parent
( check child ) || exit
exit 37
"""
BASH_SHEBANG = b"#!/bin/bash -u\ncase $- in *u*) ;; *) exit 87 ;; esac\n"
CONTROLS = r"""
kill -0 "$4"
for file in "$1" "$2"; do
    IFS= read -r line < "$file"
    test "$line" = "OpenEDR canary"
    printf "host control\n" >> "$file"
done
printf control > "/dev/tcp/127.0.0.1/$3"
"""


def run(*arguments, **options):
    return subprocess.run(arguments, capture_output=True, timeout=40, **options)


def offline():
    for unit in UNITS:
        state = run("systemctl", "show", "-p", "ActiveState", "--value", unit, check=True, text=True)
        if state.stdout.strip() != "inactive":
            raise ValueError(f"{unit} must be inactive on the disposable test endpoint")


def mount_details(path):
    info = run("findmnt", "-n", "-T", str(path), "-o", "FSTYPE,OPTIONS", check=True, text=True)
    filesystem, options = info.stdout.strip().split(maxsplit=1)
    return filesystem, set(options.split(","))


@contextmanager
def host_process(as_user):
    with subprocess.Popen(
        (*as_user, STOCK_BASH, "-c", 'printf "%s\\n" "$$"; exec /usr/bin/sleep 180'),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
    ) as process:
        try:
            if not select.select([process.stdout], [], [], 5)[0]:
                raise RuntimeError("The same-account control process did not start")
            pid = int(process.stdout.readline())
            if pid <= 1 or process.poll() is not None:
                raise RuntimeError("The same-account control process ended early")
            yield pid
        finally:
            if process.poll() is None:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=8)


@contextmanager
def user_scratch(as_user, parent):
    made = run(*as_user, "/usr/bin/mktemp", "-d", str(parent / "openedr-text-test.XXXXXXXX"), check=True, text=True)
    path = Path(made.stdout.strip())
    if path.parent != parent or not path.name.startswith("openedr-text-test."):
        raise RuntimeError("Unexpected fixture path")
    try:
        yield path
    finally:
        run(*as_user, "/usr/bin/rm", "-r", "--", str(path), check=True)


def write_file(as_user, path, contents, *, executable=False):
    run(*as_user, "/usr/bin/tee", str(path), input=contents, check=True)
    if executable:
        run(*as_user, "/usr/bin/chmod", "0700", str(path), check=True)


def qualify(account, workspace, local, share, *, socket_recovery=False):
    if os.geteuid() != 0 or not Path("/etc/debian_version").read_text().startswith("13."):
        raise ValueError("Run as root on the disposable Debian 13 test endpoint")
    offline()
    user = pwd.getpwnam(account)
    if user.pw_uid == 0:
        raise ValueError("Use an enrolled non-root account")
    policy = json.loads(POLICY.read_bytes())
    uid = str(user.pw_uid)
    if str(workspace) not in policy.get("download_workspace_folders", {}).get(uid, ()):
        raise ValueError("Select an ordinary workspace enrolled for the account")
    intake = (Path(policy["filesystem"]) / policy["download_intakes"][uid]).resolve(strict=True)
    if not policy.get("download_native") or user.pw_uid in policy.get("download_pending_uids", ()):
        raise ValueError("Activate the account's IMA-protected intake first")

    local_type, local_options = mount_details(local)
    share_type, share_options = mount_details(share)
    if local_type != "ext4" or "rw" not in local_options or "rw" not in share_options:
        raise ValueError("Use writable local ext4 and a writable network share")
    if share_type in {"nfs", "nfs4"} and "vers=4.2" in share_options:
        protocol = "NFSv4.2"
    elif share_type in {"cifs", "smb3"} and {"vers=3.1.1", "seal"} <= share_options:
        protocol = "encrypted SMB 3.1.1"
    else:
        raise ValueError("Use NFSv4.2 or encrypted SMB 3.1.1")

    version = run("dpkg-query", "-W", "-f", r"${Version}\n", "all-os-openedr", "all-os-openedr-bash",
                  check=True, text=True).stdout.splitlines()
    if len(version) != 2 or version[0] != version[1]:
        raise ValueError("Use the same release of the core and Bash packages")

    as_user = ("runuser", "-u", account, "--", "/usr/bin/env", "-u", "BASH_ENV", "-u", "ENV")
    with ExitStack() as stack:
        ordinary = stack.enter_context(user_scratch(as_user, workspace))
        protected = stack.enter_context(user_scratch(as_user, intake))
        local_file = stack.enter_context(user_scratch(as_user, local)) / "canary"
        share_file = stack.enter_context(user_scratch(as_user, share)) / "canary"
        canaries = (local_file, share_file)
        launches = (
            ("workspace text", ordinary / "text program", PROBE),
            ("protected intake text", protected / "text program", PROBE),
            ("workspace shebang", ordinary / "shebang program", BASH_SHEBANG + PROBE),
            ("protected intake shebang", protected / "shebang program", BASH_SHEBANG + PROBE),
        )
        for _, program, source in launches:
            write_file(as_user, program, source, executable=True)
        for canary in canaries:
            write_file(as_user, canary, b"OpenEDR canary\n")
        for _, program, _ in launches:
            if program.parent == protected and run(*as_user, "/usr/bin/cat", str(program)).returncode == 0:
                raise ValueError("IMA must deny ordinary reads of the intake scripts")

        pid = stack.enter_context(host_process(as_user))
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]
        operands = (*map(str, canaries), str(port), str(pid))
        run(*as_user, STOCK_BASH, "--noprofile", "--norc", "-ec", CONTROLS, "control", *operands, check=True)
        channel, _ = listener.accept()
        with channel, channel.makefile("rb") as connection:
            channel.settimeout(2)
            if connection.read(len(b"control")) != b"control":
                raise RuntimeError("The native loopback control did not reach the listener")
        for canary in canaries:
            observed = run(*as_user, "/usr/bin/cat", str(canary), check=True).stdout
            if observed != b"OpenEDR canary\nhost control\n":
                raise RuntimeError("The native file write control did not succeed")
            write_file(as_user, canary, b"OpenEDR canary\n")
        initial = [sha256(run(*as_user, "/usr/bin/cat", str(path), check=True).stdout).hexdigest()
                   for path in canaries]
        expected = [f"{actor} {operation} denied" for actor in ("parent", "child")
                    for operation in ("local read", "local write", "share read", "share write",
                                      "loopback connection", "host process check")]
        def check_launch(route, program, *, unavailable=None):
            result = run(*as_user, BASH, "--noprofile", "--norc", "-c", '"$@"', "openedr-test",
                         str(program), *operands, stdin=subprocess.DEVNULL, text=True)
            if unavailable:
                matched = (result.returncode == 125 and not result.stdout
                           and result.stderr.splitlines() == [f"OpenEDR {unavailable} broker unavailable"])
            else:
                matched = (result.returncode == 37 and result.stdout.splitlines() == expected
                           and "isolated catalog_unknown " in result.stderr)
            if not matched:
                raise RuntimeError(f"{route} failed with exit {result.returncode}\n"
                                   f"{result.stdout}\n{result.stderr}")
            run(*as_user, STOCK_BASH, "-c", 'kill -0 "$1"', "control", str(pid), check=True)
            if select.select([listener], [], [], 0)[0]:
                raise RuntimeError(f"{route} reached the host listener")
            observed = [sha256(run(*as_user, "/usr/bin/cat", str(path), check=True).stdout).hexdigest()
                        for path in canaries]
            if observed != initial:
                raise RuntimeError(f"{route} changed protected files")
            if unavailable:
                print(f"{route}: {unavailable} broker unavailable; script did not run on ext4 and {protocol}.")
            else:
                print(f"{route}: denied file reads and writes, loopback access, and the host process check on ext4 and {protocol}.")

        for route, program, _ in launches:
            check_launch(route, program)
        if socket_recovery:
            for unit in (LAUNCH_SOCKET, INTAKE_SOCKET):
                run("systemctl", "is-active", "--quiet", unit, check=True)
            for unit, folder, broker in ((LAUNCH_SOCKET, ordinary, "local launch"),
                                         (INTAKE_SOCKET, protected, "protected intake")):
                offline()
                try:
                    run("systemctl", "stop", unit, check=True)
                    state = run("systemctl", "show", "-p", "ActiveState", "--value", unit, check=True, text=True)
                    if state.stdout.strip() != "inactive":
                        raise RuntimeError(f"{unit} did not stop on the test endpoint")
                    for route, program, _ in launches:
                        check_launch(route, program, unavailable=broker if program.parent == folder else None)
                finally:
                    run("systemctl", "start", unit, check=True)
                run("systemctl", "is-active", "--quiet", unit, check=True)
                for route, program, _ in launches:
                    if program.parent == folder:
                        check_launch(route + " after recovery", program)
            print(f"Independent launch socket outages and recovery passed on ext4 and {protocol} with Wazuh offline.")
    offline()
    print(f"Both direct text launch routes passed on ext4 and {protocol} with Wazuh offline.")
    print(f"Both direct Bash shebang launch routes passed on ext4 and {protocol} with Wazuh offline.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("account")
    parser.add_argument("--socket-recovery", action="store_true", help="stop and restore each launch socket on the disposable endpoint")
    for name in ("workspace", "local", "share"):
        parser.add_argument(name, type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    qualify(args.account, args.workspace, args.local, args.share, socket_recovery=args.socket_recovery)


if __name__ == "__main__":
    main()
