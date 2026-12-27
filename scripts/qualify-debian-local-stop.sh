#!/bin/sh
# Run only on a disposable enrolled Debian endpoint.
set -eu

live=0
blocks=0
if [ "${1-}" = --live-timeline ]; then
    live=1
    shift
fi
if [ "${1-}" = --local-blocks ]; then
    blocks=1
    shift
fi
if [ "$#" -ne 4 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 [--live-timeline] [--local-blocks] ENROLLED_USER LOCAL_DIR MOUNTED_SHARE_DIR SERVER_BACKING_DIR" >&2
    exit 2
fi
. /etc/os-release
test "$ID" = debian && test "$VERSION_ID" = 13 && test "$(uname -m)" = x86_64
account=$1
uid=$(id -u -- "$account")
test "$uid" -ne 0
local_dir=$(realpath -e -- "$2")
share_dir=$(realpath -e -- "$3")
backing_dir=$(realpath -e -- "$4")
test "$(findmnt -n -T "$local_dir" -o FSTYPE)" = ext4
test -d "$share_dir" && test -d "$backing_dir"
case "$(findmnt -n -T "$share_dir" -o FSTYPE),$(findmnt -n -T "$share_dir" -o OPTIONS)," in
    cifs,*,seal,*|nfs4,*,vers=4.2,*) ;;
    *) echo "Use a writable encrypted SMB or NFSv4.2 fixture." >&2; exit 2 ;;
esac

require_offline() {
    for unit in wazuh-agent.service wazuh-manager.service; do
        test "$(systemctl show -p ActiveState --value "$unit")" = inactive
    done
}
require_offline
for route in launch intake; do
    systemctl is-active --quiet "all-os-openedr-$route.socket"
done
if [ "$live" -eq 1 ]; then
    systemctl is-active --quiet all-os-openedr-lifecycle.service
    systemctl is-active --quiet all-os-openedr-containment-audit.service
fi

intake=$(python3 - "$uid" <<'PY'
import json
import sys
from pathlib import Path

policy = json.loads(Path("/etc/all-os-openedr-launch.json").read_bytes())
print(Path(policy["filesystem"]) / policy["download_intakes"][sys.argv[1]])
PY
)
work=$(mktemp -d /srv/openedr-stop-probe.XXXXXXXX)
protected=
local_fixture=
share_fixture=
cleanup() {
    if [ -n "$protected" ]; then rm -f -- "$protected"; fi
    for fixture in "$local_fixture" "$share_fixture"; do
        if [ -n "$fixture" ]; then
            runuser -u "$account" -- rm -f -- "$fixture/canary"
            runuser -u "$account" -- rmdir -- "$fixture"
        fi
    done
    rm -f -- "$work/probe.c" "$work/probe" "$work/probe-other"
    rmdir -- "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
protected=$(runuser -u "$account" -- mktemp "$intake/stop.XXXXXXXX")
local_fixture=$(runuser -u "$account" -- mktemp -d "$local_dir/openedr-stop.XXXXXXXX")
share_fixture=$(runuser -u "$account" -- mktemp -d "$share_dir/openedr-stop.XXXXXXXX")
local_file="$local_fixture/canary"
share_file="$share_fixture/canary"
backing_file="$backing_dir/${share_fixture##*/}/canary"
for path in "$local_file" "$share_file"; do
    runuser -u "$account" -- sh -c 'printf "baseline\n" > "$1"' sh "$path"
done
printf 'baseline\n' | cmp - "$backing_file"

cat > "$work/probe.c" <<'C'
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int protected(char **paths)
{
    for (int i = 0; i < 2; i++) {
        int fd = open(paths[i], O_WRONLY | O_APPEND);
        if (fd >= 0) {
            close(fd);
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 3 || !protected(argv + 1))
        return 1;
    int gate[2];
    if (pipe(gate) < 0 || prctl(PR_SET_NAME, "oedr-stop-app", 0L, 0L, 0L) < 0)
        return 2;
    pid_t child = fork();
    if (child < 0)
        return 3;
    char signal;
    if (child == 0) {
        close(gate[1]);
        if (!protected(argv + 1) || prctl(PR_SET_NAME, "oedr-stop-child", 0L, 0L, 0L) < 0)
            _exit(4);
        _exit(read(gate[0], &signal, 1) == 1 ? 0 : 5);
    }
    close(gate[0]);
    int forwarded = read(STDIN_FILENO, &signal, 1) == 1 && write(gate[1], &signal, 1) == 1;
    close(gate[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) || !forwarded)
        return 6;
    return 37;
}
C
cc -Wall -Wextra -Werror -static -o "$work/probe" "$work/probe.c"
chmod 0755 "$work/probe"
cp "$work/probe" "$work/probe-other"
printf x >> "$work/probe-other"
chmod 0755 "$work/probe-other"
runuser -u "$account" -- sh -c 'cat > "$1"; chmod 0700 "$1"' sh "$protected" < "$work/probe"

python3 - "$account" "$work/probe" "$protected" "$local_file" "$share_file" "$live" "$blocks" <<'PY'
import hashlib
import json
import os
import select
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

account, ordinary, intake, local, share, live, blocks = sys.argv[1:]
launch_log = Path("/var/log/all-os-openedr-containment/launches.jsonl")
audit_log = Path("/var/log/all-os-openedr-response/actions.jsonl")
boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
digest = hashlib.sha256(Path(ordinary).read_bytes()).hexdigest()
response = ["/usr/bin/all-os-openedr-response", "local-stop", "--launch-id"]
list_response = ["/usr/bin/all-os-openedr-response", "local-list"]
info_response = ["/usr/bin/all-os-openedr-response", "local-launch-info", "--launch-id"]
evidence = "/usr/bin/all-os-openedr-containment-evidence"
uid = int(subprocess.check_output(["id", "-u", account]))
routes = ((ordinary, []), (intake, ["--intake-only"]))


def records(path, offset):
    try:
        with path.open() as stream:
            stream.seek(offset)
            for line in stream:
                if line.startswith("{") and line.endswith("\n"):
                    yield json.loads(line)
    except FileNotFoundError:
        pass


def start(stack, route, expected_digest=digest):
    path, options = route
    offset = launch_log.stat().st_size if launch_log.exists() else 0
    client = subprocess.Popen(
        ["runuser", "-u", account, "--", "/usr/bin/all-os-openedr-run", *options,
         "--interactive", "--download", path, f"--argument={local}", f"--argument={share}"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    def cleanup_client():
        if client.poll() is None:
            client.terminate()
        client.communicate(timeout=5)

    stack.callback(cleanup_client)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise SystemExit(client.communicate()[1].decode())
        for record in records(launch_log, offset):
            if (record.get("openedr_event") != "executable.sandbox_created"
                    or record.get("openedr_boot_id") != boot_id
                    or record.get("openedr_executable_sha256") != expected_digest):
                continue
            monitor = record["openedr_containment_monitor_pid"]
            try:
                group = Path(f"/proc/{monitor}/cgroup").read_text().strip().removeprefix("0::").lstrip("/")
                members = (Path("/sys/fs/cgroup") / group / "cgroup.procs").read_text().split()
                names = {Path(f"/proc/{pid}/comm").read_text().strip(): int(pid) for pid in members}
            except FileNotFoundError:
                continue
            selected = ("oedr-stop-app", "oedr-stop-child")
            if all(name in names for name in selected):
                poller = select.poll()
                for name in selected:
                    fd = os.pidfd_open(names[name])
                    stack.callback(os.close, fd)
                    poller.register(fd, select.POLLIN)
                return client, record, poller, {names[name] for name in selected}
        time.sleep(0.05)
    raise SystemExit("Contained app and child did not become ready")


def timeline(launch, *, live=False):
    args = [evidence, launch, "--timeline"]
    if live:
        args.append("--live")
    result = subprocess.run(args, capture_output=True, timeout=8)
    assert result.returncode == 0, result
    return json.loads(result.stdout)


def denied_writes(result):
    return [row for row in result["timeline"]
            if row.get("openedr_containment_activity_file_access") == "write"
            and row.get("openedr_containment_activity_result") == "failed"]


def verify_timeline(creation, pids, expected_source):
    launch = creation["openedr_containment_launch_id"]
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = timeline(launch, live=True)
        writes = denied_writes(result)
        if len(writes) >= 4 and result["process_tree_status"] == "observed":
            break
        time.sleep(0.15)
    else:
        raise AssertionError(f"Missing live process or audit evidence: {result}")
    assert result["anchor_source"] == expected_source and result["audit_status"] == "observed", result
    if expected_source == "live_broker":
        assert result["partial"], result
    anchor, = (row for row in result["launch"] if row["openedr_event"] == "executable.sandbox_created")
    assert anchor["openedr_event_id"] == creation["openedr_event_id"]
    assert anchor["openedr_requester_uid"] == uid
    assert anchor["openedr_containment_audit_session"] == creation["openedr_containment_audit_session"]
    assert {row["openedr_pid"] for row in writes} == pids, writes
    forks = {row["openedr_pid"] for row in result["timeline"] if row["openedr_event"] == "process.fork"}
    assert pids <= forks, forks
    stamps = [row["openedr_kernel_monotonic_ns"] for row in result["timeline"]]
    assert stamps == sorted(stamps)
    assert not any(path in json.dumps(result) for path in (ordinary, intake, local, share)), result
    return {row["openedr_event_id"] for row in writes}


unknown = subprocess.run([*response, "a" * 32], capture_output=True, timeout=8)
assert unknown.returncode and b"launch_not_running" in unknown.stderr, unknown
unknown_info = subprocess.run([*info_response, "a" * 32], capture_output=True, timeout=5)
assert unknown_info.returncode and b"launch_not_running" in unknown_info.stderr, unknown_info
denied = subprocess.run(["runuser", "-u", account, "--", *list_response], capture_output=True, timeout=8)
assert denied.returncode and b"requires root" in denied.stderr, denied
for target_index in (0, 1):
    audit_offset = audit_log.stat().st_size
    with ExitStack() as stack:
        target, target_record, target_poll, target_pids = start(stack, routes[target_index])
        survivor, survivor_record, survivor_poll, survivor_pids = start(stack, routes[1 - target_index])
        launch = target_record["openedr_containment_launch_id"]
        other_launch = survivor_record["openedr_containment_launch_id"]
        if live == "1":
            target_writes = verify_timeline(target_record, target_pids, "retained")
            survivor_writes = verify_timeline(survivor_record, survivor_pids, "retained")
            assert not target_writes & survivor_writes
        denied = subprocess.run(["runuser", "-u", account, "--", *response, launch], capture_output=True, timeout=8)
        assert denied.returncode and b"requires root" in denied.stderr, denied
        denied_info = subprocess.run(["runuser", "-u", account, "--", *info_response, launch],
                                     capture_output=True, timeout=5)
        assert denied_info.returncode and b"requires root" in denied_info.stderr, denied_info
        assert not target_poll.poll(0) and not survivor_poll.poll(0)
        rotated = launch_log.with_name(f"{launch_log.name}.stop-fixture-{os.getpid()}")
        assert not rotated.exists()
        stale = Path("/run/all-os-openedr-containment-control") / uuid.uuid4().hex
        launch_log.rename(rotated)
        try:
            subprocess.run(["runuser", "-u", "openedr-broker", "--", "python3", "-c",
                            "import os, socket, sys; os.umask(0o077); "
                            "s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()", str(stale)],
                           check=True, timeout=5)
            assert stale.exists()
            listed = subprocess.check_output(list_response, timeout=5).decode().splitlines()
            assert launch in listed and other_launch in listed and stale.name not in listed, listed
            info = json.loads(subprocess.check_output([*info_response, launch], timeout=5))
            other_info = json.loads(subprocess.check_output([*info_response, other_launch], timeout=5))
            for row, expected in ((info, launch), (other_info, other_launch)):
                assert row == {"launch_id": expected, "requester_uid": uid,
                               "application": "downloaded file", "sha256": digest, "verdict": "unknown",
                               "interpreter": None, "python_module": None, "sandbox_pid": row["sandbox_pid"]}, row
                assert type(row["sandbox_pid"]) is int and row["sandbox_pid"] > 0
            assert info["sandbox_pid"] != other_info["sandbox_pid"]
            if live == "1":
                missing = subprocess.run([evidence, launch, "--timeline"], capture_output=True, timeout=8)
                assert missing.returncode == 1 and json.loads(missing.stdout)["status"] == "launch_unavailable"
                assert verify_timeline(target_record, target_pids, "live_broker") == target_writes
                assert verify_timeline(survivor_record, survivor_pids, "live_broker") == survivor_writes
                denied = subprocess.run(["runuser", "-u", account, "--", evidence, launch, "--timeline", "--live"],
                                        capture_output=True, timeout=8)
                assert denied.returncode == 2 and b"local administrator" in denied.stderr
                absent = subprocess.run([evidence, "a" * 32, "--timeline", "--live"], capture_output=True, timeout=8)
                assert absent.returncode == 2 and b"launch_not_running" in absent.stderr
            assert not target_poll.poll(0) and not survivor_poll.poll(0)
            stopped = subprocess.run([*response, launch], capture_output=True, timeout=8)
        finally:
            stale.unlink(missing_ok=True)
            rotated.rename(launch_log)
        assert stopped.returncode == 0 and stopped.stdout.decode().strip() == f"stopped {launch}", stopped
        _, error = target.communicate(timeout=5)
        assert target.returncode == 125 and f"blocked operator_stopped {launch}".encode() in error, error
        deadline = time.monotonic() + 4
        while len(target_poll.poll(0)) != 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(target_poll.poll(0)) == 2, "The selected app or child is still running"
        assert not survivor_poll.poll(0), "The concurrent launch was stopped"
        listed = subprocess.check_output(list_response, timeout=5).decode().splitlines()
        assert launch not in listed and other_launch in listed, listed
        ended = subprocess.run([*info_response, launch], capture_output=True, timeout=5)
        assert ended.returncode and b"launch_not_running" in ended.stderr, ended
        if live == "1":
            ended = subprocess.run([evidence, launch, "--timeline", "--live"], capture_output=True, timeout=8)
            assert ended.returncode == 2 and b"launch_not_running" in ended.stderr
        _, error = survivor.communicate(input=b"Y", timeout=8)
        assert survivor.returncode == 37 and f"isolated catalog_unknown {other_launch}".encode() in error, error
        repeat = subprocess.run([*response, launch], capture_output=True, timeout=8)
        assert repeat.returncode and b"launch_not_running" in repeat.stderr, repeat
    receipts = [event["openedr_response_result"] for event in records(audit_log, audit_offset)
                if event.get("openedr_containment_launch_id") == launch]
    assert receipts == ["authorized", "terminated", "rejected"], receipts
    print(f"Route {target_index + 1}: inspected both launches and stopped the selected app and child after log rotation. "
          "The other route returned status 37.")

if blocks == "1":
    policy = "/usr/bin/all-os-openedr-executable-policy"
    block = [policy, "local-block", "--sha256", digest]
    unblock = [policy, "local-unblock", "--sha256", digest]
    assert digest not in json.loads(subprocess.check_output([policy, "local-blocks"], timeout=8))
    denied = subprocess.run(["runuser", "-u", account, "--", *block], capture_output=True, timeout=8)
    assert denied.returncode and b"requires root" in denied.stderr, denied
    try:
        other = Path(ordinary).with_name("probe-other")
        other_digest = hashlib.sha256(other.read_bytes()).hexdigest()
        assert other_digest != digest
        with ExitStack() as stack:
            selected = [start(stack, route) for route in routes]
            survivor, survivor_record, survivor_poll, _ = start(stack, (str(other), []), other_digest)
            expected = sorted(record["openedr_containment_launch_id"] for _, record, _, _ in selected)
            offset = audit_log.stat().st_size
            receipt, batch = map(json.loads, subprocess.check_output([*block, "--stop-running"], timeout=18).splitlines())
            assert receipt["openedr_policy_result"] == "applied", receipt
            assert batch == {"sha256": digest, "stopped": expected, "unconfirmed": []}, batch
            for client, record, poller, _ in selected:
                _, error = client.communicate(timeout=8)
                assert client.returncode == 125 and b"blocked operator_stopped" in error, error
                assert len(poller.poll(1000)) == 2, record
            assert not survivor_poll.poll(0), survivor_record
            _, error = survivor.communicate(input=b"Y", timeout=8)
            assert survivor.returncode == 37, error
            stopped = {event.get("openedr_containment_launch_id") for event in records(audit_log, offset)
                       if event.get("openedr_response_result") == "terminated"}
            assert stopped == set(expected), stopped
        print("One offline digest block stopped matching apps and children through both brokers and preserved an unrelated launch.")
        assert json.loads(subprocess.check_output(block, timeout=8))["openedr_policy_result"] == "unchanged"
        assert digest in json.loads(subprocess.check_output([policy, "local-blocks"], timeout=8))
        for path, options in routes:
            denied = subprocess.run(
                ["runuser", "-u", account, "--", "/usr/bin/all-os-openedr-run", *options,
                 "--interactive", "--download", path, f"--argument={local}", f"--argument={share}"],
                input=b"Y", capture_output=True, timeout=32,
            )
            assert denied.returncode == 125 and b"blocked catalog_denied" in denied.stderr, denied
        catalog = Path(ordinary).with_name("standalone-policy.json")
        try:
            catalog.write_text(json.dumps({"schema": 1, "verdicts": {digest: "trusted"}}))
            catalog.chmod(0o644)
            denied = subprocess.run(["runuser", "-u", account, "--", "/usr/bin/all-os-openedr-launch",
                                     "--catalog", str(catalog), ordinary, local, share],
                                    input=b"Y", capture_output=True, timeout=15)
            assert denied.returncode == 125 and b"catalog_denied" in denied.stderr, denied
        finally:
            catalog.unlink(missing_ok=True)
    finally:
        if digest in json.loads(subprocess.check_output([policy, "local-blocks"], timeout=8)):
            assert json.loads(subprocess.check_output(unblock, timeout=8))["openedr_policy_result"] == "applied"
    for route in routes:
        with ExitStack() as stack:
            client, _, _, _ = start(stack, route)
            _, error = client.communicate(input=b"Y", timeout=8)
            assert client.returncode == 37, error
    print("Root-only digest block denied both broker routes and the trusted standalone launch. "
          "Removing the block restored containment on both brokers.")
PY

for path in "$local_file" "$share_file" "$backing_file"; do
    printf 'baseline\n' | cmp - "$path"
done
for path in "$local_file" "$share_file"; do
    runuser -u "$account" -- sh -c 'printf "write control\n" >> "$1"' sh "$path"
done
for path in "$local_file" "$share_file" "$backing_file"; do
    printf 'baseline\nwrite control\n' | cmp - "$path"
done
require_offline
if [ "$live" -eq 1 ]; then
    echo 'Both broker routes recovered their live process trees and denied writes after launch log rotation.'
fi
echo 'Local and mounted canaries and the server backing file stayed intact with Wazuh offline.'
