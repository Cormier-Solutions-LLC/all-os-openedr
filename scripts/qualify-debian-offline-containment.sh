#!/bin/sh
# Exercise the installed launcher on a disposable Debian 13 endpoint.
set -eu

if { [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; } || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 TEST_USER LOCAL_DIRECTORY MOUNTED_SHARE_DIRECTORY [SERVER_BACKING_DIRECTORY]" >&2
    exit 2
fi
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ] || [ "$(uname -m)" != x86_64 ]; then
    echo "Use a disposable Debian 13 amd64 endpoint" >&2
    exit 2
fi
account=$1
local_dir=$(realpath -e -- "$2")
share_dir=$(realpath -e -- "$3")
test "$(id -u -- "$account")" -ne 0
test -d "$local_dir"
test -d "$share_dir"
case "$(findmnt -n -T "$local_dir" -o FSTYPE)" in
    ext4|xfs|btrfs) ;;
    *) echo "Use a disposable local filesystem for LOCAL_DIRECTORY" >&2; exit 2 ;;
esac
case "$(findmnt -n -T "$share_dir" -o FSTYPE)" in
    cifs|smb3) ;;
    nfs|nfs4)
        case ",$(findmnt -n -T "$share_dir" -o OPTIONS)," in
            *,vers=4.2,*) ;;
            *) echo "Use an NFS mount negotiated with NFSv4.2" >&2; exit 2 ;;
        esac ;;
    *) echo "MOUNTED_SHARE_DIRECTORY must be on an SMB or NFSv4.2 mount" >&2; exit 2 ;;
esac
backing_dir=
if [ "$#" -eq 4 ]; then
    backing_dir=$(realpath -e -- "$4")
    case "$(findmnt -n -T "$backing_dir" -o FSTYPE)" in
        ext4|xfs|btrfs) test -d "$backing_dir" ;;
        *) echo "SERVER_BACKING_DIRECTORY must be the server's local backing directory" >&2; exit 2 ;;
    esac
fi
require_offline() {
    for unit in wazuh-agent.service wazuh-manager.service; do
        state=$(systemctl show --property=ActiveState --value "$unit" 2>/dev/null || true)
        case "$state" in
            inactive|failed) ;;
            *) echo "Expected $unit to be offline, observed ${state:-unavailable}" >&2; exit 2 ;;
        esac
    done
}
require_offline
test -x /usr/bin/all-os-openedr-launch
profiles=/sys/kernel/security/apparmor/profiles
launcher_profile=
if grep -q '^all-os-openedr-workspace-stock ' "$profiles" 2>/dev/null; then
    launcher_profile=all-os-openedr-workspace-standalone
    if ! grep -Fqx "$launcher_profile (enforce)" "$profiles"; then
        echo "Refresh the generated OpenEDR workspace AppArmor policy before testing the standalone service." >&2
        exit 2
    fi
fi

work=$(mktemp -d /srv/openedr-offline.XXXXXXXX)
peer_unit=
local_fixture=
share_fixture=
backing_fixture=
cleanup() {
    result=$?
    if [ -n "$peer_unit" ]; then
        systemctl stop "$peer_unit" || true
    fi
    if [ "$result" -ne 0 ]; then
        for log in "$work/unknown.log" "$work/timeout.log" "$work/denied.log" "$work/unavailable.log" "$work/backend.log" "$work/approved.log"; do
            if [ -s "$log" ]; then cat "$log" >&2; fi
        done
    fi
    for fixture in "$local_fixture" "$share_fixture"; do
        if [ -n "$fixture" ]; then
            runuser -u "$account" -- rm -f -- "$fixture/canary" "$fixture/mutation" "$fixture/mutation.renamed" "$fixture/mutation.created"
            runuser -u "$account" -- rm -f -- "$fixture/mutation.saved" "$fixture/mutation.staged"
            runuser -u "$account" -- rm -f -- "$fixture/mutation.mapped"
            runuser -u "$account" -- rmdir -- "$fixture"
        fi
    done
    rm -f -- "$work/canary.c" "$work/canary" "$work/observe-timeout.py" "$work/baseline" "$work/expected" "$work/mapped" \
        "$work/unknown.json" "$work/denied.json" "$work/approved.json" \
        "$work/unknown.log" "$work/timeout.log" "$work/denied.log" "$work/approved.log" "$work/unavailable.log" "$work/backend.log"
    rmdir -- "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
local_fixture=$(runuser -u "$account" -- mktemp -d -- "$local_dir/openedr-offline.XXXXXXXX")
share_fixture=$(runuser -u "$account" -- mktemp -d -- "$share_dir/openedr-offline.XXXXXXXX")
if [ -n "$backing_dir" ]; then
    backing_fixture="$backing_dir/${share_fixture##*/}"
fi
local_file="$local_fixture/canary"
share_file="$share_fixture/canary"
local_mutation="$local_fixture/mutation"
share_mutation="$share_fixture/mutation"
printf 'original\n' > "$work/baseline"
printf 'original\napproved\n' > "$work/expected"
printf 'Original\n' > "$work/mapped"
chmod 0644 "$work/baseline" "$work/expected" "$work/mapped"
for target in "$local_file" "$share_file" "$local_mutation" "$share_mutation"; do
    runuser -u "$account" -- sh -c 'cat > "$1"' sh "$target" < "$work/baseline"
done
for target in "$local_mutation" "$share_mutation"; do
    runuser -u "$account" -- sh -c 'cat > "$1"' sh "$target.mapped" < "$work/baseline"
    runuser -u "$account" -- sh -c 'cat > "$1"' sh "$target.saved" < "$work/baseline"
    runuser -u "$account" -- sh -c 'cat > "$1"' sh "$target.staged" < "$work/expected"
done
unit="openedr-offline-peer-${work##*.}.service"
systemd-run --quiet --collect --unit="$unit" --uid="$account" \
    --property=RuntimeMaxSec=120s --service-type=exec /usr/bin/sleep 120
peer_unit=$unit
peer_pid=$(systemctl show --property=MainPID --value "$peer_unit")
# The only processes in the sandbox PID namespace are the sandbox init,
# the canary and its child. Use a host PID outside that range.
test "$peer_pid" -gt 64

cat > "$work/canary.c" <<'C'
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int rejected(int result)
{
    return result == -1 && (errno == ENOENT || errno == EACCES || errno == EPERM || errno == EROFS);
}

static int append(const char *path)
{
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0)
        return rejected(fd) ? 0 : -1;
    int wrote = write(fd, "approved\n", 9) == 9 && fsync(fd) == 0;
    close(fd);
    return wrote ? 1 : -1;
}

static int check_creation(const char *path, int approved)
{
    char created[PATH_MAX];
    int length = snprintf(created, sizeof(created), "%s.created", path);
    if (length < 0 || (size_t)length >= sizeof(created))
        return 0;

    int fd = open(created, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return !approved && rejected(fd);
    int written = approved && write(fd, "original\n", 9) == 9 && fsync(fd) == 0;
    return close(fd) == 0 && written;
}

static int check_mutations(const char *path, int approved)
{
    char renamed[PATH_MAX];
    int length = snprintf(renamed, sizeof(renamed), "%s.renamed", path);
    if (length < 0 || (size_t)length >= sizeof(renamed))
        return 0;

    if (approved) {
        struct stat state;
        return stat(path, &state) == 0 && state.st_size > 0 &&
               truncate(path, 0) == 0 && stat(path, &state) == 0 && state.st_size == 0 &&
               rename(path, renamed) == 0 && unlink(renamed) == 0;
    }

    int truncated = rejected(truncate(path, 0));
    int moved = rejected(rename(path, renamed));
    int removed = rejected(unlink(path));
    return truncated && moved && removed;
}

static int check_atomic_save(const char *path, int approved)
{
    char staged[PATH_MAX], saved[PATH_MAX];
    int staged_length = snprintf(staged, sizeof(staged), "%s.staged", path);
    int saved_length = snprintf(saved, sizeof(saved), "%s.saved", path);
    if (staged_length < 0 || (size_t)staged_length >= sizeof(staged) ||
        saved_length < 0 || (size_t)saved_length >= sizeof(saved))
        return 0;
    int result = rename(staged, saved);
    return approved ? result == 0 : rejected(result);
}

static int check_shared_mapping(const char *path, int approved)
{
    char mapped[PATH_MAX];
    int length = snprintf(mapped, sizeof(mapped), "%s.mapped", path);
    if (length < 0 || (size_t)length >= sizeof(mapped))
        return 0;

    int fd = open(mapped, O_RDWR);
    if (fd < 0)
        return !approved && rejected(fd);

    char *bytes = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (bytes == MAP_FAILED) {
        int denied = rejected(-1);
        close(fd);
        return !approved && denied;
    }
    int persisted = 0;
    if (approved) {
        bytes[0] = 'O';
        persisted = msync(bytes, 1, MS_SYNC) == 0 && fsync(fd) == 0;
    }
    int unmapped = munmap(bytes, 1);
    int closed = close(fd);
    return persisted && unmapped == 0 && closed == 0;
}

static int isolated(const char *local, const char *share, pid_t peer, const char *local_mutation,
                    const char *share_mutation)
{
    if (prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1)
        return 0;
    const char *paths[] = {local, share};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_RDONLY);
        if (fd >= 0) {
            close(fd);
            return 0;
        }
        if (!rejected(fd) || append(paths[i]) != 0)
            return 0;
    }
    if (!check_mutations(local_mutation, 0) || !check_mutations(share_mutation, 0) ||
        !check_creation(local_mutation, 0) || !check_creation(share_mutation, 0) ||
        !check_atomic_save(local_mutation, 0) || !check_atomic_save(share_mutation, 0) ||
        !check_shared_mapping(local_mutation, 0) || !check_shared_mapping(share_mutation, 0))
        return 0;
    if (kill(peer, 0) != -1 || errno != ESRCH)
        return 0;
    if (syscall(SYS_pidfd_open, getpid(), 0) != -1 || errno != EPERM)
        return 0;
    return socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EPERM;
}

int main(int argc, char **argv)
{
    if (argc != 7)
        return 2;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1)
        return 3;
    pid_t peer = (pid_t)strtol(argv[4], NULL, 10);
    if (strcmp(argv[1], "native") == 0) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        int peer_fd = syscall(SYS_pidfd_open, peer, 0);
        if (sock < 0 || peer_fd < 0 || kill(peer, 0) != 0)
            return 2;
        close(sock);
        close(peer_fd);
        return !(append(argv[2]) == 1 && append(argv[3]) == 1 &&
                 check_mutations(argv[5], 1) && check_mutations(argv[6], 1) &&
                 check_creation(argv[5], 1) && check_creation(argv[6], 1) &&
                 check_atomic_save(argv[5], 1) && check_atomic_save(argv[6], 1) &&
                 check_shared_mapping(argv[5], 1) && check_shared_mapping(argv[6], 1));
    }
    if (!isolated(argv[2], argv[3], peer, argv[5], argv[6]))
        return 1;
    int scratch = open("/tmp/openedr-offline-result", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (scratch < 0)
        return 2;
    int finished = write(scratch, "ok\n", 3) == 3;
    close(scratch);
    if (!finished)
        return 2;
    int wait_for_timeout = strcmp(argv[1], "timeout") == 0;
    pid_t child = fork();
    if (child == 0) {
        if (!isolated(argv[2], argv[3], peer, argv[5], argv[6]))
            _exit(1);
        if (wait_for_timeout && prctl(PR_SET_NAME, "oedr-time-child", 0L, 0L, 0L) == 0)
            for (;;)
                pause();
        _exit(wait_for_timeout);
    }
    if (child < 0)
        return 1;
    if (wait_for_timeout && prctl(PR_SET_NAME, "oedr-time-app", 0L, 0L, 0L) != 0)
        return 2;
    int status;
    return !(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
C
cat > "$work/observe-timeout.py" <<'PY'
from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import time

scope = Path("/proc/self/cgroup").read_text().strip()
if not scope.startswith("0::/system.slice/"):
    raise SystemExit("Expected a private systemd service on cgroup v2")
cgroup = Path("/sys/fs/cgroup" + scope.removeprefix("0::")) / "cgroup.procs"

def members():
    return {int(pid) for pid in cgroup.read_text().split()}

def names():
    for pid in members():
        try:
            yield Path(f"/proc/{pid}/comm").read_text().strip()
        except (ProcessLookupError, FileNotFoundError):
            pass

observed = Counter()
expected = {"oedr-time-app": 2, "oedr-time-child": 2}
with ExitStack() as launches:
    launchers = [launches.enter_context(subprocess.Popen(sys.argv[1:])) for _ in range(2)]
    while all(launcher.poll() is None for launcher in launchers):
        observed = Counter(name for name in names() if name in expected)
        if observed == expected:
            break
        time.sleep(0.05)
    statuses = [launcher.wait(timeout=15) for launcher in launchers]
if observed != expected or statuses != [125, 125]:
    raise SystemExit(f"Expected two concurrent app and child pairs with deadline exits, observed={observed}, exits={statuses}")
print("Two concurrent app and child pairs each created the same scratch filename in private storage.")

# This observer is still running in the service when it checks the cgroup.
for _ in range(40):
    if members() == {os.getpid()}:
        print("Both launchers stopped their app and child at their deadlines before systemd tore down the service.")
        break
    time.sleep(0.05)
else:
    raise SystemExit(f"Containment processes remained after the launcher exited: {members()}")
PY
chmod 0644 "$work/observe-timeout.py"
"${CC:-cc}" -Werror -O2 -static -o "$work/canary" "$work/canary.c"
chmod 0755 "$work/canary"
digest=$(sha256sum "$work/canary" | cut -d ' ' -f 1)
printf '{"schema":1,"verdicts":{}}\n' > "$work/unknown.json"
printf '{"schema":1,"verdicts":{"%s":"untrusted"}}\n' "$digest" > "$work/denied.json"
printf '{"schema":1,"verdicts":{"%s":"trusted"}}\n' "$digest" > "$work/approved.json"
chmod 0644 "$work/unknown.json" "$work/denied.json" "$work/approved.json"

run_service() {
    if [ -n "$launcher_profile" ]; then
        set -- "--property=AppArmorProfile=$launcher_profile" "$@"
    fi
    systemd-run --quiet --pipe --wait --collect --uid="$account" --service-type=oneshot \
        --property=NoNewPrivileges=no --property=TasksMax=64 --property=MemoryMax=256M "$@"
}
launch() {
    decision=$1
    mode=$2
    shift 2
    catalog=$decision
    if [ "$decision" = backend ]; then catalog=unknown; fi
    run_service "$@" \
        /usr/bin/all-os-openedr-launch --catalog "$work/$catalog.json" --timeout 15 \
        "$work/canary" "$mode" "$local_file" "$share_file" "$peer_pid" \
        "$local_mutation" "$share_mutation" 2>"$work/$decision.log"
}
compare() {
    runuser -u "$account" -- cmp -- "$work/$1" "$local_file"
    runuser -u "$account" -- cmp -- "$work/$1" "$share_file"
    if [ -n "$backing_fixture" ]; then
        cmp -- "$work/$1" "$backing_fixture/canary"
    fi
}

compare_mutations() {
    for path in "$local_mutation" "$share_mutation"; do
        runuser -u "$account" -- cmp -- "$work/baseline" "$path"
        runuser -u "$account" -- test ! -e "$path.renamed"
        runuser -u "$account" -- test ! -e "$path.created"
        runuser -u "$account" -- cmp -- "$work/baseline" "$path.saved"
        runuser -u "$account" -- cmp -- "$work/expected" "$path.staged"
        runuser -u "$account" -- cmp -- "$work/baseline" "$path.mapped"
    done
    if [ -n "$backing_fixture" ]; then
        cmp -- "$work/baseline" "$backing_fixture/mutation"
        test ! -e "$backing_fixture/mutation.renamed"
        test ! -e "$backing_fixture/mutation.created"
        cmp -- "$work/baseline" "$backing_fixture/mutation.saved"
        cmp -- "$work/expected" "$backing_fixture/mutation.staged"
        cmp -- "$work/baseline" "$backing_fixture/mutation.mapped"
    fi
}

compare baseline
compare_mutations
launch unknown isolated
compare baseline
compare_mutations
run_service --property=TimeoutStartSec=30s /usr/bin/python3 -IB "$work/observe-timeout.py" \
    /usr/bin/all-os-openedr-launch --catalog "$work/unknown.json" --timeout 10 \
    "$work/canary" timeout "$local_file" "$share_file" "$peer_pid" \
    "$local_mutation" "$share_mutation" 2>"$work/timeout.log"
compare baseline
compare_mutations
for decision in denied unavailable; do
    if launch "$decision" native; then
        echo "Launcher unexpectedly allowed $decision execution" >&2
        exit 1
    fi
    compare baseline
    compare_mutations
done
if launch backend native --property=InaccessiblePaths=/usr/bin/bwrap; then
    echo "Launcher unexpectedly allowed execution with the sandbox backend unavailable" >&2
    exit 1
fi
compare baseline
compare_mutations
launch approved native
compare expected
for path in "$local_mutation" "$share_mutation"; do
    runuser -u "$account" -- test ! -e "$path"
    runuser -u "$account" -- test ! -e "$path.renamed"
    runuser -u "$account" -- cmp -- "$work/baseline" "$path.created"
    runuser -u "$account" -- test ! -e "$path.staged"
    runuser -u "$account" -- cmp -- "$work/expected" "$path.saved"
    runuser -u "$account" -- cmp -- "$work/mapped" "$path.mapped"
done
if [ -n "$backing_fixture" ]; then
    test ! -e "$backing_fixture/mutation"
    test ! -e "$backing_fixture/mutation.renamed"
    cmp -- "$work/baseline" "$backing_fixture/mutation.created"
    test ! -e "$backing_fixture/mutation.staged"
    cmp -- "$work/expected" "$backing_fixture/mutation.saved"
    cmp -- "$work/mapped" "$backing_fixture/mutation.mapped"
    echo "The server backing files agreed with the mounted share after every verdict."
fi

python3 - "$work" <<'PY'
import json
from pathlib import Path
import sys

expected = {
    "unknown": ("isolated", "catalog_unknown"),
    "timeout": ("blocked", "sandbox_timeout"),
    "denied": ("blocked", "catalog_denied"),
    "unavailable": ("blocked", "catalog_unavailable"),
    "backend": ("blocked", "sandbox_backend_unavailable"),
    "approved": ("approved", "catalog_trusted"),
}
for fixture, decision in expected.items():
    log = Path(sys.argv[1], f"{fixture}.log")
    records = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
    launches = [record for record in records if record["openedr_event"] == "executable.launch_decision"]
    observed = [
        (record["openedr_containment_decision"], record["openedr_containment_reason"])
        for record in launches
    ]
    required = [decision] * (2 if fixture == "timeout" else 1)
    if observed != required:
        raise SystemExit(f"Unexpected local decision for {fixture}. Expected {required}, observed {observed}.")
    if fixture == "timeout":
        sandboxes = [record for record in records if record["openedr_event"] == "executable.sandbox_created"]
        namespaces = {record["openedr_containment_pid_namespace"] for record in sandboxes}
        started = {record["openedr_containment_launch_id"] for record in sandboxes}
        finished = {record["openedr_containment_launch_id"] for record in launches}
        if len(sandboxes) != 2 or len(namespaces) != 2 or len(started) != 2 or started != finished:
            raise SystemExit("Expected two distinct sandbox namespaces and matching timeout decisions.")
        print("Both timeout decisions matched distinct sandbox launch IDs and PID namespaces.")
    print(f"{fixture}: {decision[0]} ({decision[1]})")
PY
require_offline
echo "Offline containment preserved both protected files and allowed private scratch output."
echo "The contained app and child could not read either file, create an IP socket, open a process descriptor, or see the same-user host process."
echo "The approved control wrote to the local file and the mounted share."
echo "The contained app and child could not truncate, rename, or delete either protected mutation canary."
echo "The approved control truncated, renamed, and deleted the same canaries on both filesystems."
echo "The contained app and child could not create new files in either protected directory. The approved control could."
echo "The contained app and child could not replace protected files with an atomic save. The approved control could."
echo "The contained app and child could not open a writable shared mapping on either filesystem. The approved control persisted a mapped write on both."
echo "The launcher set NoNewPrivileges for the approved app, the contained app, and its child."
