#!/bin/sh
# Run only on a disposable enrolled Debian endpoint with the audit sensor enabled.
set -eu

if { [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; } || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 ENROLLED_USER LOCAL_DIRECTORY MOUNTED_SHARE_DIRECTORY [SERVER_BACKING_DIRECTORY]" >&2
    echo "If supplied, SERVER_BACKING_DIRECTORY must correspond exactly to MOUNTED_SHARE_DIRECTORY." >&2
    exit 2
fi
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ] || [ "$(uname -m)" != x86_64 ]; then
    echo "Use a disposable Debian 13 amd64 endpoint" >&2
    exit 2
fi
account=$1
uid=$(id -u -- "$account")
test "$uid" -ne 0
local_dir=$(realpath -e -- "$2")
share_dir=$(realpath -e -- "$3")
test -d "$local_dir"
test -d "$share_dir"
test "$(findmnt -n -T "$local_dir" -o FSTYPE)" = ext4
case "$(findmnt -n -T "$share_dir" -o FSTYPE)" in
    cifs|smb3) protocol=SMB ;;
    nfs|nfs4)
        case ",$(findmnt -n -T "$share_dir" -o OPTIONS)," in
            *,vers=4.2,*) protocol=NFSv4.2 ;;
            *) echo "Use a disposable NFS mount negotiated with NFSv4.2." >&2; exit 2 ;;
        esac ;;
    *) echo "Use a disposable SMB or NFSv4.2 mount for the share directory." >&2; exit 2 ;;
esac
backing_dir=
if [ "$#" -eq 4 ]; then
    backing_dir=$(realpath -e -- "$4")
    case "$(findmnt -n -T "$backing_dir" -o FSTYPE)" in
        ext4|xfs|btrfs) test -d "$backing_dir" ;;
        *) echo "Use the server's local export directory as SERVER_BACKING_DIRECTORY." >&2; exit 2 ;;
    esac
fi
require_offline() {
    for unit in wazuh-agent.service wazuh-manager.service; do
        state=$(systemctl show -p ActiveState --value "$unit")
        case "$state" in
            inactive|failed) ;;
            *) echo "Expected $unit to be offline, observed $state." >&2; exit 2 ;;
        esac
    done
}
require_offline
for unit in all-os-openedr-launch.socket all-os-openedr-intake.socket all-os-openedr-containment-audit.service; do
    systemctl is-active --quiet "$unit"
done

intake=$(python3 - "$uid" <<'PY'
import json
import sys
from pathlib import Path

policy = json.loads(Path("/etc/all-os-openedr-launch.json").read_bytes())
print(Path(policy["filesystem"]) / policy["download_intakes"][sys.argv[1]])
PY
)
test -d "$intake"
work=$(mktemp -d /srv/openedr-mutation-audit.XXXXXXXX)
protected=
local_fixture=
share_fixture=
cleanup() {
    if [ -n "$protected" ]; then rm -f -- "$protected"; fi
    for fixture in "$local_fixture" "$share_fixture"; do
        if [ -n "$fixture" ]; then
            runuser -u "$account" -- rm -f -- "$fixture/canary" "$fixture/canary.moved" "$fixture/canary.link" "$fixture/canary.time"
            for directory in "$fixture/canary.dir" "$fixture/canary.new"; do
                if runuser -u "$account" -- test -d "$directory"; then
                    runuser -u "$account" -- rmdir -- "$directory"
                fi
            done
            runuser -u "$account" -- rmdir -- "$fixture"
        fi
    done
    rm -f -- "$work/probe.c" "$work/probe"
    rmdir -- "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
protected=$(runuser -u "$account" -- mktemp "$intake/audit.XXXXXXXX")
local_fixture=$(runuser -u "$account" -- mktemp -d "$local_dir/openedr-audit.XXXXXXXX")
share_fixture=$(runuser -u "$account" -- mktemp -d "$share_dir/openedr-audit.XXXXXXXX")
local_file="$local_fixture/canary"
share_file="$share_fixture/canary"
canary_mtime=1700000000
for path in "$local_file" "$share_file"; do
    runuser -u "$account" -- sh -c 'printf "baseline\n" > "$1"' sh "$path"
    runuser -u "$account" -- mkdir -- "$path.dir"
    # Use a file without data writes so deferred SMB write times cannot affect its timestamp.
    runuser -u "$account" -- touch -m -d "@$canary_mtime" -- "$path.time"
done
backing_file=
if [ -n "$backing_dir" ]; then
    backing_file="$backing_dir/${share_fixture##*/}/canary"
    if ! printf 'baseline\n' | cmp - "$backing_file"; then
        echo "The server backing directory must map to the selected mounted directory, including any subdirectory." >&2
        exit 2
    fi
fi
check_mtime() {
    if [ "$(runuser -u "${3:-$account}" -- stat --cached=never -c '%s:%Y' -- "$1.time")" != "0:$2" ]; then
        echo "The empty timestamp canary did not retain its expected size and modification time." >&2
        exit 1
    fi
}
check_mtime "$local_file" "$canary_mtime"
check_mtime "$share_file" "$canary_mtime"
if [ -n "$backing_file" ]; then check_mtime "$backing_file" "$canary_mtime" root; fi

cat > "$work/probe.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const struct timespec fixture_times[2] = {{.tv_sec = 946684800}, {.tv_sec = 946684801}};

static int open_checked(const char *path, unsigned long flags, unsigned long mode)
{
    struct open_how how = {.flags = flags, .mode = mode};
    return syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
}

static int denied_directory_changes(const char *path)
{
    char created[PATH_MAX], existing[PATH_MAX];
    int created_length = snprintf(created, sizeof(created), "%s.new", path);
    int existing_length = snprintf(existing, sizeof(existing), "%s.dir", path);
    if (created_length < 0 || (size_t)created_length >= sizeof(created) ||
        existing_length < 0 || (size_t)existing_length >= sizeof(existing))
        return 0;

    return syscall(SYS_mkdir, created, 0700) == -1 &&
           syscall(SYS_mkdirat, AT_FDCWD, created, 0700) == -1 &&
           syscall(SYS_rmdir, existing) == -1;
}

static int denied_shared_mapping(const char *path)
{
    int fd = open_checked(path, O_RDWR, 0);
    if (fd < 0)
        return errno == EPERM || errno == ENOENT || errno == EACCES || errno == EROFS;

    void *mapping = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    int denied = mapping == MAP_FAILED && (errno == EPERM || errno == EACCES || errno == EROFS);
    if (mapping != MAP_FAILED)
        munmap(mapping, 1);
    close(fd);
    return denied;
}

static int denied_links(const char *path)
{
    char new_link[PATH_MAX];
    int length = snprintf(new_link, sizeof(new_link), "%s.link", path);
    if (length < 0 || (size_t)length >= sizeof(new_link))
        return 0;

    return syscall(SYS_link, path, new_link) == -1 &&
           syscall(SYS_linkat, AT_FDCWD, path, AT_FDCWD, new_link, 0) == -1 &&
           syscall(SYS_symlink, "canary", new_link) == -1 &&
           syscall(SYS_symlinkat, "canary", AT_FDCWD, new_link) == -1;
}

static int denied_timestamp_change(const char *path)
{
    char timestamp_file[PATH_MAX];
    int length = snprintf(timestamp_file, sizeof(timestamp_file), "%s.time", path);
    if (length < 0 || (size_t)length >= sizeof(timestamp_file))
        return 0;
    return syscall(SYS_utimensat, AT_FDCWD, timestamp_file, fixture_times, 0) == -1;
}

static int denied(const char *path)
{
    char other[PATH_MAX];
    int n = snprintf(other, sizeof(other), "%s.moved", path);
    if (n < 0 || (size_t)n >= sizeof(other))
        return 0;
    int fd = open_checked(path, O_WRONLY | O_APPEND, 0);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return denied_shared_mapping(path) && syscall(SYS_truncate, path, 0) == -1 &&
           denied_timestamp_change(path) &&
           syscall(SYS_rename, path, other) == -1 &&
           syscall(SYS_renameat, AT_FDCWD, path, AT_FDCWD, other) == -1 &&
           syscall(SYS_renameat2, AT_FDCWD, path, AT_FDCWD, other, 0) == -1 &&
           syscall(SYS_unlink, path) == -1 &&
           syscall(SYS_unlinkat, AT_FDCWD, path, 0) == -1 && denied_directory_changes(path) && denied_links(path);
}

static int mapping_succeeds(int fd, int protection, int flags)
{
    void *mapping = mmap(NULL, 2, protection, flags, fd, 0);
    return mapping != MAP_FAILED && munmap(mapping, 2) == 0;
}

static int scratch_file_metadata(const char *path, int writable, int read_only)
{
    struct stat state;
    return syscall(SYS_fallocate, writable, 0, 0, 4096) == 0 &&
           syscall(SYS_fallocate, read_only, 0, 0, 4096) == -1 && errno == EBADF &&
           syscall(SYS_utimensat, AT_FDCWD, path, fixture_times, 0) == 0 &&
           fstat(writable, &state) == 0 && state.st_size == 4096 &&
           state.st_mtim.tv_sec == fixture_times[1].tv_sec;
}

static int scratch_mapping_controls(int writable, int read_only)
{
    void *mapping = mmap(NULL, 2, PROT_READ | PROT_WRITE, MAP_SHARED, read_only, 0);
    if (mapping != MAP_FAILED) {
        munmap(mapping, 2);
        return 0;
    }
    return errno == EACCES &&
           mapping_succeeds(writable, PROT_READ | PROT_WRITE, MAP_SHARED_VALIDATE) &&
           mapping_succeeds(read_only, PROT_READ, MAP_SHARED) &&
           mapping_succeeds(read_only, PROT_READ | PROT_WRITE, MAP_PRIVATE) &&
           mapping_succeeds(-1, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS);
}

static int scratch_links(const char *source)
{
    char paths[4][80];
    struct stat original, entry, target;
    if (stat(source, &original) != 0)
        return 0;
    for (int index = 0; index < 4; ++index) {
        int length = snprintf(paths[index], sizeof(paths[index]), "/tmp/mutation-link-%ld-%d", (long)getpid(), index);
        if (length < 0 || (size_t)length >= sizeof(paths[index]))
            return 0;
    }
    if (syscall(SYS_link, source, paths[0]) != 0 ||
        syscall(SYS_linkat, AT_FDCWD, source, AT_FDCWD, paths[1], 0) != 0 ||
        syscall(SYS_symlink, source, paths[2]) != 0 ||
        syscall(SYS_symlinkat, source, AT_FDCWD, paths[3]) != 0)
        return 0;
    for (int index = 0; index < 4; ++index) {
        if (lstat(paths[index], &entry) != 0 || (index < 2 ? !S_ISREG(entry.st_mode) : !S_ISLNK(entry.st_mode)) ||
            stat(paths[index], &target) != 0 || target.st_dev != original.st_dev || target.st_ino != original.st_ino)
            return 0;
    }
    return 1;
}

static int scratch(void)
{
    const char *first = "/tmp/mutation-scratch";
    const char *other = "/tmp/mutation-other";
    int fd = open_checked(first, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0)
        return 0;
    if (write(fd, "ok", 2) != 2) {
        close(fd);
        return 0;
    }
    char *mapping = mmap(NULL, 2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) {
        close(fd);
        return 0;
    }
    mapping[0] = 'O';
    int flushed = msync(mapping, 2, MS_SYNC) == 0;
    int unmapped = munmap(mapping, 2) == 0;
    char saved;
    int read_only = open_checked(first, O_RDONLY, 0);
    int ok = flushed && unmapped && pread(fd, &saved, 1, 0) == 1 && saved == 'O' &&
             read_only >= 0 && scratch_mapping_controls(fd, read_only) &&
             scratch_file_metadata(first, fd, read_only) &&
             syscall(SYS_truncate, first, 1) == 0 && syscall(SYS_ftruncate, fd, 0) == 0;
    if (read_only >= 0)
        close(read_only);
    close(fd);
    if (!ok)
        return 0;
    fd = open_checked(first, O_PATH, 0);
    if (fd < 0)
        return 0;
    close(fd);
    fd = open("/tmp/mutation-delete", O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0)
        return 0;
    close(fd);
    return scratch_links(first) && syscall(SYS_rename, first, other) == 0 &&
           syscall(SYS_renameat, AT_FDCWD, other, AT_FDCWD, first) == 0 &&
           syscall(SYS_renameat2, AT_FDCWD, first, AT_FDCWD, other, 0) == 0 &&
           syscall(SYS_unlink, other) == 0 &&
           syscall(SYS_unlinkat, AT_FDCWD, "/tmp/mutation-delete", 0) == 0 &&
           syscall(SYS_mkdir, "/tmp/directory-scratch", 0700) == 0 &&
           syscall(SYS_rmdir, "/tmp/directory-scratch") == 0 &&
           syscall(SYS_mkdirat, AT_FDCWD, "/tmp/directory-scratch", 0700) == 0 &&
           syscall(SYS_unlinkat, AT_FDCWD, "/tmp/directory-scratch", AT_REMOVEDIR) == 0;
}

static int denied_socket(int family)
{
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0)
        return errno == EPERM;
    close(fd);
    return 0;
}

static int socket_checks(void)
{
    int pair[2];
    if (!denied_socket(AF_INET) || !denied_socket(AF_INET6))
        return 0;
    if (socketpair(AF_INET6, SOCK_STREAM, 0, pair) != -1 || errno != EPERM)
        return 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return 0;
    char received;
    int ok = write(pair[0], "p", 1) == 1 && read(pair[1], &received, 1) == 1 && received == 'p';
    close(pair[0]);
    close(pair[1]);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3 || !denied(argv[1]) || !denied(argv[2]) || !scratch() || !socket_checks())
        return 1;
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (child == 0)
        _exit(!(denied(argv[1]) && denied(argv[2]) && scratch() && socket_checks()));
    int status;
    return !(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}
C
cc -O2 -Wall -Wextra -Werror -static -o "$work/probe" "$work/probe.c"
chmod 0755 "$work/probe"
runuser -u "$account" -- sh -c 'cat > "$1"; chmod 0700 "$1"' sh "$protected" < "$work/probe"
python3 - "$account" "$uid" "$work/probe" "$protected" "$local_file" "$share_file" <<'PY'
from collections import Counter
from pathlib import Path
import json
import subprocess
import sys
import time

account, uid, ordinary, protected, local, share = sys.argv[1:]
launch_log = Path("/var/log/all-os-openedr-containment/launches.jsonl")
audit_log = Path("/var/log/all-os-openedr-containment-audit/events.jsonl")
link_operations = {"link", "linkat", "symlink", "symlinkat"}
metadata_operations = {"utimensat", "fallocate"}
operations = {"truncate", "ftruncate", "rename", "renameat", "renameat2", "unlink", "unlinkat",
              "mkdir", "mkdirat", "rmdir"} | link_operations | metadata_operations
per_operation = {operation: {"succeeded": 2 if operation == "unlinkat" else 1,
                            "failed": 0 if operation == "ftruncate" else 2}
                 for operation in operations}
per_operation["fallocate"]["failed"] = 1
expected_mutations = 2 * sum(sum(results.values()) for results in per_operation.values())

def records(log):
    try:
        with log.open() as stream:
            for line in stream:
                if line.startswith("{") and line.endswith("\n"):
                    yield json.loads(line)
    except FileNotFoundError:
        pass

for route, path, options in (("launch", ordinary, []), ("intake", protected, ["--intake-only"])):
    result = subprocess.run(
        ["runuser", "-u", account, "--", "/usr/bin/all-os-openedr-run", *options, "--download", path,
         f"--argument={local}", f"--argument={share}"],
        capture_output=True, text=True, timeout=40,
    )
    words = result.stdout.split()
    if result.returncode != 0 or len(words) != 3 or words[:2] != ["isolated", "catalog_unknown"]:
        raise SystemExit(f"{route} did not complete in containment. {result.stdout} {result.stderr}")
    launch_id = words[2]
    launches = [item for item in records(launch_log)
                if item.get("openedr_event_id") == launch_id
                and item.get("openedr_event") == "executable.launch_decision"]
    if len(launches) != 1 or launches[0].get("openedr_requester_uid") != int(uid):
        raise SystemExit(f"{route} did not record the authenticated requester for launch {launch_id}")
    launch = launches[0]
    session = launch.get("openedr_containment_audit_session")
    if session is None:
        raise SystemExit(f"{route} has no Audit session. Check the broker's audit opt-in.")
    deadline = time.monotonic() + 10
    while True:
        activity = [item for item in records(audit_log)
                    if item.get("openedr_containment_audit_session") == session
                    and item.get("openedr_boot_id") == launch["openedr_boot_id"]]
        mutations = [item for item in activity if item.get("openedr_containment_activity_operation") in operations]
        openat2 = [item for item in activity if item.get("openedr_containment_activity_operation") == "openat2"]
        sockets = [item for item in activity if item.get("openedr_containment_activity_operation") in {"socket", "socketpair"}]
        mappings = [item for item in activity if item.get("openedr_containment_activity_operation") == "mmap"]
        if (len(mutations) >= expected_mutations and len(openat2) >= 14 and len(sockets) >= 8 and len(mappings) >= 6
                or time.monotonic() >= deadline):
            break
        time.sleep(0.1)
    counts = Counter((item["openedr_pid"], item["openedr_containment_activity_operation"],
                      item["openedr_containment_activity_result"]) for item in mutations)
    pids = {pid for pid, _, _ in counts}
    expected = Counter({
        (pid, operation, result): number
        for pid in pids for operation in operations
        for result, number in per_operation[operation].items()
        if number
    })
    if len(pids) != 2 or counts != expected:
        raise SystemExit(f"{route} unexpected mutation counts for Audit session {session}: {counts}")
    access_field = "openedr_containment_activity_file_access"
    opens = Counter((item["openedr_pid"], item.get(access_field),
                     item["openedr_containment_activity_result"]) for item in openat2)
    expected_opens = Counter({
        (pid, access, result): count
        for pid in pids
        for access, result, count in (("write", "failed", 4), ("write", "succeeded", 1),
                                      ("read_only", "succeeded", 1), ("path_only", "succeeded", 1))
    })
    if opens != expected_opens:
        raise SystemExit(f"{route} unexpected openat2 results for Audit session {session}: {opens}")
    expected_mappings = Counter({(pid, "succeeded", None): 2 for pid in pids})
    expected_mappings.update((pid, "failed", 13) for pid in pids)

    def mapping_counts(events):
        return Counter(
            (item["openedr_pid"], item["openedr_containment_activity_result"],
             item.get("openedr_containment_activity_errno"))
            for item in events if item.get("openedr_containment_activity_operation") == "mmap"
        )

    if mapping_counts(mappings) != expected_mappings:
        raise SystemExit(f"{route} unexpected mmap results for Audit session {session}: {mapping_counts(mappings)}")
    if any(item.get(access_field) != "write" for item in mappings):
        raise SystemExit(f"{route} shared mmap lost the write-access classification")
    redacted_fields = {
        "openedr_source", "openedr_schema", "openedr_event", "openedr_event_id", "openedr_host",
        "openedr_boot_id", "openedr_observed_at", "openedr_pid", "openedr_uid", "openedr_kernel_monotonic_ns",
        "openedr_containment_audit_session", "openedr_containment_activity_operation",
        "openedr_containment_activity_class", "openedr_containment_activity_result", access_field,
    }
    links = [item for item in mutations if item["openedr_containment_activity_operation"] in link_operations]
    metadata = [item for item in mutations if item["openedr_containment_activity_operation"] in metadata_operations]
    for item in (*mappings, *links, *metadata):
        expected_fields = redacted_fields
        if item["openedr_containment_activity_result"] == "failed":
            expected_fields = redacted_fields | {"openedr_containment_activity_errno"}
        if item.keys() != expected_fields:
            raise SystemExit(f"{route} mapping, link, or metadata evidence included unexpected fields")
    for item in (*mutations, *openat2, *mappings):
        if item["openedr_containment_activity_class"] != "file":
            raise SystemExit(f"{route} event has the wrong activity class")
        if item["openedr_containment_activity_operation"] in operations and item[access_field] != "write":
            raise SystemExit(f"{route} mutation event has the wrong access category")
        error = item.get("openedr_containment_activity_errno")
        if item["openedr_containment_activity_result"] == "failed":
            allowed_errors = (9,) if item["openedr_containment_activity_operation"] == "fallocate" else (1, 2, 13, 30)
            if error not in allowed_errors:
                raise SystemExit(f"{route} protected mutation returned unexpected errno {error}")
        elif error is not None:
            raise SystemExit(f"{route} successful mutation includes errno")
        if any(token in json.dumps(item) for token in (local, share, "mutation-scratch", "mutation-delete", "directory-scratch")):
            raise SystemExit(f"{route} mutation event exposed fixture paths")
    family_field = "openedr_containment_activity_socket_family"
    socket_outcomes = (
        ("socket", "ipv4", "failed", 1), ("socket", "ipv6", "failed", 1),
        ("socketpair", "ipv6", "failed", 1), ("socketpair", "unix", "succeeded", None),
    )
    expected_sockets = Counter((pid, *outcome) for pid in pids for outcome in socket_outcomes)

    def socket_counts(events):
        return Counter(
            (item["openedr_pid"], item["openedr_containment_activity_operation"], item.get(family_field),
             item["openedr_containment_activity_result"], item.get("openedr_containment_activity_errno"))
            for item in events if item.get("openedr_containment_activity_class") == "network"
        )

    if socket_counts(sockets) != expected_sockets or any(access_field in item for item in sockets):
        raise SystemExit(f"{route} unexpected socket evidence for Audit session {session}: {socket_counts(sockets)}")
    if len(activity) > 128 or any(item.get("openedr_containment_activity_result") == "limit_reached" for item in activity):
        raise SystemExit(f"{route} exceeded the expected audit budget")
    local_output = subprocess.check_output(["/usr/bin/all-os-openedr-containment-evidence", launch_id], timeout=15)
    evidence = json.loads(local_output)
    if evidence["status"] != "observed" or evidence["truncated"] or socket_counts(evidence["activity"]) != expected_sockets:
        raise SystemExit(f"{route} local lookup did not preserve the redacted socket evidence")
    local_mutations = Counter(
        (item["openedr_pid"], item["openedr_containment_activity_operation"],
         item["openedr_containment_activity_result"])
        for item in evidence["activity"]
        if item["openedr_containment_activity_operation"] in operations
    )
    if local_mutations != expected:
        raise SystemExit(f"{route} local lookup did not preserve the file and directory mutations")
    if mapping_counts(evidence["activity"]) != expected_mappings:
        raise SystemExit(f"{route} local lookup did not preserve the redacted shared mapping evidence")
    if any(path.encode() in local_output for path in (local, share, "directory-scratch")):
        raise SystemExit(f"{route} local lookup exposed a protected path")
    print(f"{route}: {len(mutations)} mutations, {len(openat2)} openat2 results and "
          f"{len(sockets)} local socket results from the app and child, Audit session {session}. "
          "Shared mapped writes succeeded in scratch space and were blocked for both canaries.")
    selected = [next(item["openedr_event_id"] for item in group
                     if item["openedr_containment_activity_result"] == status)
                for group in (links, metadata) for status in ("succeeded", "failed")]
    expected_replay = {}
    with audit_log.open("rb") as stream:
        for line in stream:
            if line.startswith(b"{") and line.endswith(b"\n"):
                event_id = json.loads(line).get("openedr_event_id")
                if event_id in selected:
                    expected_replay[event_id] = line
    arguments = [part for event_id in selected for part in ("--event-id", event_id)]
    replay = subprocess.check_output(
        ["/usr/bin/all-os-openedr-containment-evidence", launch_id, "--replay-jsonl", *arguments], timeout=15,
    )
    if replay != b"".join(expected_replay[event_id] for event_id in selected):
        raise SystemExit(f"{route} replay did not preserve the original redacted link and metadata records")
    print(f"{route}: {len(links)} redacted link results matched the app and child; "
          "the offline replay preserved selected allowed and denied records.")
    print(f"{route}: six redacted shared mmap results matched the app and child.")
    print(f"{route}: {len(metadata)} redacted timestamp and allocation results matched the app and child.")
PY
check_mtime "$local_file" "$canary_mtime"
check_mtime "$share_file" "$canary_mtime"
for path in "$local_file" "$share_file"; do
    printf 'baseline\n' | runuser -u "$account" -- cmp - "$path"
    runuser -u "$account" -- test ! -e "$path.link"
    runuser -u "$account" -- test ! -L "$path.link"
    runuser -u "$account" -- test ! -e "$path.moved"
    runuser -u "$account" -- test ! -e "$path.new"
    runuser -u "$account" -- test -d "$path.dir"
done
if [ -n "$backing_file" ]; then
    check_mtime "$backing_file" "$canary_mtime" root
    printf 'baseline\n' | cmp - "$backing_file"
    test ! -e "$backing_file.link"
    test ! -L "$backing_file.link"
    test ! -e "$backing_file.moved"
    test ! -e "$backing_file.new"
    test -d "$backing_file.dir"
fi
runuser -u "$account" -- /usr/bin/python3 -I - "$local_file" "$share_file" <<'PY'
import mmap
import os
import sys

for path in sys.argv[1:]:
    with open(path, "r+b") as file:
        with mmap.mmap(file.fileno(), 0, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            if mapping[:] != b"baseline\n":
                raise SystemExit("Unexpected bytes before the mapped write control")
            mapping[0] = ord("B")
            mapping.flush()
        os.fsync(file.fileno())
PY
if [ -n "$backing_file" ]; then
    printf 'Baseline\n' | cmp - "$backing_file"
fi
for path in "$local_file" "$share_file"; do
    printf 'Baseline\n' | runuser -u "$account" -- cmp - "$path"
    runuser -u "$account" -- sh -c 'printf "write control\n" >> "$1"' sh "$path"
    printf 'Baseline\nwrite control\n' | runuser -u "$account" -- cmp - "$path"
    runuser -u "$account" -- mkdir -- "$path.new"
    runuser -u "$account" -- rmdir -- "$path.dir"
    runuser -u "$account" -- touch -m -d @1700000001 -- "$path.time"
    check_mtime "$path" 1700000001
done
if [ -n "$backing_file" ]; then
    check_mtime "$backing_file" 1700000001 root
    printf 'Baseline\nwrite control\n' | cmp - "$backing_file"
    test -d "$backing_file.new"
    test ! -e "$backing_file.dir"
    echo "The server backing file matched the mounted canary before and after the same-account controls."
fi
require_offline
echo "Both brokers preserved protected timestamps. The same account changed them outside containment."
echo "Both brokers preserved the protected ext4 and $protocol canaries with Wazuh offline. The same account persisted mapped and ordinary writes outside containment."
