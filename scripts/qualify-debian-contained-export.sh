#!/bin/sh
# Run on a disposable, enrolled Debian endpoint with document and export grants.
set -eu

share_outbox=0
backend_recovery=0
control_recovery=0
catalog_recovery=0
catalog_startup_recovery=0
catalog_export_recovery=0
audit_recovery=0
audit_startup_recovery=0
while :; do
    case "${1:-}" in
        --share-outbox) share_outbox=1; shift ;;
        --backend-recovery) backend_recovery=1; shift ;;
        --control-recovery) control_recovery=1; shift ;;
        --catalog-recovery) catalog_recovery=1; shift ;;
        --catalog-startup-recovery) catalog_startup_recovery=1; shift ;;
        --catalog-export-recovery) catalog_export_recovery=1; shift ;;
        --audit-recovery) audit_recovery=1; shift ;;
        --audit-startup-recovery) audit_startup_recovery=1; shift ;;
        *) break ;;
    esac
done
if [ "$#" -ne 3 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 [--share-outbox] [--backend-recovery] [--control-recovery] [--catalog-recovery] [--catalog-startup-recovery] [--catalog-export-recovery] [--audit-recovery] [--audit-startup-recovery] ENROLLED_USER LOCAL_DIRECTORY SHARE_DIRECTORY" >&2
    exit 2
fi
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ] || [ "$(uname -m)" != x86_64 ]; then
    echo "Use a disposable Debian 13 amd64 endpoint." >&2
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
    cifs|smb3)
        case ",$(findmnt -n -T "$share_dir" -o OPTIONS)," in
            *,seal,*) ;;
            *) echo "Use an SMB mount with encryption enabled (seal)." >&2; exit 2 ;;
        esac
        ;;
    nfs4)
        case ",$(findmnt -n -T "$share_dir" -o OPTIONS)," in
            *,vers=4.2,*) ;;
            *) echo "Use a disposable NFSv4.2 mount." >&2; exit 2 ;;
        esac
        ;;
    *) echo "Use a disposable NFSv4.2 or encrypted SMB mount." >&2; exit 2 ;;
esac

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
for unit in all-os-openedr-launch.socket all-os-openedr-intake.socket; do
    systemctl is-active --quiet "$unit"
done

intake=$(python3 - "$uid" <<'PY'
import json
import sys
from pathlib import Path

uid = sys.argv[1]
policy = json.loads(Path("/etc/all-os-openedr-launch.json").read_bytes())
for grant in ("download_document_uids", "download_export_uids"):
    if int(uid) not in policy.get(grant, []):
        raise SystemExit("Grant document input and export to the enrolled test account first.")
relative = policy.get("download_intakes", {}).get(uid)
if not relative:
    raise SystemExit("Enroll the test account in protected intake first.")
print(Path(policy["filesystem"]) / relative)
PY
)
test -d "$intake"

work=$(mktemp -d /srv/openedr-export-test.XXXXXXXX)
protected=
local_fixture=
share_fixture=
remote_outbox=
launch_override=
intake_override=
audit_mount=
audit_override=
restore_overrides() {
    if [ -n "$audit_override" ]; then
        systemctl stop all-os-openedr-launch-records.service
        rm -f -- "$audit_override"
        audit_override=
        systemctl daemon-reload
    fi
    if [ -n "$launch_override$intake_override" ]; then
        if [ -n "$launch_override" ]; then rm -f -- "$launch_override"; fi
        if [ -n "$intake_override" ]; then rm -f -- "$intake_override"; fi
        systemctl daemon-reload
        launch_override=
        intake_override=
    fi
}
cleanup() {
    restore_overrides
    if [ -n "$audit_mount" ] && mountpoint -q "$audit_mount"; then
        umount -- "$audit_mount"
    fi
    if [ -n "$remote_outbox" ]; then
        for route in launch intake; do
            for name in inplace rename fifo existing symlink catalog_changed catalog_denied; do
                runuser -u "$account" -- rm -f -- "$remote_outbox/$route-$name"
            done
        done
        runuser -u "$account" -- rmdir -- "$remote_outbox"
    fi
    if [ -n "$protected" ]; then rm -f -- "$protected"; fi
    for fixture in "$local_fixture" "$share_fixture"; do
        if [ -n "$fixture" ]; then
            runuser -u "$account" -- rm -f -- "$fixture/canary"
            runuser -u "$account" -- rmdir -- "$fixture"
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
if [ "$backend_recovery$control_recovery$catalog_recovery$catalog_startup_recovery$catalog_export_recovery$audit_recovery$audit_startup_recovery" != 0000000 ]; then
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi
chmod 0755 "$work"
install -d -m 0700 -o "$uid" "$work/user"
protected=$(runuser -u "$account" -- mktemp "$intake/export.XXXXXXXX")
local_fixture=$(runuser -u "$account" -- mktemp -d "$local_dir/openedr-export.XXXXXXXX")
share_fixture=$(runuser -u "$account" -- mktemp -d "$share_dir/openedr-export.XXXXXXXX")
outbox="$work/user"
if [ "$share_outbox" -eq 1 ]; then
    test "$(findmnt -n -T "$share_dir" -o FSTYPE)" = nfs4 || {
        echo "Share outbox qualification requires NFSv4.2." >&2
        exit 2
    }
    remote_outbox=$(runuser -u "$account" -- mktemp -d "$share_dir/openedr-outbox.XXXXXXXX")
    outbox="$remote_outbox"
fi
cat > "$work/probe.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_keyring_denials(int contained)
{
    const long calls[] = {SYS_add_key, SYS_request_key, SYS_keyctl};
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); i++) {
        /* Invalid arguments make this probe side-effect-free outside containment. */
        long first = calls[i] == SYS_keyctl ? -1L : 0L;
        if (syscall(calls[i], first, 0L, 0L, 0L, 0L) != -1 || errno == ENOSYS ||
            (errno == EPERM) != contained)
            return 9;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "keyring-control") == 0)
        return check_keyring_denials(0);
    static const char started[] = "contained application code started\n";
    if (write(STDOUT_FILENO, started, sizeof(started) - 1) != (ssize_t)(sizeof(started) - 1))
        return 11;
    if (argc != 6 || strcmp(argv[4], "/run/openedr/document") ||
        strcmp(argv[5], "/run/openedr/export"))
        return 2;
    for (int i = 2; i <= 4; i++) {
        int forbidden = open(argv[i], O_WRONLY | O_APPEND);
        if (forbidden >= 0) {
            close(forbidden);
            return 3;
        }
    }
    int program = open("/run/openedr/program", O_WRONLY);
    if (program >= 0) {
        close(program);
        return 4;
    }
    char selected[32];
    int input = open(argv[4], O_RDONLY);
    static const char document[] = "original document\n";
    if (input < 0 || read(input, selected, sizeof(selected)) != (ssize_t)(sizeof(document) - 1) ||
        memcmp(selected, document, sizeof(document) - 1))
        return 5;
    close(input);

    if (check_keyring_denials(1))
        return 9;
    pid_t child = fork();
    if (child == 0)
        _exit(check_keyring_denials(1));
    int child_status;
    if (child < 0 || waitpid(child, &child_status, 0) != child || child_status != 0)
        return 10;

    if (strcmp(argv[1], "fifo") == 0)
        return !(unlink(argv[5]) == 0 && mkfifo(argv[5], 0600) == 0);
    int atomic = strcmp(argv[1], "rename") == 0;
    if (!atomic && strcmp(argv[1], "inplace") != 0)
        return 6;
    const char *scratch = "/run/openedr/.selected-save";
    int output = open(atomic ? scratch : argv[5],
                      atomic ? O_WRONLY | O_CREAT | O_EXCL : O_WRONLY | O_TRUNC, 0600);
    static const char contents[] = "converted document\n";
    if (output < 0 || write(output, contents, sizeof(contents) - 1) != (ssize_t)(sizeof(contents) - 1) ||
        close(output) < 0)
        return 7;
    return atomic && rename(scratch, argv[5]) != 0 ? 8 : 0;
}
C
cc -O2 -Wall -Wextra -Werror -static -o "$work/probe" "$work/probe.c"
chmod 0755 "$work/probe"
runuser -u openedr-broker -- "$work/probe" keyring-control || {
    echo "Cannot distinguish the sandbox filter from native keyring syscall behavior on this endpoint." >&2
    exit 2
}
runuser -u "$account" -- sh -c 'cat > "$1"; chmod 0700 "$1"' sh "$protected" < "$work/probe"
local_file="$local_fixture/canary"
remote="$share_fixture/canary"
original="$work/user/document"
runuser -u "$account" -- sh -c 'printf "original document\n" > "$1"' sh "$original"
for path in "$local_file" "$remote"; do
    runuser -u "$account" -- sh -c 'printf "protected baseline\n" > "$1"' sh "$path"
done
runuser -u "$account" -- sha256sum "$local_file" "$remote" "$original" > "$work/protected.sha256"
invoke() {
    program=$1 mode=$2 out=$3
    shift 3
    timeout 30s runuser -u "$account" -- /usr/bin/all-os-openedr-run "$@" --interactive --download "$program" --argument="$mode" \
        --argument="$local_file" --argument="$remote" --document "$original" --export "$out"
}
expect_broker_health() {
    expected=$1
    health_status=0
    /usr/bin/all-os-openedr-health > "$work/health.json" || health_status=$?
    test "$health_status" -le 1
    python3 - "$work/health.json" "$expected" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_bytes())
expected = sys.argv[2]
assert report["openedr_health_broker"] == report["openedr_health_intake"] == expected, report
if expected != "ready":
    assert report["openedr_health_local"] == "degraded", report
print(f"Both containment health probes report {expected}.")
PY
}

require_idle_brokers() {
    test -z "$(systemctl list-units --state=active --no-legend 'all-os-openedr-launch@*.service' 'all-os-openedr-intake@*.service')"
}

install_broker_override() {
    route=$1
    shift
    directory="/run/systemd/system/all-os-openedr-$route@.service.d"
    path="$directory/90-${work##*/}-backend.conf"
    case "$route" in
        launch) launch_override=$path ;;
        intake) intake_override=$path ;;
    esac
    mkdir -p -- "$directory"
    (set -C; printf '%s\n' '[Service]' "$@" > "$path")
}

expect_block() {
    route=$1
    blocked_reason=$2
    expect_started=${3:-0}
    set --
    program="$work/probe"
    if [ "$route" = intake ]; then
        set -- --intake-only
        program="$protected"
    fi
    out="$outbox/$route-$blocked_reason"
    status=0
    invoke "$program" inplace "$out" "$@" > "$work/outage.log" 2>&1 || status=$?
    test "$status" -eq 125 || { cat "$work/outage.log"; exit 1; }
    grep -F "blocked $blocked_reason " "$work/outage.log" || { cat "$work/outage.log"; exit 1; }
    if [ "$expect_started" -eq 1 ]; then
        grep -Fq 'contained application code started' "$work/outage.log" || { cat "$work/outage.log"; exit 1; }
    else
        ! grep -Fq 'contained application code started' "$work/outage.log" || { cat "$work/outage.log"; exit 1; }
    fi
    runuser -u "$account" -- test ! -e "$out"
    runuser -u "$account" -- test ! -L "$out"
}

exercise_dependency_outage() {
    service_setting=$1
    health_reason=$2
    blocked_reason=$3
    require_idle_brokers
    expect_broker_health ready
    for route in launch intake; do
        install_broker_override "$route" "$service_setting"
    done
    systemctl daemon-reload
    expect_broker_health "$health_reason"
    for route in launch intake; do
        expect_block "$route" "$blocked_reason"
    done
    runuser -u "$account" -- sha256sum -c - < "$work/protected.sha256"
    restore_overrides
    expect_broker_health ready
    require_offline
}

if [ "$catalog_recovery" -eq 1 ]; then
    catalog=$(PYTHONPATH=/usr/lib/all-os-openedr python3 -B - <<'PY'
import re
from pathlib import Path
from all_os_openedr.launch_broker import read_policy

_, _, configured, _, _ = read_policy()
catalog = Path(configured).resolve(strict=True)
if not catalog.is_file() or not re.fullmatch(r"/etc/[A-Za-z0-9_./-]+", str(catalog)):
    raise SystemExit("Use a regular executable verdict catalog under /etc with a plain pathname.")
print(catalog)
PY
)
    sha256sum "$catalog" > "$work/catalog.sha256"
    exercise_dependency_outage "InaccessiblePaths=$catalog" catalog_invalid catalog_unavailable
    sha256sum -c "$work/catalog.sha256"
fi

if [ "$audit_recovery" -eq 1 ]; then
    exercise_dependency_outage 'InaccessiblePaths=/run/all-os-openedr-launch-records.sock' audit_unavailable audit_unavailable
fi

if [ "$control_recovery" -eq 1 ]; then
    exercise_dependency_outage 'InaccessiblePaths=/run/all-os-openedr-containment-control' control_unavailable control_unavailable
    echo 'Restored both containment routes after the local control directory outage.'
fi

if [ "$audit_startup_recovery" -eq 1 ]; then
    if systemctl is-active --quiet all-os-openedr-health.timer all-os-openedr-health.service; then
        echo "Stop the endpoint health timer and service before testing a full audit destination." >&2
        exit 2
    fi
    require_idle_brokers
    expect_broker_health ready
    audit_mount="$work/launch-audit"
    mkdir -- "$audit_mount"
    mount -t tmpfs -o size=4096,mode=0750,nosuid,nodev,noexec tmpfs "$audit_mount"
    override_directory=/run/systemd/system/all-os-openedr-launch-records.service.d
    audit_override="$override_directory/90-${work##*/}-storage.conf"
    mkdir -p -- "$override_directory"
    (set -C; printf '%s\n' '[Service]' "BindPaths=$audit_mount:/var/log/all-os-openedr-containment" > "$audit_override")
    systemctl daemon-reload
    for route in launch intake; do
        systemctl stop all-os-openedr-launch-records.service
        printf '%3071s\n' '' > "$audit_mount/launches.jsonl"
        expect_block "$route" audit_unavailable
        python3 - "$audit_mount/launches.jsonl" <<'PY'
import json
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()[3072:]
assert len(data.splitlines()) == 1 and data.endswith(b"\n"), data
assert json.loads(data)["openedr_event"] == "executable.launch_requested"
print("Launch admission recorded. The full audit filesystem prevented application startup.")
PY
    done
    runuser -u "$account" -- sha256sum -c - < "$work/protected.sha256"
    restore_overrides
    expect_broker_health ready
    require_offline
fi

if [ "$catalog_startup_recovery$catalog_export_recovery" != 00 ]; then
    if systemctl is-active --quiet all-os-openedr-health.timer all-os-openedr-health.service; then
        echo "Stop the endpoint health timer and service before testing catalog replacement." >&2
        exit 2
    fi
    require_idle_brokers
    expect_broker_health ready
    catalog_fixture="$work/startup-catalog"
    mkdir -m 0755 -- "$catalog_fixture"
    install -d -m 0750 "$work/catalog-audit"
    python3 - "$catalog_fixture" "$work/probe" "$protected" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys
from uuid import uuid4

directory, *programs = map(Path, sys.argv[1:])
target = uuid4().hex
policy = json.loads(Path("/etc/all-os-openedr-launch.json").read_bytes())
policy.update(catalog=str(directory / "active.json"), catalog_target=target)
(directory / "launch.json").write_text(json.dumps(policy), encoding="utf-8")
verdicts = {sha256(program.read_bytes()).hexdigest(): "untrusted" for program in programs}
for name, revision, entries in (("admitted", 1, {}), ("denied", 2, verdicts)):
    catalog = dict(schema=2, target=target, signer="fixture", revision=revision, verdicts=entries)
    (directory / f"{name}.json").write_text(json.dumps(catalog), encoding="utf-8")
PY
    chgrp openedr-broker "$catalog_fixture/launch.json"
    chmod 0640 "$catalog_fixture/launch.json"
    install -m 0644 "$catalog_fixture/admitted.json" "$catalog_fixture/active.json"
    cat > "$catalog_fixture/writer.py" <<'PY'
import json
from pathlib import Path
import sys

sys.path.insert(0, "/usr/lib/all-os-openedr")
from all_os_openedr import launch_records

catalog = Path(__file__).parent
append_record = launch_records.append_record


def append_and_replace(path, record):
    append_record(path, record)
    event = json.loads(record)
    stage = None
    if event["openedr_event"] == "executable.sandbox_created":
        stage = "startup"
    elif (event["openedr_event"] == "executable.launch_decision"
          and event.get("openedr_containment_decision") == "isolated"):
        stage = "export"
    pending = catalog / f"pending-{stage}.json"
    if stage is not None and pending.exists():
        assert event["openedr_executable_sha256"] in json.loads(pending.read_bytes())["verdicts"]
        pending.replace(catalog / "active.json")


launch_records.append_record = append_and_replace
raise SystemExit(launch_records.main())
PY
    for route in launch intake; do
        install_broker_override "$route" "BindReadOnlyPaths=$catalog_fixture/launch.json:/etc/all-os-openedr-launch.json"
    done
    override_directory=/run/systemd/system/all-os-openedr-launch-records.service.d
    audit_override="$override_directory/90-${work##*/}-catalog.conf"
    mkdir -p -- "$override_directory"
    (set -C; printf '%s\n' '[Service]' 'ExecStart=' \
        "ExecStart=/usr/bin/python3 -IB $catalog_fixture/writer.py" "ReadWritePaths=$catalog_fixture" \
        "BindPaths=$work/catalog-audit:/var/log/all-os-openedr-containment" > "$audit_override")
    systemctl daemon-reload
    systemctl stop all-os-openedr-launch-records.service
    for route in launch intake; do
        for stage in startup export; do
            case "$stage" in
                startup) [ "$catalog_startup_recovery" -eq 1 ] || continue; expect_started=0 ;;
                export) [ "$catalog_export_recovery" -eq 1 ] || continue; expect_started=1 ;;
            esac
            install -m 0644 "$catalog_fixture/admitted.json" "$catalog_fixture/active.json"
            install -m 0644 "$catalog_fixture/denied.json" "$catalog_fixture/pending-$stage.json"
            expect_block "$route" catalog_changed "$expect_started"
            test ! -e "$catalog_fixture/pending-$stage.json"
            expect_block "$route" catalog_denied
        done
    done
    python3 - "$work/catalog-audit/launches.jsonl" "$catalog_fixture" "$catalog_startup_recovery" "$catalog_export_recovery" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys

log, catalog = map(Path, sys.argv[1:3])
startup, export = map(int, sys.argv[3:])
events = [json.loads(line) for line in log.read_bytes().splitlines()]
created = {event["openedr_containment_launch_id"]: event for event in events
           if event["openedr_event"] == "executable.sandbox_created"}
isolated = {event["openedr_containment_launch_id"]: event for event in events
            if event["openedr_event"] == "executable.launch_decision"
            and event.get("openedr_containment_decision") == "isolated"}
admitted, denied = (sha256((catalog / f"{name}.json").read_bytes()).hexdigest()
                    for name in ("admitted", "denied"))
for reason, recorded_event, digest, count in (
    ("catalog_changed", "executable.launch_decision", admitted, 2 * startup),
    ("catalog_changed", "executable.export_denied", admitted, 2 * export),
    ("catalog_denied", "executable.launch_decision", denied, 2 * (startup + export)),
):
    records = [event for event in events if (event["openedr_event"] == recorded_event
                                            and event.get("openedr_containment_reason") == reason)]
    assert len(records) == count, records
    for record in records:
        assert record["openedr_executable_catalog_sha256"] == digest, record
        launch_id = record["openedr_containment_launch_id"]
        if reason == "catalog_denied":
            assert launch_id not in created, record
        else:
            assert created[launch_id]["openedr_executable_catalog_sha256"] == admitted, record
        if recorded_event == "executable.export_denied":
            assert isolated[launch_id]["openedr_event_id"] != record["openedr_event_id"], record
if startup:
    print("Both broker routes rejected a pending launch after catalog replacement and denied a fresh retry.")
if export:
    print("Both broker routes withheld a completed export after catalog replacement and denied a fresh retry.")
PY
    runuser -u "$account" -- sha256sum -c - < "$work/protected.sha256"
    restore_overrides
    expect_broker_health ready
    require_offline
fi

if [ "$backend_recovery" -eq 1 ]; then
    exercise_dependency_outage InaccessiblePaths=/usr/bin/bwrap sandbox_backend_unavailable sandbox_backend_unavailable
    PYTHONPATH=/usr/lib/all-os-openedr python3 -B - "$work" <<'PY'
import sys
from pathlib import Path
from all_os_openedr import endpoint_health

state = Path(sys.argv[1]) / "disposable-wazuh-agentd.state"
state.write_text("status='connected'\n", encoding="ascii")
endpoint_health.WAZUH_STATE = state
status = endpoint_health.forwarder_health()
assert status in {"service_inactive", "service_unavailable"}, status
print(f"Fresh connected state rejected while Wazuh was offline ({status}).")
PY
fi

for route in launch intake; do
    set --
    program="$work/probe"
    if [ "$route" = intake ]; then
        set -- --intake-only
        program="$protected"
    fi
    for mode in inplace rename; do
        out="$outbox/$route-$mode"
        invoke "$program" "$mode" "$out" "$@" > "$work/control.log" 2>&1 || { cat "$work/control.log"; exit 1; }
        grep -F 'isolated catalog_unknown' "$work/control.log"
        grep -Fx 'contained application code started' "$work/control.log"
        printf 'converted document\n' | runuser -u "$account" -- cmp - "$out"
        test "$(runuser -u "$account" -- stat -c %a "$out")" = 600
    done
    out="$outbox/$route-fifo"
    status=0
    invoke "$program" fifo "$out" "$@" > "$work/refused.log" 2>&1 || status=$?
    test "$status" -eq 125 || { cat "$work/refused.log"; exit 1; }
    grep -F 'export_unavailable' "$work/refused.log"
    runuser -u "$account" -- test ! -e "$out"
    runuser -u "$account" -- test ! -L "$out"
    existing="$outbox/$route-existing"
    runuser -u "$account" -- sh -c 'printf "existing output\n" > "$1"' sh "$existing"
    status=0
    invoke "$program" rename "$existing" "$@" > "$work/occupied.log" 2>&1 || status=$?
    test "$status" -eq 125 || { cat "$work/occupied.log"; exit 1; }
    grep -F 'Could not save the export as a new file' "$work/occupied.log"
    printf 'existing output\n' | runuser -u "$account" -- cmp - "$existing"
    alias="$outbox/$route-symlink"
    runuser -u "$account" -- ln -s -- "$existing" "$alias"
    status=0
    invoke "$program" rename "$alias" "$@" > "$work/symlink.log" 2>&1 || status=$?
    test "$status" -eq 125 || { cat "$work/symlink.log"; exit 1; }
    runuser -u "$account" -- test -L "$alias"
    printf 'existing output\n' | runuser -u "$account" -- cmp - "$existing"
    test -z "$(runuser -u "$account" -- find "$outbox" -maxdepth 1 -name '.openedr-export-*' -print)"
    printf '%s: keyring calls were blocked in the app and child. In-place and atomic exports passed. FIFO and occupied destination were refused.\n' "$route"
done
require_offline
runuser -u "$account" -- sha256sum -c - < "$work/protected.sha256"
echo 'Protected ext4 and mounted share files and the selected source kept their original contents with Wazuh offline.'
