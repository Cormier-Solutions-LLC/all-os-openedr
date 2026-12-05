#!/bin/sh
# Use only on a clean, disposable Ubuntu VM. The finish phase purges the package.
set -eu

if [ "$(id -u)" -ne 0 ] || [ "$#" -lt 2 ]; then
    echo "Usage: sudo sh $0 prepare STATE_DIR OLD_DEB NEW_DEB | finish STATE_DIR" >&2
    exit 2
fi
. /etc/os-release
test "$ID" = ubuntu
case "$VERSION_ID" in 22.04|24.04|26.04) ;; *) exit 2 ;; esac
test "$(cat /proc/1/comm)" = systemd
test "$(stat -c '%u:%a' "$2")" = 0:700
test -d "$2" && test ! -L "$2"
unit=all-os-openedr.service
state=$2
boot=/proc/sys/kernel/random/boot_id
log=/var/log/all-os-openedr/events.jsonl

verify_observation() {
    attempts=0
    until service_pid=$(systemctl show -p MainPID --value "$unit") &&
        test "$service_pid" -gt 0 &&
        awk '/^Uid:/ { if ($2 == 0) exit 1; uid = 1 }
             /^CapEff:/ { if ($2 !~ /^0+$/) exit 1; caps = 1 }
             /^NoNewPrivs:/ { if ($2 != 1) exit 1; privs = 1 }
             END { if (!(uid && caps && privs)) exit 1 }' "/proc/$service_pid/status" 2>/dev/null &&
        systemctl is-active --quiet "$unit"
    do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 15 ]; then
            echo "$1: collector did not reach the expected active, unprivileged state" >&2
            return 1
        fi
        sleep 1
    done
    python3 -B - "$log" "$1" <<'PY'
import ctypes
import json
import os
from pathlib import Path
import signal
import sys
import time

log = Path(sys.argv[1])
label = sys.argv[2]
offset = log.stat().st_size if log.exists() else 0
# Set comm before forking so the collector cannot sample the child under Python's name.
if ctypes.CDLL(None).prctl(15, b"oedr-ubuntu", 0, 0, 0) != 0:
    raise SystemExit("could not set the probe process name")
probe_pid = os.fork()
if probe_pid == 0:
    time.sleep(45)
    os._exit(0)

try:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if log.exists():
            with log.open("rb") as stream:
                stream.seek(offset)
                lines = stream.read().splitlines()
            for line in lines:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (event.get("openedr_pid") == probe_pid and event.get("openedr_process") == "oedr-ubuntu"
                        and event.get("openedr_event") == "process.observed"
                        and event.get("openedr_source") == "all-os-openedr"):
                    print(f"{label}: {event['openedr_event_id']}")
                    sys.exit(0)
        time.sleep(.25)
    raise SystemExit(f"{label}: no matching observation")
finally:
    try:
        os.kill(probe_pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    os.waitpid(probe_pid, 0)
PY
    test "$(stat -c '%a' "$log")" = 640
}

case "$1" in
    prepare)
        test "$#" -eq 4
        test ! -e "$state/version" && test ! -e "$state/boot"
        test "$(dpkg-query -W -f='${db:Status-Status}' all-os-openedr 2>/dev/null || true)" != installed
        for file in "$3" "$4"; do
            test "$(dpkg-deb --field "$file" Package)" = all-os-openedr
        done
        previous=$(dpkg-deb --field "$3" Version)
        target=$(dpkg-deb --field "$4" Version)
        dpkg --compare-versions "$target" gt "$previous"
        dpkg -i "$3"
        if systemctl is-active --quiet "$unit"; then
            echo "The collector started before explicit enablement." >&2
            exit 1
        fi
        systemctl enable --now "$unit"
        verify_observation clean-install > "$state/first-event"
        cat "$state/first-event"
        invocation=$(systemctl show -p InvocationID --value "$unit")
        dpkg -i "$4"
        test "$(dpkg-query -W -f='${Version}' all-os-openedr)" = "$target"
        test "$invocation" != "$(systemctl show -p InvocationID --value "$unit")"
        systemctl is-enabled --quiet "$unit"
        verify_observation upgraded
        systemctl restart "$unit"
        verify_observation restarted
        printf '%s\n' "$target" > "$state/version"
        cat "$boot" > "$state/boot"
        printf 'Ready for VM reboot on Ubuntu %s %s.\n' "$VERSION_ID" "$(uname -m)"
        ;;
    finish)
        test "$#" -eq 2
        test "$(cat "$state/boot")" != "$(cat "$boot")"
        test "$(dpkg-query -W -f='${Version}' all-os-openedr)" = "$(cat "$state/version")"
        systemctl is-enabled --quiet "$unit"
        verify_observation rebooted
        dpkg --purge all-os-openedr
        test "$(systemctl show -p LoadState --value "$unit")" = not-found
        event_id=$(cut -d' ' -f2 "$state/first-event")
        test "${#event_id}" -eq 64
        grep -Fq -- "$event_id" "$log"
        printf 'Ubuntu %s %s passed clean install, upgrade, service restart, reboot, purge, and log retention.\n' \
            "$VERSION_ID" "$(uname -m)"
        ;;
    *) exit 2 ;;
esac
