#!/bin/sh
# Run as root on a disposable, enrolled Debian 13 amd64 endpoint.
set -eu

if [ "$#" -ne 1 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 ENROLLED_USER" >&2
    exit 2
fi
. /etc/os-release
test "$ID:$VERSION_ID:$(uname -m)" = debian:13:x86_64
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
account=$1
uid=$(id -u -- "$account")
test "$uid" -ne 0
slice=system-openedr.slice
cgroup=/sys/fs/cgroup/system.slice/$slice

require_offline() {
    for unit in wazuh-agent.service wazuh-manager.service; do
        state=$(systemctl show -p ActiveState --value "$unit")
        case "$state" in
            inactive|failed) ;;
            *) echo "Expected $unit offline, observed $state." >&2; return 2 ;;
        esac
    done
}
require_offline
systemctl is-active --quiet all-os-openedr-launch.socket
systemctl is-active --quiet all-os-openedr-intake.socket
test -z "$(systemctl list-units --state=active --no-legend 'all-os-openedr-launch@*.service' 'all-os-openedr-intake@*.service')"
intake=$(python3 - "$uid" <<'PY'
import json
import sys
from pathlib import Path

policy = json.loads(Path("/etc/all-os-openedr-launch.json").read_bytes())
uid = sys.argv[1]
assert int(uid) in policy.get("download_uids", [])
print(Path(policy["filesystem"]) / policy["download_intakes"][uid])
PY
)

work=$(mktemp -d /srv/openedr-budget-test.XXXXXXXX)
protected=
limit_installed=0
limit_file=/run/systemd/system/$slice.d/90-openedr-budget-fixture.conf
cleanup() {
    if [ "$limit_installed" -eq 1 ]; then
        rm -f -- "$limit_file"
        systemctl daemon-reload
        systemctl restart "$slice"
    fi
    if [ -n "$protected" ]; then runuser -u "$account" -- rm -f -- "$protected"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
protected=$(runuser -u "$account" -- mktemp "$intake/budget.XXXXXXXX")
cat > "$work/probe.c" <<'C'
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (strcmp(argv[1], "control") == 0)
        return puts("control completed") < 0;
    int hold = strcmp(argv[1], "hold") == 0;
    if (!hold && strcmp(argv[1], "allocate") != 0)
        return 2;
    const size_t bytes = 56 * 1024 * 1024;
    volatile char *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED)
        return 3;
    for (size_t i = 0; i < bytes; i += 4096)
        pages[i] = 1;
    puts("allocation ready");
    fflush(stdout);
    if (hold) {
        char release;
        return read(STDIN_FILENO, &release, 1) != 1;
    }
    return 0;
}
C
cc -O2 -Wall -Wextra -Werror -static -o "$work/probe" "$work/probe.c"
chmod 0755 "$work/probe"
runuser -u "$account" -- sh -c 'cat > "$1"; chmod 0700 "$1"' sh "$protected" < "$work/probe"

systemctl start "$slice"
test "$(cat "$cgroup/cpu.weight")" = 50
test "$(cat "$cgroup/memory.swap.max")" = 0
test "$(cat "$cgroup/pids.max")" = 192
high=$(cat "$cgroup/memory.high")
maximum=$(cat "$cgroup/memory.max")
test "$high" -lt "$maximum"
test "$maximum" -gt $((112 * 1024 * 1024))
systemctl show "$slice" -p MemoryHigh -p MemoryMax -p MemorySwapMax -p TasksMax -p CPUWeight
# Use a small temporary cap so the test never needs to pressure the host.
mkdir -p -- "${limit_file%/*}"
(set -C; printf '[Slice]\nMemoryHigh=112M\nMemoryMax=112M\n' > "$limit_file")
limit_installed=1
systemctl daemon-reload
systemctl restart "$slice"
test "$(cat "$cgroup/memory.max")" -eq $((112 * 1024 * 1024))
for broker in launch intake; do
    test "$(systemctl show "all-os-openedr-$broker@fixture.service" -p Slice --value)" = "$slice"
done

invoke() {
    route=$1 operation=$2 deadline=$3
    set --
    app="$work/probe"
    if [ "$route" = intake ]; then
        set -- --intake-only
        app="$protected"
    fi
    timeout "$deadline" runuser -u "$account" -- /usr/bin/all-os-openedr-run "$@" --interactive \
        --download "$app" --argument="$operation"
}
kills_before=$(awk '$1=="oom_kill" {print $2}' "$cgroup/memory.events")
mkfifo "$work/hold"
exec 3<>"$work/hold"
invoke launch hold 75s <&3 >"$work/launch.log" 2>&1 &
launch=$!
ready=0
for second in 1 2 3 4 5 6 7 8 9 10; do
    if grep -Fq 'allocation ready' "$work/launch.log"; then ready=1; break; fi
    kill -0 "$launch" 2>/dev/null || break
    sleep 1
done
test "$ready" -eq 1 || { cat "$work/launch.log"; exit 1; }
test "$(cat "$cgroup/memory.current")" -ge $((56 * 1024 * 1024))
invoke intake allocate 45s </dev/null >"$work/intake.log" 2>&1 &
intake_process=$!
launch_status=0
intake_status=0
wait "$intake_process" || intake_status=$?
printf '.' >&3
exec 3>&-
wait "$launch" || launch_status=$?
cat "$work/launch.log" "$work/intake.log"
test "$launch_status" -ne 124 && test "$intake_status" -ne 124
test "$launch_status" -ne 0 || test "$intake_status" -ne 0
kills_after=$(awk '$1=="oom_kill" {print $2}' "$cgroup/memory.events")
test "$kills_after" -gt "$kills_before"
echo "Shared containment memory limit recorded a cgroup OOM kill."

for broker in launch intake; do
    invoke "$broker" control 30s </dev/null >"$work/$broker-control.log" 2>&1 || { cat "$work/$broker-control.log"; exit 1; }
    grep -F 'control completed' "$work/$broker-control.log"
    grep -F 'isolated catalog_unknown' "$work/$broker-control.log"
done
rm -f -- "$limit_file"
systemctl daemon-reload
systemctl restart "$slice"
limit_installed=0
test "$(cat "$cgroup/memory.high")" = "$high"
test "$(cat "$cgroup/memory.max")" = "$maximum"
require_offline
echo "Both containment brokers recovered while Wazuh remained offline."
