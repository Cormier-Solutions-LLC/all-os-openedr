#!/bin/sh
set -eu

if [ "$#" -ne 3 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage: sudo sh $0 ENROLLED_USER CONTROL_USER EXECUTABLE_DIRECTORY" >&2
    exit 2
fi
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ]; then
    echo "Use a disposable Debian 13 endpoint" >&2
    exit 2
fi

enrolled=$1
control=$2
enrolled_uid=$(id -u -- "$enrolled")
control_uid=$(id -u -- "$control")
test "$enrolled_uid" -ne 0
test "$control_uid" -ne 0
test "$enrolled_uid" -ne "$control_uid"
directory=$(realpath -e -- "$3")
test -d "$directory"
mount_options=$(findmnt -n -T "$directory" -o OPTIONS)
case ",$mount_options," in
    *,noexec,*) echo "Use a mount that permits native execution for this check" >&2; exit 2 ;;
esac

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

work=$(mktemp -d -- "$directory/openedr-account.XXXXXXXX")
cleanup() {
    rm -f -- "$work/executable-probe" "$work/mapping-probe"
    rmdir -- "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
cp -- /usr/bin/true "$work/executable-probe"
cp -- /usr/bin/true "$work/mapping-probe"
chown -- "$enrolled_uid" "$work/executable-probe" "$work/mapping-probe"
chmod 0755 "$work/executable-probe" "$work/mapping-probe"

runuser -u "$control" -- "$work/executable-probe"
runuser -u "$enrolled" -- /usr/bin/true
runuser -u "$enrolled" -- cmp -- /usr/bin/true "$work/executable-probe"
if runuser -u "$enrolled" -- "$work/executable-probe"; then
    echo "The enrolled account executed its unsigned file" >&2
    exit 1
fi

check_mapping() {
    runuser -u "$1" -- /usr/bin/python3 -I - "$work/mapping-probe" "$2" <<'PY'
import errno
import mmap
import sys

path, expected = sys.argv[1:]
with open(path, "rb") as executable:
    try:
        mapping = mmap.mmap(executable.fileno(), 0, flags=mmap.MAP_PRIVATE,
                            prot=mmap.PROT_READ | mmap.PROT_EXEC)
    except OSError as error:
        if expected != "denied" or error.errno not in {errno.EACCES, errno.EPERM}:
            raise
    else:
        mapping.close()
        if expected != "allowed":
            raise SystemExit("The enrolled account mapped its unsigned file as executable")
PY
}
check_mapping "$control" allowed
check_mapping "$enrolled" denied
require_offline
echo "The enrolled account could read its unsigned executable and run the administrator-owned tool."
echo "Direct execution and executable mapping of its unsigned files were denied with Wazuh offline."
echo "The control account could execute and map the same unsigned files."
