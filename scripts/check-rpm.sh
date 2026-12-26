#!/bin/sh
# Run inside a disposable Enterprise Linux or Fedora container as root.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fingerprint=
set --
if [ "${OPENEDR_TEST_SIGNED_RPM:-0}" = 1 ]; then
    GNUPGHOME="$work/gnupg"
    export GNUPGHOME
    install -d -m 0700 "$GNUPGHOME"
    trap 'gpgconf --kill gpg-agent; rm -rf -- "$work"' EXIT
    gpg --batch --pinentry-mode loopback --passphrase "" \
        --quick-generate-key "OpenEDR disposable RPM qualification" rsa3072 sign 1d
    fingerprint=$(gpg --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
    test -n "$fingerprint"
    gpg --armor --export "$fingerprint" > "$work/key.asc"
    rpmkeys --import "$work/key.asc"
    set -- --setopt=localpkg_gpgcheck=1
fi
for version in 0.2.0-nightly.20260101.gffffffffffff 0.2.0-nightly.20260101.r.9.gffffffffffff \
    0.2.0-nightly.20260101.r.10.g000000000000 0.2.0; do
    sh "$root/packaging/rpm/build.sh" "$version" "$work"
    expected=$(printf '%s' "$version" | sed 's/-/~/')
    if [ -n "$fingerprint" ]; then
        if [ -n "$(rpm --eval '%{?rhel}')" ]; then
            rpmsign --define "__gpg /usr/bin/gpg" --define "_gpg_name $fingerprint" \
                --addsign "$work"/all-os-openedr-"$version".*.rpm
        else
            rpmsign --define "_openpgp_sign gpg" --addsign --key-id "$fingerprint" \
                "$work"/all-os-openedr-"$version".*.rpm
        fi
    fi
    if rpm -q all-os-openedr >/dev/null 2>&1; then
        dnf -y "$@" upgrade "$work"/all-os-openedr-"$version".*.rpm
    else
        dnf -y "$@" install "$work"/all-os-openedr-"$version".*.rpm
    fi
    test "$(rpm -q --queryformat '%{VERSION} %{ARCH}' all-os-openedr)" = "$expected noarch"
done
cd /usr/lib/all-os-openedr
python=$(sed -n 's/^ExecStart=\([^ ]*\) .*/\1/p' /usr/lib/systemd/system/all-os-openedr.service)
"$python" -B -m all_os_openedr --once --output "$work/events.jsonl"
"$python" -B -c 'import json,sys; assert json.loads(open(sys.argv[1], encoding="utf-8").readline())["openedr_event"] == "process.observed"' "$work/events.jsonl"
cmp "$root/LICENSE.md" /usr/share/licenses/all-os-openedr/LICENSE.md
cmp "$root/NOTICE.md" /usr/share/licenses/all-os-openedr/NOTICE.md
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify /usr/lib/systemd/system/all-os-openedr.service
fi
dnf -y remove all-os-openedr
test ! -e /usr/lib/systemd/system/all-os-openedr.service
