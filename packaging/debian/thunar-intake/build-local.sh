#!/bin/sh
set -eu

source_version=4.20.2-1+deb13u1
package_version=$source_version+allosedr1
patch_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if [ "${1-}" = --source-version ] && [ "$#" -eq 1 ]; then
    printf '%s\n' "$source_version"
    exit 0
fi
if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    printf 'Usage: sh %s EXISTING_OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi

output=$(CDPATH='' cd -- "$1" && pwd)
work=$(mktemp -d "$output/thunar-$package_version.XXXXXX")
cd "$work"
apt-get source "thunar=$source_version"
cd thunar-4.20.2
test "$(dpkg-parsechangelog --show-field Version)" = "$source_version"

install -m 0644 "$patch_dir/openedr-activation.patch" debian/patches/
install -m 0644 /usr/share/common-licenses/GPL-2 debian/openedr-activation.COPYING
cat > debian/openedr-activation.NOTICE <<'NOTICE'
The All OS OpenEDR activation patch is licensed under GPL-2.0-or-later.
Thunar retains the upstream notices and licenses listed in debian/copyright.
NOTICE
printf '\n%s\n' openedr-activation.patch >> debian/patches/series
printf '%s\n' debian/openedr-activation.COPYING debian/openedr-activation.NOTICE >> debian/thunar.docs
sed -i '/^Package: thunar$/,/^Description:/s/^Depends: /Depends: all-os-openedr, all-os-openedr-graphical-intake-selector (>= 9), xfce4-terminal, /' debian/control
grep -Fq 'Depends: all-os-openedr, all-os-openedr-graphical-intake-selector (>= 9), xfce4-terminal,' debian/control

{
    printf 'thunar (%s) trixie; urgency=medium\n\n' "$package_version"
    printf '  * Check managed file selections with the OpenEDR activation selector.\n\n'
    printf ' -- All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>  %s\n\n' "$(LC_ALL=C date -R)"
    cat debian/changelog
} > debian/changelog.openedr
mv debian/changelog.openedr debian/changelog

dpkg-buildpackage -sa -us -uc
printf 'Local Debian packages and corresponding source are in %s\n' "$work"
