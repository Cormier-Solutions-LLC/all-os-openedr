#!/bin/sh
set -eu

source_version=4:25.04.3-1+deb13u1
package_version=$source_version+allosedr1
selector_version=9
patch_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ "$#" -eq 1 ]; then
    case "$1" in
        --source-version) printf '%s\n' "$source_version"; exit 0 ;;
        --package-version) printf '%s\n' "$package_version"; exit 0 ;;
        --selector-version) printf '%s\n' "$selector_version"; exit 0 ;;
    esac
fi
if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    printf 'Usage: sh %s EXISTING_OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi

output=$(CDPATH= cd -- "$1" && pwd)
work=$(mktemp -d "$output/dolphin-${package_version#*:}.XXXXXX")
cd "$work"
apt-get source "dolphin=$source_version"
cd dolphin-25.04.3
test "$(dpkg-parsechangelog --show-field Version)" = "$source_version"

install -m 0644 "$patch_dir/openedr-activation.patch" debian/patches/
install -m 0644 /usr/share/common-licenses/GPL-2 debian/openedr-activation.COPYING
cat > debian/openedr-activation.NOTICE <<'NOTICE'
The All OS OpenEDR activation patch is licensed under the GNU General Public
License version 2 or later. See openedr-activation.COPYING. Dolphin retains
its upstream source notices and the license information in debian/copyright.
NOTICE
printf '\n%s\n' openedr-activation.patch >> debian/patches/series
printf '%s\n' debian/openedr-activation.COPYING debian/openedr-activation.NOTICE >> debian/dolphin.docs
sed -i "/^Package: dolphin\$/,/^Description:/s/^Depends: /Depends: all-os-openedr, all-os-openedr-graphical-intake-selector (>= $selector_version), /" debian/control
grep -Fq "Depends: all-os-openedr, all-os-openedr-graphical-intake-selector (>= $selector_version)," debian/control

{
    printf 'dolphin (%s) trixie; urgency=medium\n\n' "$package_version"
    printf '  * Check managed file selections with the OpenEDR desktop selector.\n\n'
    printf ' -- All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>  %s\n\n' "$(LC_ALL=C date -R)"
    cat debian/changelog
} > debian/changelog.openedr
mv debian/changelog.openedr debian/changelog

dpkg-buildpackage -sa -us -uc
printf 'Local Debian packages and corresponding source are in %s\n' "$work"
