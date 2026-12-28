#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    printf 'Usage: sh %s RELEASE_VERSION DEBIAN_BUILD_DIRECTORY OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
version=$1
case "$version" in
    ''|*[!a-zA-Z0-9.+-]*|[!0-9]*) printf 'Invalid release version\n' >&2; exit 2 ;;
esac
build=$(CDPATH= cd -- "$2" && pwd)
output=$(CDPATH= cd -- "$3" && pwd)
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d "$output/.dolphin-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

set -- "$build"/dolphin_*+allosedr*_amd64.changes
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    printf 'Expected exactly one downstream Dolphin changes file\n' >&2
    exit 1
fi
changes=$1
revision=$(sed -n 's/^Version: //p' "$changes")
case "$revision" in
    4:25.04.3-1+deb13u1+allosedr[1-9]*) ;;
    *) printf 'Unexpected downstream Dolphin revision %s\n' "$revision" >&2; exit 1 ;;
esac
patch_revision=${revision##*+allosedr}
case "$patch_revision" in
    *[!0-9]*) printf 'Invalid downstream patch revision\n' >&2; exit 1 ;;
esac
filename_version=${revision#*:}
dsc="$build/dolphin_$filename_version.dsc"
test "$(sed -n 's/^Version: //p' "$dsc")" = "$revision"

stage() {
    file=$1
    expected=$(awk -v name="${file##*/}" '
        /^Checksums-Sha256:$/ { checksums=1; next }
        /^[^ ]/ { checksums=0 }
        checksums && $3 == name { print $1 }
    ' "$changes")
    actual=$(sha256sum -- "$file")
    test "$expected" = "${actual%% *}"
    install -m 0644 "$file" "$2/"
}

mkdir "$work/packages" "$work/source" "$work/licenses"
for file in "$dsc" "$build/dolphin_$filename_version.debian.tar.xz" \
    "$build/dolphin_25.04.3.orig.tar.xz" "$build/dolphin_25.04.3.orig.tar.xz.asc"; do
    stage "$file" "$work/source"
done
dpkg-source -x "$work/source/${dsc##*/}" "$work/verified-source"
test -r "$work/verified-source/debian/patches/openedr-activation.patch"
grep -Fxq openedr-activation.patch "$work/verified-source/debian/patches/series"

for package in dolphin dolphin-data libdolphinvcs6; do
    arch=amd64
    if [ "$package" = dolphin-data ]; then arch=all; fi
    deb="$build/${package}_${filename_version}_$arch.deb"
    test "$(dpkg-deb -f "$deb" Package)" = "$package"
    test "$(dpkg-deb -f "$deb" Version)" = "$revision"
    test "$(dpkg-deb -f "$deb" Architecture)" = "$arch"
    stage "$deb" "$work/packages"
done
dpkg-deb -f "$work/packages/dolphin_${filename_version}_amd64.deb" Depends |
    grep -Fq 'all-os-openedr-graphical-intake-selector (>= 9)'

install -m 0644 "$work/verified-source/debian/copyright" "$work/licenses/Dolphin-copyright"
install -m 0644 "$work/verified-source/debian/openedr-activation.NOTICE" "$work/licenses/OpenEDR-patch-NOTICE"
install -m 0644 "$work/verified-source/debian/openedr-activation.COPYING" "$work/licenses/OpenEDR-patch-GPL-2"
sed 's/\r$//' "$root/NOTICE.md" |
    grep -Fxq 'This software is subject to the terms of the Comodo Available Source License Agreement.'
install -m 0644 "$root/NOTICE.md" "$work/licenses/All-OS-OpenEDR-project-NOTICE.md"
install -m 0644 "$root/LICENSE.md" "$work/licenses/All-OS-OpenEDR-project-LICENSE.md"
name="all-os-openedr-dolphin-debian13-amd64-$version.tar.gz"
(cd "$work" && LC_ALL=C sha256sum packages/* source/* licenses/* > SHA256SUMS)
tar -C "$work" -czf "$work/$name" packages source licenses SHA256SUMS
mv -- "$work/$name" "$output/$name"
