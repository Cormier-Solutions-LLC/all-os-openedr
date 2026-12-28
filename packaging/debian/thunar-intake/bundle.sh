#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    printf 'Usage: sh %s RELEASE_VERSION DEBIAN_BUILD_OUTPUT OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
version=$1
case "$version" in
    *[!a-zA-Z0-9.+-]*|[!0-9]*|'') printf 'Invalid release version\n' >&2; exit 2 ;;
esac
build=$(CDPATH='' cd -- "$2" && pwd)
output=$(CDPATH='' cd -- "$3" && pwd)
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
work=$(mktemp -d "$output/.thunar-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

set -- "$build"/source/thunar_*+allosedr*_amd64.changes
test "$#" -eq 1 && test -f "$1"
changes=$1
source_version=$(sh "$here/build-local.sh" --source-version)
revision=$(sed -n 's/^Version: //p' "$changes")
case "$revision" in
    "$source_version"+allosedr[1-9]*) ;;
    *) printf 'Unexpected downstream Thunar revision %s\n' "$revision" >&2; exit 1 ;;
esac
case "${revision##*+allosedr}" in *[!0-9]*) exit 1 ;; esac
dsc="$build/source/thunar_$revision.dsc"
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
for file in "$dsc" "$build/source/thunar_$revision.debian.tar.xz" \
    "$build/source/thunar_${source_version%%-*}.orig.tar.bz2"; do
    stage "$file" "$work/source"
done
dpkg-source -x "$work/source/${dsc##*/}" "$work/verified-source"
cmp "$work/verified-source/debian/patches/openedr-activation.patch" "$here/openedr-activation.patch"
grep -Fxq openedr-activation.patch "$work/verified-source/debian/patches/series"

for package in thunar thunar-data libthunarx-3-0; do
    arch=amd64
    if [ "$package" = thunar-data ]; then arch=all; fi
    deb="$build/packages/${package}_${revision}_$arch.deb"
    test "$(dpkg-deb -f "$deb" Package)" = "$package"
    test "$(dpkg-deb -f "$deb" Version)" = "$revision"
    test "$(dpkg-deb -f "$deb" Architecture)" = "$arch"
    stage "$deb" "$work/packages"
done
dpkg-deb -f "$work/packages/thunar_${revision}_amd64.deb" Depends |
    grep -Fq 'all-os-openedr-file-manager-selector (>= 2)'

install -m 0644 "$work/verified-source/debian/copyright" "$work/licenses/Thunar-copyright"
install -m 0644 "$work/verified-source/debian/openedr-activation.NOTICE" "$work/licenses/OpenEDR-patch-NOTICE"
install -m 0644 "$work/verified-source/debian/openedr-activation.COPYING" "$work/licenses/OpenEDR-patch-GPL-2"
sed 's/\r$//' "$root/NOTICE.md" |
    grep -Fxq 'This software is subject to the terms of the Comodo Available Source License Agreement.'
install -m 0644 "$root/NOTICE.md" "$work/licenses/All-OS-OpenEDR-project-NOTICE.md"
install -m 0644 "$root/LICENSE.md" "$work/licenses/All-OS-OpenEDR-project-LICENSE.md"
name="all-os-openedr-thunar-debian13-amd64-$version.tar.gz"
(cd "$work" && LC_ALL=C sha256sum packages/* source/* licenses/* > SHA256SUMS)
tar -C "$work" -czf "$work/$name" packages source licenses SHA256SUMS
mv -- "$work/$name" "$output/$name"
