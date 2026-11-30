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
patch_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$output/.nautilus-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

source_version=$(sh "$patch_dir/build-local.sh" --source-version)
revision=$(sh "$patch_dir/build-local.sh" --package-version)
selector_version=$(sh "$patch_dir/build-local.sh" --selector-version)
dsc="$build/nautilus_$revision.dsc"
test "$(sed -n 's/^Version: //p' "$dsc")" = "$revision"
orig="nautilus_${source_version%-*}.orig.tar.xz"
debian="nautilus_$revision.debian.tar.xz"
changes="$build/nautilus_${revision}_amd64.changes"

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
for file in "$dsc" "$build/$orig" "$build/$debian"; do
    stage "$file" "$work/source"
done
dpkg-source -x "$work/source/${dsc##*/}" "$work/verified-source"
cmp "$patch_dir/openedr-intake.patch" "$work/verified-source/debian/patches/openedr-intake.patch"
cmp "$patch_dir/COPYING.LIB" "$work/verified-source/debian/openedr-intake.COPYING.LIB"

for package in nautilus nautilus-data libnautilus-extension4; do
    arch=amd64
    if [ "$package" = nautilus-data ]; then arch=all; fi
    deb="$build/${package}_${revision}_$arch.deb"
    test "$(dpkg-deb -f "$deb" Package)" = "$package"
    test "$(dpkg-deb -f "$deb" Version)" = "$revision"
    test "$(dpkg-deb -f "$deb" Architecture)" = "$arch"
    stage "$deb" "$work/packages"
done
dpkg-deb -f "$build/nautilus_${revision}_amd64.deb" Depends |
    grep -Fq "all-os-openedr-graphical-intake-selector (>= $selector_version)"

install -m 0644 "$work/verified-source/debian/copyright" "$work/licenses/Nautilus-copyright"
install -m 0644 "$work/verified-source/debian/openedr-intake.NOTICE" "$work/licenses/OpenEDR-patch-NOTICE"
install -m 0644 "$patch_dir/COPYING.LIB" "$work/licenses/LGPL-2"
install -m 0644 /usr/share/common-licenses/GPL-3 "$work/licenses/GPL-3"

name="all-os-openedr-nautilus-debian13-amd64-$version.tar.gz"
(cd "$work" && LC_ALL=C sha256sum packages/* source/* licenses/* > SHA256SUMS)
tar -C "$work" -czf "$work/$name" packages source licenses SHA256SUMS
mv -- "$work/$name" "$output/$name"
