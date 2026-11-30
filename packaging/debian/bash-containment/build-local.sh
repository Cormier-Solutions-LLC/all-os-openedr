#!/bin/sh
set -eu

source=${1:?usage: build-local.sh BASH_5.2.37-2.dsc OUTPUT_DIRECTORY}
output=${2:?usage: build-local.sh BASH_5.2.37-2.dsc OUTPUT_DIRECTORY}
source=$(realpath -e -- "$source")
mkdir -p -- "$output"
output=$(realpath -e -- "$output")
patch=$(realpath -e -- "$(dirname -- "$0")/openedr-execute.patch")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

dpkg-source -x "$source" "$work/source"
test "$(dpkg-parsechangelog -l "$work/source/debian/changelog" -SSource)" = bash
test "$(dpkg-parsechangelog -l "$work/source/debian/changelog" -SVersion)" = 5.2.37-2
patch -d "$work/source" -p1 --fuzz=0 -i "$patch"
mkdir "$work/build"
cd "$work/build"
"$work/source/configure" --without-bash-malloc --disable-nls
make -j "$(nproc)" bash
install -m 0755 bash "$output/all-os-openedr-bash"
