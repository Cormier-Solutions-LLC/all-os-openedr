#!/bin/sh
set -eu

case ${1-} in
    --source-version) printf '%s\n' 5.2.37-2; exit ;;
    --selector-version) printf '%s\n' 1; exit ;;
    --operand-version) printf '%s\n' 1; exit ;;
    --source-policy-version) printf '%s\n' 1; exit ;;
    --startup-policy-version) printf '%s\n' 1; exit ;;
    --python-operand-version) printf '%s\n' 2; exit ;;
    --node-operand-version) printf '%s\n' 1; exit ;;
    --ruby-console-version) printf '%s\n' 1; exit ;;
    --ruby-source-version) printf '%s\n' 1; exit ;;
    --ruby-operand-version) printf '%s\n' 1; exit ;;
    --zsh-operand-version) printf '%s\n' 1; exit ;;
    --zsh-source-version) printf '%s\n' 1; exit ;;
    --php-operand-version) printf '%s\n' 1; exit ;;
    --fish-operand-version) printf '%s\n' 1; exit ;;
    --java-operand-version) printf '%s\n' 1; exit ;;
    --zsh-console-version) printf '%s\n' 1; exit ;;
    --perl-operand-version) printf '%s\n' 1; exit ;;
    --perl-source-version) printf '%s\n' 1; exit ;;
    --node-source-version) printf '%s\n' 3; exit ;;
    --python-command-version) printf '%s\n' 1; exit ;;
    --python-stdin-version) printf '%s\n' 1; exit ;;
    --python-console-version) printf '%s\n' 1; exit ;;
    --python-module-version) printf '%s\n' 1; exit ;;
    --shell-command-version) printf '%s\n' 1; exit ;;
    --shell-stdin-version) printf '%s\n' 1; exit ;;
    --stock-shell-operand-version) printf '%s\n' 1; exit ;;
    --login-shell-version) printf '%s\n' 1; exit ;;
esac
source=${1:?usage: build-local.sh BASH_5.2.37-2.dsc OUTPUT_DIRECTORY}
output=${2:?usage: build-local.sh BASH_5.2.37-2.dsc OUTPUT_DIRECTORY}
source=$(realpath -e -- "$source")
mkdir -p -- "$output"
output=$(realpath -e -- "$output")
recipe=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

dpkg-source -x "$source" "$work/source"
test "$(dpkg-parsechangelog -l "$work/source/debian/changelog" -SSource)" = bash
test "$(dpkg-parsechangelog -l "$work/source/debian/changelog" -SVersion)" = "$(sh "$recipe/build-local.sh" --source-version)"
patch -d "$work/source" -p1 --fuzz=0 -i "$recipe/openedr-execute.patch"
mkdir "$work/build"
cd "$work/build"
"$work/source/configure" --without-bash-malloc --disable-nls
make -j "${OPENEDR_BASH_BUILD_JOBS:-$(nproc)}" bash
install -m 0755 bash "$output/all-os-openedr-bash"
