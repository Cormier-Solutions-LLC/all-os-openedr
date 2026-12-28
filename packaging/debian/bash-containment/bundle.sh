#!/bin/sh
set -eu

version=${1:?usage: bundle.sh RELEASE_VERSION BASH_DSC OUTPUT_DIRECTORY}
dsc=${2:?usage: bundle.sh RELEASE_VERSION BASH_DSC OUTPUT_DIRECTORY}
output=${3:?usage: bundle.sh RELEASE_VERSION BASH_DSC OUTPUT_DIRECTORY}
case "$version" in
    *[!a-zA-Z0-9.+-]*|[!0-9]*) printf 'Invalid release version\n' >&2; exit 2 ;;
esac
package_version=$(printf '%s' "$version" | sed 's/-/~/')
dpkg --validate-version "$package_version"
test "$(dpkg --print-architecture)" = amd64

recipe=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output=$(CDPATH='' cd -- "$output" && pwd)
source_version=$(sh "$recipe/build-local.sh" --source-version)
selector_version=$(sh "$recipe/build-local.sh" --selector-version)
operand_version=$(sh "$recipe/build-local.sh" --operand-version)
source_policy_version=$(sh "$recipe/build-local.sh" --source-policy-version)
startup_policy_version=$(sh "$recipe/build-local.sh" --startup-policy-version)
python_operand_version=$(sh "$recipe/build-local.sh" --python-operand-version)
node_operand_version=$(sh "$recipe/build-local.sh" --node-operand-version)
perl_operand_version=$(sh "$recipe/build-local.sh" --perl-operand-version)
ruby_operand_version=$(sh "$recipe/build-local.sh" --ruby-operand-version)
zsh_operand_version=$(sh "$recipe/build-local.sh" --zsh-operand-version)
zsh_source_version=$(sh "$recipe/build-local.sh" --zsh-source-version)
fish_operand_version=$(sh "$recipe/build-local.sh" --fish-operand-version)
php_operand_version=$(sh "$recipe/build-local.sh" --php-operand-version)
java_operand_version=$(sh "$recipe/build-local.sh" --java-operand-version)
zsh_console_version=$(sh "$recipe/build-local.sh" --zsh-console-version)
ruby_source_version=$(sh "$recipe/build-local.sh" --ruby-source-version)
ruby_console_version=$(sh "$recipe/build-local.sh" --ruby-console-version)
perl_source_version=$(sh "$recipe/build-local.sh" --perl-source-version)
node_source_version=$(sh "$recipe/build-local.sh" --node-source-version)
python_command_version=$(sh "$recipe/build-local.sh" --python-command-version)
python_stdin_version=$(sh "$recipe/build-local.sh" --python-stdin-version)
python_console_version=$(sh "$recipe/build-local.sh" --python-console-version)
python_module_version=$(sh "$recipe/build-local.sh" --python-module-version)
shell_command_version=$(sh "$recipe/build-local.sh" --shell-command-version)
shell_stdin_version=$(sh "$recipe/build-local.sh" --shell-stdin-version)
stock_shell_operand_version=$(sh "$recipe/build-local.sh" --stock-shell-operand-version)
login_shell_version=$(sh "$recipe/build-local.sh" --login-shell-version)
name=all-os-openedr-bash
work=$(mktemp -d "$output/.bash-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
bundle="$work/bundle"
stage="$work/package"
docs="usr/share/doc/$name"
install -d "$stage/DEBIAN" "$stage/usr/bin" "$stage/$docs" "$stage/usr/share/debianutils/shells.d" "$work/debian" \
    "$bundle/packages" "$bundle/source" "$bundle/licenses"
printf '%s\n' /usr/bin/all-os-openedr-bash > "$stage/usr/share/debianutils/shells.d/$name"

cat > "$stage/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -eu
case "$1" in
    remove|deconfigure)
        accounts=$(awk -F: '$7 == "/usr/bin/all-os-openedr-bash" || $7 == "/bin/all-os-openedr-bash" { print $1 }' \
            "${DPKG_ROOT:-}/etc/passwd")
        if [ -n "$accounts" ]; then
            printf '%s\n' 'Restore these local accounts to stock Bash before removing all-os-openedr-bash.' "$accounts" >&2
            exit 1
        fi
        ;;
esac
SH
chmod 0755 "$stage/DEBIAN/prerm"

source_dir=$(CDPATH='' cd -- "$(dirname -- "$dsc")" && pwd)
test "${dsc##*/}" = "bash_$source_version.dsc"
for archive in "bash_$source_version.dsc" "bash_${source_version%-*}.orig.tar.xz" "bash_$source_version.debian.tar.xz"; do
    install -m 0644 "$source_dir/$archive" "$bundle/source/"
done
install -m 0644 "$recipe/build-local.sh" "$recipe/bundle.sh" "$recipe/openedr-execute.patch" "$bundle/source/"
install -m 0644 "$recipe/COPYING" "$recipe/NOTICE" "$recipe/Dockerfile" "$bundle/source/"
sh "$bundle/source/build-local.sh" "$bundle/source/${dsc##*/}" "$stage/usr/bin"
dpkg-source -x "$bundle/source/${dsc##*/}" "$work/debian-source"
cmp "$recipe/COPYING" "$work/debian-source/COPYING"
install -m 0644 "$work/debian-source/debian/copyright" "$stage/$docs/copyright"
install -m 0644 "$recipe/COPYING" "$recipe/NOTICE" "$stage/$docs/"
install -m 0644 "$stage/$docs/"* "$bundle/licenses/"

cat > "$work/debian/control" <<EOF
Source: $name
Section: shells
Priority: optional
Maintainer: All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>

Package: $name
Architecture: amd64
Description: Opt-in Bash for Debian 13 application containment
EOF
shlib_depends=$(cd "$work" && dpkg-shlibdeps -O -e "$stage/usr/bin/$name")
case "$shlib_depends" in
    shlibs:Depends=libc6*) ;;
    *) printf 'Bash runtime dependencies were not resolved\n' >&2; exit 1 ;;
esac
cat > "$stage/DEBIAN/control" <<EOF
Package: $name
Version: $package_version
Architecture: amd64
Section: shells
Priority: optional
Maintainer: All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>
Depends: ${shlib_depends#shlibs:Depends=}, all-os-openedr-shell-selector (= $selector_version), all-os-openedr-shell-operands (= $operand_version), all-os-openedr-shell-source-policy (= $source_policy_version), all-os-openedr-shell-startup-policy (= $startup_policy_version), all-os-openedr-shell-python-operand (= $python_operand_version), all-os-openedr-shell-node-operand (= $node_operand_version), all-os-openedr-shell-perl-operand (= $perl_operand_version), all-os-openedr-shell-ruby-operand (= $ruby_operand_version), all-os-openedr-shell-zsh-operand (= $zsh_operand_version), all-os-openedr-shell-zsh-source (= $zsh_source_version), all-os-openedr-shell-zsh-console (= $zsh_console_version), all-os-openedr-shell-java-operand (= $java_operand_version), all-os-openedr-shell-fish-operand (= $fish_operand_version), all-os-openedr-shell-php-operand (= $php_operand_version), all-os-openedr-shell-ruby-source (= $ruby_source_version), all-os-openedr-shell-ruby-console (= $ruby_console_version), all-os-openedr-shell-perl-source (= $perl_source_version), all-os-openedr-shell-node-source (= $node_source_version), all-os-openedr-shell-python-command (= $python_command_version), all-os-openedr-shell-python-stdin (= $python_stdin_version), all-os-openedr-shell-python-console (= $python_console_version), all-os-openedr-shell-python-module (= $python_module_version), all-os-openedr-shell-command (= $shell_command_version), all-os-openedr-shell-stdin (= $shell_stdin_version), all-os-openedr-stock-shell-operand (= $stock_shell_operand_version), all-os-openedr-login-shell (= $login_shell_version)
Description: Opt-in Bash for Debian 13 application containment
 Use all-os-openedr-bash to route enrolled direct launches to All OS OpenEDR.
EOF
deb="$bundle/packages/${name}_${version}_amd64.deb"
dpkg-deb --root-owner-group --build "$stage" "$deb"
test "$(dpkg-deb -f "$deb" Version)" = "$package_version"
dpkg-deb -x "$deb" "$work/smoke"
"$work/smoke/usr/bin/$name" --noprofile --norc -c 'test "$BASH_VERSION" != "" && /usr/bin/true'
cmp "$stage/usr/share/debianutils/shells.d/$name" "$work/smoke/usr/share/debianutils/shells.d/$name"
dpkg-deb --control "$deb" "$work/smoke/DEBIAN"
mkdir "$work/smoke/etc"
printf '%s\n' 'alex:x:1000:1000::/home/alex:/usr/bin/all-os-openedr-bash' > "$work/smoke/etc/passwd"
if DPKG_ROOT="$work/smoke" "$work/smoke/DEBIAN/prerm" remove 2> "$work/removal.log"; then
    printf '%s\n' 'Bash removal must refuse while assigned as a login shell' >&2
    exit 1
fi
grep -Fx alex "$work/removal.log"
DPKG_ROOT="$work/smoke" "$work/smoke/DEBIAN/prerm" upgrade
printf '%s\n' 'alex:x:1000:1000::/home/alex:/bin/bash' > "$work/smoke/etc/passwd"
DPKG_ROOT="$work/smoke" "$work/smoke/DEBIAN/prerm" remove

asset="$name-debian13-amd64-$version.tar.gz"
(cd "$bundle" && LC_ALL=C sha256sum packages/* source/* licenses/* > SHA256SUMS)
tar -C "$bundle" -czf "$work/$asset" packages source licenses SHA256SUMS
mv -- "$work/$asset" "$output/$asset"
