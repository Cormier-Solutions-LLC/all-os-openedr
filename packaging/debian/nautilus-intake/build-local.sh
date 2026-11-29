#!/bin/sh
set -eu

source_version=48.3-2
package_version=$source_version+allosedr1
patch_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    printf 'Usage: sh %s EXISTING_OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
output=$(CDPATH= cd -- "$1" && pwd)
work=$(mktemp -d "$output/nautilus-$package_version.XXXXXX")
cd "$work"
apt-get source "nautilus=$source_version"
cd nautilus-48.3
test "$(dpkg-parsechangelog --show-field Version)" = "$source_version"

install -m 0644 "$patch_dir/openedr-intake.patch" debian/patches/
install -m 0644 "$patch_dir/COPYING.LIB" debian/openedr-intake.COPYING.LIB
printf '\n%s\n' openedr-intake.patch >> debian/patches/series
printf '\n%s\n' debian/openedr-intake.COPYING.LIB >> debian/nautilus.docs
sed -i '/^Package: nautilus$/,/^Description:/s/^Depends: /Depends: all-os-openedr, /' debian/control
{
    printf 'nautilus (%s) trixie; urgency=medium\n\n' "$package_version"
    printf '  * Route enrolled local file activation to the OpenEDR intake.\n\n'
    printf ' -- All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>  %s\n\n' "$(LC_ALL=C date -R)"
    cat debian/changelog
} > debian/changelog.openedr
mv debian/changelog.openedr debian/changelog

# The build tests use temporary local fixtures and a private XDG runtime directory.
GIO_USE_VFS=local dpkg-buildpackage -us -uc
printf 'Local Debian packages and corresponding source are in %s\n' "$work"
