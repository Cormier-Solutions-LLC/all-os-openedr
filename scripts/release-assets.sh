#!/bin/sh
set -eu

version=${1:?usage: release-assets.sh VERSION OUTPUT_DIRECTORY}
output=${2:?usage: release-assets.sh VERSION OUTPUT_DIRECTORY}
case "$version" in
    *[!a-zA-Z0-9.+-]*|[!0-9]*) printf 'Invalid release version\n' >&2; exit 2 ;;
esac
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p -- "$output"
output=$(CDPATH='' cd -- "$output" && pwd)
cd "$root"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sh scripts/check-preview.sh
sh packaging/debian/build.sh "$version" "$output"
sh scripts/build-arch-container.sh --target artifacts --build-arg "RELEASE_VERSION=$version" \
    --output "type=local,dest=$work/arch"
install -m 0644 "$work/arch/all-os-openedr-$version-1-any.pkg.tar.zst" "$output/"
nautilus="all-os-openedr-nautilus-debian13-amd64-$version.tar.gz"
nautilus_status=0
printf 'Building Debian 13 Nautilus with a 20-minute budget\n'
timeout --kill-after=30s 20m sh scripts/build-nautilus-container.sh --no-cache --progress=plain --target artifacts \
    --build-arg "RELEASE_VERSION=$version" --output "type=local,dest=$work/nautilus" || nautilus_status=$?
if [ "$nautilus_status" -eq 0 ] && test -s "$work/nautilus/$nautilus"; then
    install -m 0644 "$work/nautilus/$nautilus" "$output/"
elif [ "$nautilus_status" -eq 0 ]; then
    printf 'Debian 13 Nautilus bundle unavailable for %s: missing build output\n' "$version" >&2
else
    printf 'Debian 13 Nautilus bundle unavailable for %s: build exited with status %s\n' "$version" "$nautilus_status" >&2
fi
bash_bundle="all-os-openedr-bash-debian13-amd64-$version.tar.gz"
if timeout --kill-after=30s 10m sh scripts/build-bash-container.sh --no-cache --target artifacts \
    --build-arg "RELEASE_VERSION=$version" --output "type=local,dest=$work/bash" &&
    test -s "$work/bash/$bash_bundle"; then
    install -m 0644 "$work/bash/$bash_bundle" "$output/"
else
    printf 'Debian 13 Bash bundle unavailable for %s\n' "$version" >&2
fi
git archive --format=tar.gz --prefix="all-os-openedr-${version}/" \
    --output="$output/all-os-openedr-preview-source-${version}.tar.gz" HEAD \
    LICENSE.md NOTICE.md README.md CHANGELOG.md VERSION .dockerignore all_os_openedr deploy integrations packaging scripts docs/all-os-openedr.md
cp -R deploy/chart "$work/chart"
cp LICENSE.md NOTICE.md "$work/chart/"
helm package "$work/chart" --version "$version" --app-version "$version" --destination "$output"
image="all-os-openedr-manager:$version"
docker build -f deploy/manager.Dockerfile -t "$image" .
docker save --output "$work/image.tar" "$image"
gzip -c "$work/image.tar" > "$output/all-os-openedr-manager-linux-amd64-${version}.tar.gz"
cp NOTICE.md "$output/NOTICE-${version}.md"
cp LICENSE.md "$output/LICENSE-${version}.md"
(cd "$output" && sha256sum -- ./* > "SHA256SUMS-${version}.txt.tmp")
mv -- "$output/SHA256SUMS-${version}.txt.tmp" "$output/SHA256SUMS-${version}.txt"
