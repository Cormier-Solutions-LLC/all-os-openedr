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
nautilus_pid=
dolphin_pid=
thunar_pid=
cleanup() {
    for pid in "$nautilus_pid" "$dolphin_pid" "$thunar_pid"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
sh scripts/check-preview.sh
sh packaging/debian/build.sh "$version" "$output"
nautilus="all-os-openedr-nautilus-debian13-amd64-$version.tar.gz"
printf 'Building Debian 13 Nautilus with a 35-minute budget\n'
timeout --kill-after=30s 35m sh scripts/build-nautilus-container.sh --no-cache --progress=plain --target artifacts \
    --build-arg "RELEASE_VERSION=$version" --output "type=local,dest=$work/nautilus" \
    >"$work/nautilus.log" 2>&1 &
nautilus_pid=$!
dolphin="all-os-openedr-dolphin-debian13-amd64-$version.tar.gz"
printf 'Building Debian 13 Dolphin with a 35-minute budget\n'
git archive HEAD LICENSE.md NOTICE.md packaging/debian/dolphin-intake > "$work/dolphin-context.tar"
timeout --kill-after=30s 35m docker build --platform linux/amd64 --progress=plain --target artifacts \
    -f packaging/debian/dolphin-intake/Dockerfile \
    --build-arg "RELEASE_VERSION=$version" --output "type=local,dest=$work/dolphin" \
    - < "$work/dolphin-context.tar" > "$work/dolphin.log" 2>&1 &
dolphin_pid=$!
thunar="all-os-openedr-thunar-debian13-amd64-$version.tar.gz"
git archive HEAD:packaging/debian/thunar-intake > "$work/thunar-context.tar"
timeout --kill-after=30s 20m docker build --platform linux/amd64 --progress=plain --target artifacts \
    --output "type=local,dest=$work/thunar" \
    - < "$work/thunar-context.tar" > "$work/thunar.log" 2>&1 &
thunar_pid=$!
sh scripts/build-arch-container.sh --target artifacts --build-arg "RELEASE_VERSION=$version" \
    --output "type=local,dest=$work/arch"
install -m 0644 "$work/arch/all-os-openedr-$version-1-any.pkg.tar.zst" "$output/"
bash_bundle="all-os-openedr-bash-debian13-amd64-$version.tar.gz"
if timeout --kill-after=30s 10m sh scripts/build-bash-container.sh --no-cache --target artifacts \
    --build-arg "RELEASE_VERSION=$version" --output "type=local,dest=$work/bash" &&
    test -s "$work/bash/$bash_bundle"; then
    install -m 0644 "$work/bash/$bash_bundle" "$output/"
else
    printf 'Debian 13 Bash bundle unavailable for %s\n' "$version" >&2
fi
source_prefix="all-os-openedr-${version}/"
source_archive="$output/all-os-openedr-preview-source-${version}.tar.gz"
git archive --format=tar.gz --prefix="$source_prefix" --output="$source_archive" HEAD \
    LICENSE.md NOTICE.md README.md CHANGELOG.md VERSION .dockerignore all_os_openedr deploy integrations packaging scripts \
    docs/all-os-openedr.md portable-cli/all-os-openedr
tar -tzf "$source_archive" > "$work/source-members"
grep -Fxq "${source_prefix}LICENSE.md" "$work/source-members"
grep -Fxq "${source_prefix}NOTICE.md" "$work/source-members"
grep -Fxq "${source_prefix}portable-cli/all-os-openedr/check_summary.py" "$work/source-members"
grep -Fxq "${source_prefix}portable-cli/all-os-openedr/events.jsonl" "$work/source-members"
tar -xOzf "$source_archive" "${source_prefix}NOTICE.md" > "$work/source-notice"
grep -Fxq 'This software is subject to the terms of the Comodo Available Source License Agreement.' "$work/source-notice"
if grep -Fvx "${source_prefix}packaging/debian/nautilus-intake/COPYING.LIB" "$work/source-members" |
    grep -Eiq '/edrav2(/|$)|\.(dll|exe|lib|msi|pdb|sys)$'; then
    printf 'Linux release source archive contains Windows build inputs\n' >&2
    exit 1
fi
cp -R deploy/chart "$work/chart"
cp LICENSE.md NOTICE.md "$work/chart/"
helm package "$work/chart" --version "$version" --app-version "$version" --destination "$output"
image="all-os-openedr-manager:$version"
docker build -f deploy/manager.Dockerfile -t "$image" .
docker save --output "$work/image.tar" "$image"
gzip -c "$work/image.tar" > "$output/all-os-openedr-manager-linux-amd64-${version}.tar.gz"
cp NOTICE.md "$output/NOTICE-${version}.md"
cp LICENSE.md "$output/LICENSE-${version}.md"
nautilus_status=0
wait "$nautilus_pid" || nautilus_status=$?
nautilus_pid=
cat "$work/nautilus.log"
if [ "$nautilus_status" -eq 0 ] && test -s "$work/nautilus/$nautilus"; then
    install -m 0644 "$work/nautilus/$nautilus" "$output/"
elif [ "$nautilus_status" -eq 0 ]; then
    printf 'Debian 13 Nautilus bundle unavailable for %s: missing build output\n' "$version" >&2
else
    printf 'Debian 13 Nautilus bundle unavailable for %s: build exited with status %s\n' "$version" "$nautilus_status" >&2
fi
dolphin_status=0
wait "$dolphin_pid" || dolphin_status=$?
dolphin_pid=
cat "$work/dolphin.log"
if [ "$dolphin_status" -eq 0 ] && test -s "$work/dolphin/$dolphin"; then
    install -m 0644 "$work/dolphin/$dolphin" "$output/"
else
    printf 'Debian 13 Dolphin bundle unavailable for %s (build status %s)\n' "$version" "$dolphin_status" >&2
fi
thunar_status=0
wait "$thunar_pid" || thunar_status=$?
thunar_pid=
cat "$work/thunar.log"
if [ "$thunar_status" -eq 0 ] &&
    sh packaging/debian/thunar-intake/bundle.sh "$version" "$work/thunar" "$output" &&
    test -s "$output/$thunar"; then
    printf 'Verified the Debian 13 Thunar bundle for %s\n' "$version"
else
    printf 'Debian 13 Thunar bundle unavailable for %s (build status %s)\n' "$version" >&2
fi
(cd "$output" && sha256sum -- ./* > "SHA256SUMS-${version}.txt.tmp")
mv -- "$output/SHA256SUMS-${version}.txt.tmp" "$output/SHA256SUMS-${version}.txt"
