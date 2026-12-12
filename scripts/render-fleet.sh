#!/usr/bin/env bash
# Renders the Fleet bundle for one environment: the manager chart, that
# environment's values (deploy/fleet/values-<env>.yaml) and the image digest.
# Beta and production differ only by environment values.
#   scripts/render-fleet.sh <beta|production> <sha256:digest> <out-dir>
#   scripts/render-fleet.sh --check     # both environments must lint and template
set -Eeuo pipefail
cd "$(dirname "$0")/.."
IMAGE_REPOSITORY=ghcr.io/cormier-solutions-llc/openedr-manager

render() {
  local env="$1" digest="$2" out="$3"
  [[ "$env" == beta || "$env" == production ]] || { echo "Unknown environment: $env" >&2; exit 1; }
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || { echo 'Expected an image digest (sha256:...).' >&2; exit 1; }
  mkdir -p "$out"
  cp -r deploy/chart/. "$out/"
  # The bundle is distributed on its own branch, so it carries the licence and notice (as release-assets.sh does).
  cp LICENSE.md NOTICE.md "$out/"
  cp "deploy/fleet/values-$env.yaml" "$out/env.yaml"
  printf 'image: "%s@%s"\n' "$IMAGE_REPOSITORY" "$digest" > "$out/release.yaml"
  cp deploy/fleet/fleet.yaml "$out/fleet.yaml"
  printf 'fleet.yaml\nenv.yaml\nrelease.yaml\n' >> "$out/.helmignore"
  # Fleet reads root-level helm.valuesFiles only when helm.chart is set, so the
  # merged values (env, then release, merged as Helm would) go inline in fleet.yaml.
  command -v yq >/dev/null || { echo 'yq (mikefarah) is required.' >&2; exit 1; }
  yq eval-all '. as $item ireduce ({}; . * $item)' "$out/env.yaml" "$out/release.yaml" > "$out/.values.yaml"
  yq -i '.helm.values = load("'"$out/.values.yaml"'") | del(.helm.valuesFiles)' "$out/fleet.yaml"
  rm "$out/.values.yaml"
}

if [[ "${1:-}" == --check ]]; then
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  for env in beta production; do
    render "$env" "sha256:$(printf '0%.0s' {1..64})" "$tmp/$env"
    yq '.helm.values' "$tmp/$env/fleet.yaml" > "$tmp/$env.values.yaml"
    helm lint "$tmp/$env" -f "$tmp/$env.values.yaml" >/dev/null
    helm template openedr "$tmp/$env" -n openedr -f "$tmp/$env.values.yaml" > "$tmp/$env.yaml"
    grep -q "$IMAGE_REPOSITORY@sha256:" "$tmp/$env.yaml"
    grep -q 'key: url' "$tmp/$env.yaml"
    [[ -f "$tmp/$env/LICENSE.md" && -f "$tmp/$env/NOTICE.md" ]]
  done
  echo 'Fleet bundles lint and template for beta and production.'
else
  render "$@"
fi
