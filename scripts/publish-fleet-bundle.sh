#!/usr/bin/env bash
set -Eeuo pipefail

environment=${1:?Expected beta or production}
digest=${2:?Expected an image digest}
beta_commit=${3:-}
[[ "$environment" == beta || "$environment" == production ]]
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
[[ "${GITHUB_REPOSITORY:?}" == Cormier-Solutions-LLC/all-os-openedr ]]
[[ "${GITHUB_SHA:?}" =~ ^[a-f0-9]{40}$ ]]
[[ "${GITHUB_REF:?}" == refs/heads/main || "$GITHUB_REF" == refs/heads/release/* ]]
branch="fleet/$environment"
ref="refs/heads/$branch"
repository_url="https://github.com/$GITHUB_REPOSITORY.git"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bash scripts/render-fleet.sh "$environment" "$digest" "$work"

# Supply authentication through Git configuration environment, without storing
# the token in the bundle or putting it on the Git command line.
authorization=$(printf 'x-access-token:%s' "${GH_TOKEN:?}" | base64 -w0)
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Basic $authorization"

cd "$work"
git init -q
if remote_ref=$(git ls-remote --exit-code --refs "$repository_url" "$ref"); then
  read -r previous _ <<< "$remote_ref"
  [[ "$previous" =~ ^[a-f0-9]{40}$ ]]
  git fetch -q --no-tags --depth=1 "$repository_url" "$previous"
  subject=$(git show -s --format=%s "$previous")
  if [[ "$subject" =~ ^(beta|production):\ openedr\ manager\ ([a-f0-9]{40})\  ]]; then
    deployed="${BASH_REMATCH[2]}"
    if [[ "$deployed" != "$GITHUB_SHA" ]]; then
      status=$(gh api "repos/$GITHUB_REPOSITORY/compare/$deployed...$GITHUB_SHA" --jq .status)
      case "$status" in
        ahead) ;;
        behind) echo 'A newer source revision already has a Fleet bundle.'; exit 0 ;;
        diverged)
          theirs=$(gh api "repos/$GITHUB_REPOSITORY/commits/$deployed" --jq .commit.committer.date)
          ours=$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA" --jq .commit.committer.date)
          if [[ "$theirs" > "$ours" ]]; then
            echo 'A source revision committed later already has a Fleet bundle.'
            exit 0
          fi ;;
        *) echo 'GitHub did not confirm the source revision order.' >&2; exit 1 ;;
      esac
    fi
  else
    echo 'The existing Fleet bundle has no recognized source revision.' >&2
    exit 1
  fi
else
  lookup_status=$?
  [[ "$lookup_status" == 2 ]] || exit "$lookup_status"
  previous=
fi

git add -A
tree=$(git write-tree)
message="$environment: openedr manager $GITHUB_SHA (${GITHUB_REF#refs/heads/})"
if [[ -n "$previous" && "$(git show -s --format=%T "$previous")" == "$tree" &&
      "$(git show -s --format=%s "$previous")" == "$message" ]]; then
  bundle_commit="$previous"
else
  parents=()
  if [[ -n "$previous" ]]; then parents=(-p "$previous"); fi
  bundle_commit=$(git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit-tree "$tree" "${parents[@]}" -m "$message")
fi

current=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/${GITHUB_REF#refs/}" --jq .object.sha)
if [[ "$current" != "$GITHUB_SHA" ]]; then
  echo 'A newer revision exists on the source branch.'
  exit 0
fi
if [[ "$environment" == production ]]; then
  [[ "$beta_commit" =~ ^[a-f0-9]{40}$ ]]
  beta_image=$(gh api "repos/$GITHUB_REPOSITORY/contents/release.yaml?ref=$beta_commit" --jq .content | base64 -d)
  [[ "$beta_image" == "image: \"ghcr.io/cormier-solutions-llc/openedr-manager@$digest\"" ]]
  [[ "$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/fleet/beta" --jq .object.sha)" == "$beta_commit" ]] ||
    { echo 'The validated staging bundle is no longer current.' >&2; exit 1; }
fi

# Fast-forward only. Another writer advancing Fleet while this run was
# preparing its bundle must cause the push to fail instead of losing history.
if [[ "$bundle_commit" != "$previous" ]]; then
  git push -q "$repository_url" "$bundle_commit:$ref"
fi
printf 'bundle_commit=%s\n' "$bundle_commit" >> "${GITHUB_OUTPUT:?}"
printf 'Handed source `%s` and image `%s` to `%s` at `%s`.\n' \
  "$GITHUB_SHA" "$digest" "$branch" "$bundle_commit" >> "${GITHUB_STEP_SUMMARY:?}"
