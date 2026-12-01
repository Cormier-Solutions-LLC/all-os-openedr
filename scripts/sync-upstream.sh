#!/bin/sh
set -eu

branch=${1:?usage: sync-upstream.sh main-or-develop}
case "$branch" in main|develop) ;; *) exit 2 ;; esac
upstream=https://github.com/ComodoSecurity/openedr.git
git fetch --no-tags origin "refs/heads/$branch:refs/remotes/origin/$branch"
# Observe rewinds in the local candidate ref so the imported-history check can report them.
git fetch --no-tags "$upstream" "+refs/heads/$branch:refs/remotes/upstream/$branch"
git switch --detach "refs/remotes/origin/$branch"
incoming="refs/remotes/upstream/$branch"
if [ "$branch" = main ]; then
    baseline=30b36f203afbe5106c61812832bcd302d16c38fb
else
    baseline=6426e53f3e02eda319d896eaecbfc21d3fdc3e99
fi
subject="Merge upstream $branch from ComodoSecurity/openedr"
legacy_subject="Merge remote-tracking branch 'refs/remotes/upstream/$branch' into HEAD"
previous_merge=$(git log -1 --first-parent --merges --format=%H \
    --grep="^$subject\$" --grep="^$legacy_subject\$" "$baseline..HEAD")
last_import=$baseline
if [ -n "$previous_merge" ]; then
    # The second parent of a reconciliation merge is the imported upstream head.
    last_import=$(git rev-parse --verify "$previous_merge^2")
fi
if ! git merge-base --is-ancestor "$last_import" "$incoming"; then
    printf 'Upstream %s history diverges from the last imported commit %s.\n' "$branch" "$last_import" >&2
    exit 1
fi
if git merge-base --is-ancestor "$incoming" HEAD; then
    printf '%s contains the current upstream commit.\n' "$branch"
    exit 0
fi
base=$(git merge-base HEAD "$incoming")
if ! git diff --quiet "$base" "$incoming" -- .github AGENTS.md CHANGELOG.md LICENSE.md NOTICE.md VERSION \
    .dockerignore all_os_openedr deploy integrations packaging scripts; then
    printf 'Upstream changed protected project paths on %s. Review the diff manually.\n' "$branch" >&2
    exit 1
fi
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    merge --no-ff -m "$subject" "$incoming"
git diff --check "refs/remotes/origin/$branch" HEAD
git push origin "HEAD:refs/heads/$branch"
