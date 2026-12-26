#!/bin/sh
# Exit 0 for a published nightly, 1 for no match, or 2 if lookup fails.
set -eu

commit=$1
tags=$(git tag --points-at "$commit" --list "*-nightly.*.g$(printf '%.12s' "$commit")") || exit 2
[ -n "$tags" ] || exit 1

published=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '
  .[] | select(.prerelease and (.draft | not)) |
  .tag_name as $tag |
  select(any(.assets[]; .name == ("SHA256SUMS-" + $tag + ".txt") and .state == "uploaded")) |
  $tag
') || exit 2
work=$(mktemp -d) || exit 2
trap 'rm -rf -- "$work"' EXIT
for tag in $tags; do
    printf '%s\n' "$published" | grep -Fxq -- "$tag" || continue
    manifest="SHA256SUMS-$tag.txt"
    gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern "$manifest" --dir "$work" || exit 2
    gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" \
        --jq '.assets[] | [.name, .state, .digest] | @tsv' > "$work/assets" || exit 2
    if python3 - "$work/$manifest" "$work/assets" <<'PYTHON'
import hashlib
import re
import sys
from pathlib import Path

manifest, listing = map(Path, sys.argv[1:])
payload = manifest.read_bytes()
expected = {manifest.name: "sha256:" + hashlib.sha256(payload).hexdigest()}
for line in payload.splitlines():
    entry = re.fullmatch(rb"([a-f0-9]{64})  \./([A-Za-z0-9._+-]+)", line)
    if not entry or entry[2].decode() in expected:
        sys.exit(1)
    expected[entry[2].decode()] = "sha256:" + entry[1].decode()
actual = {}
for row in listing.read_text().splitlines():
    parts = row.split("\t")
    if len(parts) == 3 and parts[1] == "uploaded":
        actual[parts[0]] = parts[2]
sys.exit(0 if len(expected) > 1 and actual == expected else 1)
PYTHON
    then
        exit 0
    else
        status=$?
        [ "$status" -eq 1 ] || exit 2
    fi
done
exit 1
