#!/usr/bin/env python3
"""Write release notes and an index into an OpenEDR GitHub Wiki checkout."""

import argparse
import json
from pathlib import Path
import re
import subprocess


REPOSITORY = "Cormier-Solutions-LLC/all-os-openedr"
TAG_FORMAT = re.compile(r"(?:v)?[0-9]+\.[0-9]+\.[0-9]+(?:-nightly\.[0-9]{8}\.r\.[0-9]+\.g[0-9a-f]{12})?")


def render(wiki, tag, release, commit, draft_details=None):
    url = f"https://github.com/{REPOSITORY}/releases/tag/{tag}"
    if release["isDraft"] or release["tagName"] != tag or release["url"] != url:
        raise ValueError("Expected a published release matching the requested tag")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a release commit SHA")

    guide = f"https://github.com/{REPOSITORY}/blob/{commit}/docs/all-os-openedr.md"
    channel = "prerelease" if release["isPrerelease"] else "stable release"
    notes = release["body"].strip()
    if not notes:
        raise ValueError("The release needs release notes before wiki publication")

    details = draft_details.strip() if draft_details is not None else notes
    sections = re.split(r"(?m)^## ([^\n]+)$", details)
    headings = dict(zip(sections[1::2], sections[2::2]))
    if not all(headings.get(section, "").strip() for section in ("Changes", "Upgrade", "Known limitations")):
        raise ValueError("Provide nonempty Changes, Upgrade, and Known limitations sections")

    heading = "Draft for All OS OpenEDR" if draft_details is not None else "All OS OpenEDR"
    page = wiki / f"Release-{tag}.md"
    page.write_text(
        f"# {heading} {tag}\n\n"
        f"Published as a {channel} on {release['publishedAt'][:10]}. [Download the release]({url}).\n\n"
        f"{details}\n\n"
        f"[Installation and deployment guide for this version]({guide}).\n",
        encoding="utf-8",
    )

    if draft_details is not None:
        return

    index = wiki / "Release-Index.md"
    entries = index.read_text(encoding="utf-8").splitlines() if index.exists() else ["# OpenEDR releases", ""]
    link = f"]({page.stem})"
    entry = f"- {release['publishedAt'][:10]} [{tag} {channel}{link}"
    for index_position, line in enumerate(entries):
        if line.endswith(link):
            entries[index_position] = entry
            break
    else:
        entries.insert(2, entry)
    index.write_text("\n".join(entries).rstrip() + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("wiki", type=Path)
    parser.add_argument("--draft-details", type=Path, help="render a draft in a separate directory")
    args = parser.parse_args()
    if not TAG_FORMAT.fullmatch(args.tag) or not args.wiki.is_dir():
        parser.error("Provide an OpenEDR release tag and an existing wiki checkout directory")

    release = json.loads(subprocess.check_output([
        "gh", "release", "view", args.tag, "--repo", REPOSITORY,
        "--json", "tagName,url,body,publishedAt,isDraft,isPrerelease",
    ]))
    commit = subprocess.check_output([
        "gh", "api", f"repos/{REPOSITORY}/commits/tags/{args.tag}", "--jq", ".sha",
    ], text=True).strip()
    try:
        draft = args.draft_details.read_text(encoding="utf-8-sig") if args.draft_details else None
        render(args.wiki, args.tag, release, commit, draft)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
