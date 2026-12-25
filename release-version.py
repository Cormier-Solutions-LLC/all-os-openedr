"""Run python release-version.py once before a release and commit the resulting metadata together."""
import argparse
from datetime import datetime, timezone
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true", help="Validate current metadata without advancing it")
args = parser.parse_args()
root = Path(__file__).resolve().parent
fmt = "%Y.%m.%d-%H-%M-%S"
previous = (root / "VERSION").read_text(encoding="utf-8").strip()
old = datetime.strptime(previous, fmt)
now = old if args.check else datetime.now(timezone.utc)
release = now.strftime(fmt)
if old.strftime(fmt) != previous or (not args.check and release <= previous):
    raise SystemExit("Expected a canonical, increasing UTC timestamp")


if not args.check:
    (root / "VERSION").write_text(release + "\n", encoding="utf-8", newline="\n")
print(release)
