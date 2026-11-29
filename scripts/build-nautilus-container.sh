#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
git archive HEAD packaging/debian/nautilus-intake |
    docker build --platform linux/amd64 -f packaging/debian/nautilus-intake/Dockerfile "$@" -
