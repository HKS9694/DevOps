#!/usr/bin/env bash
# Regenerates the hash-pinned requirements.lock files (what the images install). Run with Python 3.12, the
# version the images use, then commit the result. Dependabot proposes updates; review them like any change.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3.12 -m venv .lock-venv >/dev/null
.lock-venv/bin/pip install -q pip-tools
for dir in backend bots/slack bots/teams; do
  echo "== $dir"
  (cd "$dir" && ../../.lock-venv/bin/pip-compile --generate-hashes --strip-extras --allow-unsafe -q --upgrade -o requirements.lock requirements.in)
done
rm -rf .lock-venv
