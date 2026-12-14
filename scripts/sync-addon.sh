#!/bin/bash
# Copy the integration into the add-on's build context (its own folder).
# With --check: fail when the two copies differ (used in CI).
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=custom_components/thuiswatts
DST=thuiswatts_installatie/custom_components/thuiswatts
if [ "${1:-}" = "--check" ]; then
  diff -r -x __pycache__ "$SRC" "$DST" && echo "add-on copy is in sync"
  exit
fi
rm -rf "$DST"
mkdir -p "$(dirname "$DST")"
cp -R "$SRC" "$DST"
find "$DST" -name __pycache__ -prune -exec rm -rf {} +
echo "copied $SRC to $DST"
