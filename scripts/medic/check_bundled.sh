#!/usr/bin/env bash
# scripts/medic/check_bundled.sh — the bundled-file check (medic-bundled-check.yml).
#
#   <changed paths, one per line> | scripts/medic/check_bundled.sh
#
# Run from the repo root with Medic's deps synced (uv). Passes at once when nothing
# under services/medic/packs/bundled/ changed. Otherwise fails unless medic-core.json
# is the only file changed there and equals, byte for byte, a fresh build of
# services/medic/packs/medic-core from this same tree (built twice and compared). The
# release PR carries both, so the file is what its Release will publish on merge.
set -euo pipefail

dir=services/medic/packs/bundled
file=$dir/medic-core.json
pack=services/medic/packs/medic-core

# Paths here (both sides of a rename) other than the one allowed file.
touched=$(grep "^$dir/" || true)
if [ -z "$touched" ]; then
  echo "::notice::No change under $dir/; nothing to check."
  exit 0
fi
extra=$(grep -vxF "$file" <<<"$touched" || true)
if [ -n "$extra" ]; then
  echo "::error::$file must be the only file changed under $dir/; also changed:"
  echo "$extra"
  exit 1
fi
[ -f "$file" ] || { echo "::error::$file is missing"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for n in 1 2; do
  uv run --project services/medic --frozen python services/medic/contracts/pack_build.py "$pack" "$tmp/build$n.json" >/dev/null
done
cmp -s "$tmp/build1.json" "$tmp/build2.json" \
  || { echo "::error::two builds of $pack differ; the build is not reproducible"; exit 1; }
if ! cmp -s "$tmp/build1.json" "$file"; then
  echo "::error::$file ($(sha256sum "$file" | cut -d' ' -f1)) is not the build of $pack in this tree ($(sha256sum "$tmp/build1.json" | cut -d' ' -f1)); rebuild it with pack_build.py"
  exit 1
fi
echo "$file matches a fresh build of $pack ($(sha256sum "$file" | cut -d' ' -f1))."
