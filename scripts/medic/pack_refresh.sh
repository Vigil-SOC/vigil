#!/usr/bin/env bash
# scripts/medic/pack_refresh.sh — medic-core's expiry, for the rolling release PR
# (medic-pack-release.yml).
#
#   scripts/medic/pack_refresh.sh due [bundled_file]
#   scripts/medic/pack_refresh.sh stamp <version>
#
# Run from the repo root. `due` tests whether the bundled pack (default
# services/medic/packs/bundled/medic-core.json) expires within 75 days and writes
# due=true|false and expires=<expires_at> to $GITHUB_OUTPUT (stdout without it); a due
# pack makes the release PR at least a PATCH. `stamp` edits only
# services/medic/packs/medic-core/pack.yaml: version = <version>, created_at = now,
# expires_at = now + 180 days (under pack_check's 366-day cap; pack_diff classes the
# expiry change as PATCH). Targeted text replaces, so the comments and key order
# survive. NOW (ISO 8601, e.g. 2027-01-01T00:00:00Z) overrides the clock.
set -euo pipefail

cmd=${1:-}
case "$cmd" in
  due) arg=${2:-services/medic/packs/bundled/medic-core.json} ;;
  stamp) arg=${2:?usage: pack_refresh.sh stamp <version>} ;;
  *) echo "usage: pack_refresh.sh due [bundled_file] | stamp <version>" >&2; exit 2 ;;
esac

exec python3 -I - "$cmd" "$arg" "${NOW:-}" <<'PY'
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

cmd, arg, now = sys.argv[1:]
now = datetime.fromisoformat(now).astimezone(UTC) if now else datetime.now(UTC)
now = now.replace(microsecond=0)
fmt = "%Y-%m-%dT%H:%M:%SZ"


def output(**kv):
    with open(os.environ.get("GITHUB_OUTPUT", "/dev/stdout"), "a") as out:
        out.writelines(f"{k}={v}\n" for k, v in kv.items())


if cmd == "due":
    bundled = Path(arg)
    if not bundled.is_file():
        print(f"::notice::{bundled} is missing; no expiry to refresh.")
        output(due="false", expires="")
        sys.exit(0)
    have = datetime.strptime(
        json.loads(bundled.read_text())["manifest"]["pack"]["expires_at"], fmt
    ).replace(tzinfo=UTC)
    due = have - now <= timedelta(days=75)
    print(f"::notice::Bundled pack expires {have:{fmt}}, {(have - now).days} days away; "
          + ("a release is due." if due else "no refresh needed."))
    output(due=str(due).lower(), expires=f"{have:{fmt}}")
    sys.exit(0)

if not re.fullmatch(r"\d+\.\d+\.\d+", arg):
    sys.exit(f"::error::bad version '{arg}'")
pack = Path("services/medic/packs/medic-core/pack.yaml")
text = pack.read_text()
expires = now + timedelta(days=180)
for key, val, quote in (
    ("version", arg, ""),
    ("created_at", f"{now:{fmt}}", '"'),
    ("expires_at", f"{expires:{fmt}}", '"'),
):
    text, n = re.subn(rf"^(  {key}: ).*$", lambda m: f"{m[1]}{quote}{val}{quote}", text, count=1, flags=re.M)
    assert n == 1, f"no {key} in {pack}"
pack.write_text(text)
print(f"pack.yaml now {arg}, created {now:{fmt}}, expires {expires:{fmt}}.")
PY
