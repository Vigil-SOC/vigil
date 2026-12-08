#!/usr/bin/env python3
"""Reduce CISA's KEV feed to ``data/kev.json``, the copy Vigil ships (#5914).

    python scripts/kev_refresh.py [--source FILE] [--out PATH]

Fetches CISA's feed (or reads ``--source``), validates and reduces it with
``core.kev.parse`` (the loader every copy goes through), and writes the file
only when ``dateReleased`` moved. In GitHub Actions it sets ``refresh`` and
``release`` outputs for .github/workflows/kev-refresh.yml. Needs the backend's
Python dependencies (requirements.lock).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import kev  # noqa: E402


def render(copy: dict) -> str:
    """One entry per line, so a refresh PR's diff reads entry by entry."""
    rows = ",\n".join(
        "    " + json.dumps(v, separators=(", ", ": ")) for v in copy["vulnerabilities"]
    )
    return (
        "{\n"
        f'  "dateReleased": {json.dumps(copy["dateReleased"])},\n'
        f'  "sha256": {json.dumps(copy["sha256"])},\n'
        f'  "count": {copy["count"]},\n'
        f'  "vulnerabilities": [\n{rows}\n  ]\n'
        "}\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--source", type=Path, help="CISA's JSON file; default: fetch the feed"
    )
    ap.add_argument("--out", type=Path, default=kev.SHIPPED)
    args = ap.parse_args()

    raw = args.source.read_bytes() if args.source else kev._fetch()
    copy = kev.parse(raw)
    before = None
    if args.out.exists():
        before = json.loads(args.out.read_bytes()).get("dateReleased")
    moved = before != copy["dateReleased"]
    if moved:
        args.out.write_text(render(copy), encoding="utf-8")
        # Load what was written, as Vigil will.
        written = json.loads(args.out.read_bytes())
        kev.reduce(written, written["sha256"])
    print(
        f"{'Wrote' if moved else 'Unchanged:'} {args.out} "
        f"(released {copy['dateReleased']}, {copy['count']} entries)"
    )
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"refresh={'true' if moved else 'false'}\n")
            fh.write(f"release={copy['dateReleased'][:10]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
