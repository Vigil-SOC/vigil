#!/usr/bin/env python3
"""Reduce CTID's KEV-to-ATT&CK mapping to ``data/kev_ctid.json`` (#5999).

    python scripts/kev_ctid_refresh.py [--source FILE] [--out PATH]

Reads CTID's mappings-explorer file (Apache-2.0), or fetches the pinned one, and keeps
per CVE its exploitation technique ids and its primary/secondary impact ids as
"other", with the ATT&CK version and CTID's dates from its metadata. Vigil fetches
nothing at runtime: this runs by hand when CTID publishes a newer mapping.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Pinned to the release the issue names; bump the path with the file.
SOURCE_URL = (
    "https://raw.githubusercontent.com/center-for-threat-informed-defense/"
    "mappings-explorer/main/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/"
    "kev-07.28.2025_attack-16.1-enterprise.json"
)
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
IMPACT = ("primary_impact", "secondary_impact")


def _date(value: str) -> str:
    return datetime.strptime(value, "%m/%d/%Y").date().isoformat()


def reduce(doc: dict) -> dict:
    meta = doc["metadata"]
    mapped: dict = {}
    for row in doc["mapping_objects"]:
        cve, kind, technique = (
            row["capability_id"],
            row["mapping_type"],
            row["attack_object_id"],
        )
        if kind != "exploitation_technique" and kind not in IMPACT:
            continue
        if not CVE.match(cve) or not TECHNIQUE.match(technique or ""):
            raise SystemExit(f"Unexpected row: {cve!r} {kind!r} {technique!r}")
        entry = mapped.setdefault(cve, {"exploitation": set(), "other": set()})
        entry["exploitation" if kind == "exploitation_technique" else "other"].add(
            technique
        )
    return {
        "attackVersion": meta["attack_version"],
        "frameworkVersion": _date(meta["mapping_framework_version"]),
        "lastUpdate": _date(meta["last_update"]),
        "count": len(mapped),
        "mappings": {
            cve: {
                # A technique that is the exploitation step is not also "other".
                "exploitation": sorted(m["exploitation"]),
                "other": sorted(m["other"] - m["exploitation"]),
            }
            for cve, m in sorted(mapped.items())
        },
    }


def render(copy: dict) -> str:
    """One CVE per line, so a refresh's diff reads entry by entry."""
    rows = ",\n".join(
        f"    {json.dumps(cve)}: {json.dumps(m, separators=(', ', ': '))}"
        for cve, m in copy["mappings"].items()
    )
    head = ",\n".join(
        f"  {json.dumps(k)}: {json.dumps(copy[k])}"
        for k in ("attackVersion", "frameworkVersion", "lastUpdate", "count")
    )
    return "{\n" + head + f',\n  "mappings": {{\n{rows}\n  }}\n}}\n'


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", type=Path, help="CTID's JSON file; default: fetch it")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "kev_ctid.json")
    args = ap.parse_args()
    if args.source:
        raw = args.source.read_bytes()
    else:
        # Fixed https URL, never user input.
        request = urllib.request.Request(SOURCE_URL)
        with urllib.request.urlopen(request, timeout=60) as resp:  # nosec B310
            raw = resp.read()
    copy = reduce(json.loads(raw))
    args.out.write_text(render(copy), encoding="utf-8")
    print(
        f"Wrote {args.out}: {copy['count']} CVEs, ATT&CK {copy['attackVersion']}, "
        f"CTID framework {copy['frameworkVersion']}, updated {copy['lastUpdate']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
