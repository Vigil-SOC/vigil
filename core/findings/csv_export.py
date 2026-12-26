"""The findings and timeline CSVs, built on the server (#7121).

The findings columns are the ones the console's table shows: each is derived as
``mapApiFinding`` (clients/web/src/data/mappers.ts) derives it, so a file reads
as the screen does. The timeline columns are ``id, severity, technique, kind,
timestamp``; they name nobody.
"""

from __future__ import annotations

import ipaddress
import json
import math
from datetime import datetime, timezone
from typing import Any, Optional

from core.csv_cell import csv_cell, csv_text
from core.storage.ip_address import FINDING_IP_KEYS

# One cap for both exports: a file is built in memory, in one request.
EXPORT_ROW_CAP = 5000

DASH = "—"
FIXED_HEADERS = [
    "finding_id",
    "severity",
    "mitre_technique",
    "confidence_percent",
    "tactic",
    "source",
    "host",
    "user",
    "timestamp",
    "anomaly_score",
    "status",
    "mitre_predictions",
]
_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
# clients/web/src/data/mitre.ts: the console's tactic column, kept as it reads there.
_TACTIC = {
    "T1003": "Credential Access",
    "T1021": "Lateral Movement",
    "T1027": "Defense Evasion",
    "T1041": "Exfiltration",
    "T1047": "Execution",
    "T1053": "Execution",
    "T1055": "Defense Evasion",
    "T1059": "Execution",
    "T1070": "Defense Evasion",
    "T1071": "Command and Control",
    "T1078": "Initial Access",
    "T1110": "Credential Access",
    "T1190": "Initial Access",
    "T1486": "Impact",
    "T1490": "Impact",
    "T1547": "Persistence",
    "T1566": "Initial Access",
    "T1567": "Exfiltration",
    "T1574": "Persistence",
    "T1018": "Discovery",
}
# What the console's state words say (clients/web/src/shared/findingState.ts).
_STATE_WORD = {
    "waiting": "New",
    "scoring": "Waiting for triage",
    "resolved_auto": "Resolved",
    "resolved_person": "Resolved",
    "resolved_other": "Resolved",
    "resolved_jira": "Closed from Jira",
    "dismissed": "Dropped",
    "excluded": "Excluded",
}
_IN_CASE = ("working", "case_idle", "needs_you")


def iso_ms(value: Any) -> str:
    """``Date.toISOString()``: UTC, milliseconds. A naive time is UTC; none reads empty."""
    try:
        when = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return ""
    when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when
    when = when.astimezone(timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def _score(value: Any) -> Optional[float]:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    return value if ok and not math.isnan(value) else None


def _ranked(preds: Any) -> list[tuple[str, Optional[float]]]:
    """Techniques by confidence, highest first; unscored ones after, in source order."""
    items = [(k, _score(v)) for k, v in (preds or {}).items()]
    scored = sorted((i for i in items if i[1] is not None), key=lambda i: -i[1])
    return scored + [i for i in items if i[1] is None]


def _status(finding: dict) -> str:
    state = finding.get("terminal_state")
    if not state:
        return ""
    if state in _IN_CASE:
        if case_id := finding.get("case_id"):
            return case_id if case_id.startswith("case-") else f"Case {case_id}"
        return "In a restricted case" if finding.get("case_restricted") else "In a case"
    return _STATE_WORD.get(state, DASH)


def _first(entity: dict, key: str) -> str:
    values = entity.get(key)
    return str(values[0]) if isinstance(values, list) and values and values[0] else DASH


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return (
        str(int(value))
        if isinstance(value, float) and value.is_integer()
        else str(value)
    )


def _extras(entity: dict) -> dict[str, str]:
    """The entity fields with no column of their own, each as one cell's text."""
    out: dict[str, str] = {}
    for key, value in entity.items():
        if (
            key in ("hostnames", "usernames")
            or value is None
            or isinstance(value, dict)
        ):
            continue
        if isinstance(value, list):
            text = ", ".join(_text(v) for v in value if v not in (None, "", 0, False))
        else:
            text = _text(value)
        if text:
            out[key] = text
    return out


def _extra_headers(keys: list[str]) -> list[str]:
    """Names for the entity columns. A name that is blank or collides with a fixed
    column gets ``entity.`` in front, compared as written to the file."""
    used = {csv_cell(h) for h in FIXED_HEADERS}
    reserved = {csv_cell(k) for k in keys}
    names = []
    for key in keys:
        name = key
        if not key.strip() or csv_cell(key) in used:
            base = f"entity.{key}" if key.strip() else "entity.unnamed"
            name, suffix = base, 2
            while csv_cell(name) in reserved or csv_cell(name) in used:
                name, suffix = f"{base}.{suffix}", suffix + 1
        used.add(csv_cell(name))
        names.append(name)
    return names


def _json_number(value: Any) -> Any:
    return int(value) if isinstance(value, float) and value.is_integer() else value


def finding_ips(finding: dict) -> list[str]:
    """Every address the finding names, as the table's ``ips`` lists them."""
    entity = finding.get("entity_context")
    out: list[str] = []
    for key in FINDING_IP_KEYS if isinstance(entity, dict) else ():
        values = entity.get(key)
        values = values if isinstance(values, list) else [values]
        out += [v.strip() for v in values if isinstance(v, str) and v.strip()]
    return out


def in_subnet(finding: dict, network: ipaddress._BaseNetwork) -> bool:
    for text in finding_ips(finding):
        try:
            if ipaddress.ip_address(text.strip("[]")) in network:
                return True
        except ValueError:
            continue
    return False


def _unnamed(name: str, hidden: bool) -> str:
    # The reply edge finds a name in a CSV by pattern and takes none under 3
    # characters, so a hidden file does not rely on it for those.
    return "[hidden]" if hidden and name != DASH and len(name.strip()) < 3 else name


def findings_csv(findings: list[dict], hidden: bool = False) -> str:
    """``findings`` as API dicts carrying their state (``terminal_state``, ``case_id``).
    ``hidden``: the reply edge will hide this text, so every cell is quoted (a
    pseudonym holds commas) and a too-short host or user is masked here."""
    extras = [
        (
            _extras(f["entity_context"])
            if isinstance(f.get("entity_context"), dict)
            else {}
        )
        for f in findings
    ]
    keys = sorted({k for e in extras for k in e})
    rows: list[list] = [[*FIXED_HEADERS, *_extra_headers(keys)]]
    for finding, extra in zip(findings, extras):
        entity = finding.get("entity_context")
        entity = entity if isinstance(entity, dict) else {}
        preds = finding.get("mitre_predictions")
        preds = preds if isinstance(preds, dict) else {}
        top = _ranked(preds)[0] if preds else None
        tech = top[0] if top else DASH
        sev = _SEVERITY.get(str(finding.get("severity") or "").lower(), "Unrated")
        rows.append(
            [
                finding["finding_id"],
                sev,
                tech,
                None if not top or top[1] is None else math.floor(top[1] * 100 + 0.5),
                _TACTIC.get(tech) or _TACTIC.get(tech.split(".")[0]) or DASH,
                finding.get("data_source") or DASH,
                _unnamed(_first(entity, "hostnames"), hidden),
                _unnamed(_first(entity, "usernames"), hidden),
                iso_ms(finding.get("timestamp")),
                _score(finding.get("anomaly_score")),
                _status(finding),
                (
                    json.dumps(
                        {k: _json_number(v) for k, v in preds.items()},
                        separators=(",", ":"),
                    )
                    if preds
                    else ""
                ),
                *[extra.get(k, "") for k in keys],
            ]
        )
    return csv_text(rows, hidden)


def timeline_csv(events: list[dict]) -> str:
    """``events`` as the ``/range`` route returns them, oldest first."""
    rows: list[list] = [["id", "severity", "technique", "kind", "timestamp"]]
    for e in events:
        meta = e.get("metadata") or {}
        sev = str(e.get("severity") or "").lower()
        rows.append(
            [
                meta.get("finding_id") or e["id"],
                sev if sev in ("critical", "high", "low") else "medium",
                meta.get("technique") or "",
                "finding",
                iso_ms(e["start"]),
            ]
        )
    return csv_text(rows)
