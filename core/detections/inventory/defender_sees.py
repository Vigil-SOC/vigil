"""Sees for Defender XDR custom detections: whether the table each active rule reads is getting rows.

A rule's data source is the one Advanced Hunting table its KQL reads: the first
tabular statement after any ``let`` / ``set`` / ``declare`` statements must
start with a plain table name. A union, join or lookup anywhere, a tabular or
function ``let``, a subquery, a wildcard, a name a ``let`` defines, a function
call, or anything else reads ``unknown`` with the reason, never ``pass``.

One Graph ``runHuntingQuery`` per table (``<Table> | where Timestamp > ago(7d) |
take 1``), each spent against ``sees.DEFAULT_PER_HOUR`` under the
microsoft-defender integration with the key ``defender:table:<Table>``. Each
table is searched at most once per 24 h by any Vigil process, least recently
searched first; this process holds its answers (errors too) for that long. A rule
whose table has no answer here (held by another process, or waiting on the
budget, or Stop is on) keeps its stored result, or reads unknown when it has
none. Nothing is written to Defender.

- ``pass``: the table has a row in the last 7 days;
- ``fail``: Graph answered 200 with no rows;
- ``unknown``: the query failed (403, 429, timeout, parse...), with why.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from sqlalchemy import and_, select

from core.detections.inventory import defender, sees
from core.integrations._base import search_budget
from core.integrations._base.config import resolve
from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER
from core.storage.connection import get_db_manager
from core.storage.models import DetectionRule, DetectionRuleVersion

logger = logging.getLogger(__name__)

INTEGRATION = "microsoft-defender"
DAYS = sees.DAYS
HOLD = timedelta(hours=24)
KEY = "defender:table:"
CALL_S = 60.0
RuleKey = sees.RuleKey

# (tenant, table) -> (monotonic time searched, True rows / False none / str error).
# A restart reads last_spent.
held: Dict[Tuple[str, str], Tuple[float, Union[bool, str]]] = {}

# A string literal (verbatim, quoted, escaped) or a // comment.
_NOISE = re.compile(
    r'@"[^"]*"|@\'[^\']*\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*'
)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MULTI = re.compile(r"\b(union|join|lookup)\b", re.I)
# A parenthesised tabular expression: `(Table | ...)`, `toscalar(Table)`.
_SUBQUERY = re.compile(
    r"\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\||\b(toscalar|materialize)\s*\(", re.I
)


@dataclass
class DefenderSeesReport:
    source: str = "microsoft_defender:sees"
    rules: int = 0
    searched: int = 0
    deferred: int = 0
    written: int = 0
    stopped: bool = False
    error: Optional[str] = None


class _Unread(Exception):
    """The rule's table can't be read from its KQL; the message is why."""


def _unknown(reason: str, data_source: Optional[str] = None) -> Dict[str, Any]:
    return {"result": "unknown", "reason": reason, "data_source": data_source}


def _statements(text: str) -> List[str]:
    """``text`` split at the ``;`` outside brackets, so a function body stays whole."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif ch == ";" and depth <= 0:
            out.append(text[start:i])
            start = i + 1
    return [s.strip() for s in out + [text[start:]] if s.strip()]


def table_of(kql: str) -> str:
    """The one plain table the query reads; raises _Unread."""
    # Keep comments' and strings' places blank so keywords inside them don't count.
    text = _NOISE.sub(lambda m: "" if m.group(0).startswith("//") else '""', kql)
    if not text.strip():
        raise _Unread("the rule has no query")
    if m := _MULTI.search(text):
        raise _Unread(f"reads several tables ({m.group(1).lower()}): not checked")
    lets = set()
    for statement in _statements(text):
        head = statement.split(None, 1)[0].lower()
        if head == "let":
            name, _, body = statement[3:].partition("=")
            body = body.strip()
            # A tabular let (or a function) may read a second table.
            if (
                "|" in body
                or _NAME.fullmatch(body)
                and body not in lets | {"true", "false"}
            ):
                raise _Unread(f"let {name.strip()} may read another table: not checked")
            lets.add(name.strip())
            continue
        if head in ("set", "declare", "alias"):
            continue
        first, _, rest = statement.partition("|")
        first = first.strip()
        if not _NAME.fullmatch(first):
            raise _Unread(
                f"its query does not start with a plain table: {first[:60]!r}"
            )
        if first in lets:
            raise _Unread(f"its table comes from let {first}: not checked")
        if _SUBQUERY.search(rest):
            raise _Unread("a subquery may read another table: not checked")
        return first
    raise _Unread("no tabular statement found in its query")


def _rules(
    prior: Dict[RuleKey, Mapping[str, Any]],
) -> List[Tuple[RuleKey, str]]:
    """The active Defender rules and their KQL; each one's stored Sees goes in ``prior``."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
                DetectionRuleVersion.query,
                DetectionRuleVersion.checks,
            )
            .join(
                DetectionRuleVersion,
                and_(
                    DetectionRuleVersion.rule_id == DetectionRule.id,
                    DetectionRuleVersion.version == DetectionRule.latest_version,
                ),
            )
            .where(
                DetectionRule.source == defender.SOURCE,
                DetectionRule.status == "active",
            )
            .order_by(DetectionRule.id)
        ).all()
    prior.update({(r[0], r[1]): (r[3] or {}).get("sees") or {} for r in rows})
    return [((rid, ver), query or "") for rid, ver, query, _ in rows]


def _failure(exc: Exception) -> str:
    """The unknown reason for a failed hunting query."""
    status = getattr(exc, "status_code", None)
    kind = getattr(exc, "kind", type(exc).__name__)
    if status == 403:
        return (
            "Graph returned 403 on runHuntingQuery: the app may be missing "
            "ThreatHunting.Read.All"
        )
    if status == 429:
        return "Graph throttled runHuntingQuery (429): asked again after the hold"
    if status:
        return f"runHuntingQuery failed: HTTP {status}"
    return f"runHuntingQuery failed: {kind}"


def _search(client: Any, table: str) -> Union[bool, str]:
    """True when the table has a row in DAYS days, False when Graph says none,
    else why it could not be read: an error is never an empty answer."""
    from core.integrations.microsoft_defender.ingestion import MachineReadError

    try:
        rows = client.hunting_query(
            f"{table} | where Timestamp > ago({DAYS}d) | take 1", CALL_S
        )
    except MachineReadError as exc:
        return _failure(exc)
    return bool(rows)


def _answers(
    tenant: str, tables: List[str], report: DefenderSeesReport
) -> Dict[str, Union[bool, str]]:
    """Table -> answer: held here, else searched oldest first while the budget lasts."""
    from core.detections.inventory import rollout

    out: Dict[str, Union[bool, str]] = {}
    now = time.monotonic()
    due = []
    for t in tables:
        hold = held.get((tenant, t))
        if hold is not None and now - hold[0] < HOLD.total_seconds():
            out[t] = hold[1]
        else:
            due.append(t)
    last = search_budget.last_spent(INTEGRATION, [KEY + t for t in due])
    never = datetime.min.replace(tzinfo=timezone.utc)
    cutoff = datetime.now(timezone.utc) - HOLD
    due = sorted(
        (t for t in due if last.get(KEY + t, never) <= cutoff),
        key=lambda t: last.get(KEY + t, never),
    )
    client = None
    for n, table in enumerate(due):
        if rollout._stopped():  # Stop halts Vigil's own searches
            report.stopped = True
            report.deferred += len(due) - n
            break
        if not search_budget.spend(INTEGRATION, sees.DEFAULT_PER_HOUR, KEY + table):
            report.deferred += len(due) - n
            break
        if client is None:
            from core.integrations.microsoft_defender.ingestion import (
                MicrosoftDefenderIngestion,
            )

            client = MicrosoftDefenderIngestion()
        report.searched += 1
        out[table] = _search(client, table)
        held[(tenant, table)] = (time.monotonic(), out[table])
    return out


def _verdict(table: str, answer: Union[bool, str]) -> Dict[str, Any]:
    if isinstance(answer, str):
        return _unknown(answer, table)
    if answer:
        return {"result": "pass", "reason": None, "data_source": table}
    return {
        "result": "fail",
        "reason": f"fail: no rows in {table} in {DAYS}d",
        "data_source": table,
    }


def sweep() -> DefenderSeesReport:
    """Check Sees for the active Defender custom detections, as far as the hour's budget goes."""
    report = DefenderSeesReport()
    try:
        prior: Dict[RuleKey, Mapping[str, Any]] = {}
        rules = _rules(prior)
        report.rules = len(rules)
        tables: Dict[RuleKey, str] = {}
        results: Dict[RuleKey, Dict[str, Any]] = {}
        for key, kql in rules:
            try:
                tables[key] = table_of(kql)
            except _Unread as exc:
                results[key] = _unknown(str(exc))
        tenant = str(resolve(MICROSOFT_DEFENDER).get("tenant_id") or "")
        answers = _answers(tenant, sorted(set(tables.values())), report)
        for key, table in tables.items():
            if table in answers:
                results[key] = _verdict(table, answers[table])
            elif not prior.get(key):  # unasked: a stored result stands
                results[key] = _unknown(
                    f"{table} not searched yet: waiting on the search budget or hold",
                    table,
                )
        report.written = sees.write_check("sees", results, source=defender.SOURCE)
    except Exception as exc:  # noqa: BLE001 -- the sync's own report stands
        logger.warning("detection rules: Defender Sees sweep failed: %s", exc)
        report.error = f"{type(exc).__name__}: {exc}"
    logger.info("detection rules: Defender Sees %s", report)
    return report
