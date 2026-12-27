"""The one matcher for text typed into a case search.

SQL only narrows, by the typed text's letters-and-digits skeleton; Python decides,
comparing ``defang(trim_edges(x)).lower()`` on both sides, so a defanged and a plain
spelling find each other and ``\\``, ``_`` and ``%`` are only themselves. An alert's
value is compared per extracted value, never against its JSON text. The defang rule
stays in ``core.storage.defang``: it is not copied into SQL.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, Optional, Set

from sqlalchemy import Text, cast, or_, select, true
from sqlalchemy.orm import Session

from core.auth.permissions import case_read_clause
from core.storage.case_indicators import alert_values
from core.storage.defang import defang, trim_edges
from core.storage.ip_address import normalize_ip
from core.storage.models import Case, CaseIOC, Finding, case_findings

# Below this, indicators are not searched: so little text matches nearly every case.
MIN_INDICATOR_CHARS = 3
# Rows read from Postgres at a time.
BATCH = 1000

_RUN = re.compile(r"[^\W_]+")


@dataclass
class CaseMatches:
    """``reasons`` maps a case id to why it matched: title, description, case_id,
    indicator (recorded on the case) or alert (named by a linked alert)."""

    reasons: Dict[str, Set[str]] = field(default_factory=dict)
    # False when the text was too short for indicators to be searched.
    indicators_searched: bool = True

    def add(self, case_id: str, reason: str) -> None:
        self.reasons.setdefault(case_id, set()).add(reason)


def _norm(text: Optional[str]) -> str:
    return defang(trim_edges(text or "")).lower()


def _narrow_run(run: str) -> str:
    """What of a run SQL may look for. A stored ``hxxp`` refangs into ``http``, so a run
    that is or holds ``http``, or is a piece of it, is no use; one that starts inside
    the word (``ttps``, ``powershell`` after ``hxxp``) keeps only what follows."""
    if run in "http" or "http" in run:
        return ""
    for tail in ("ttp", "tp", "p"):
        if run.startswith(tail):
            return run[len(tail) :]
    return run


def _skeleton(needle: str) -> str:
    """The longest letters-and-digits run SQL can look for; no defang spelling splits it."""
    return max(map(_narrow_run, _RUN.findall(needle)), key=len, default="")


def _whole_address(address: str, stored: str) -> bool:
    """``address`` is the stored value, or a whole token in it: not extended by a digit
    (a hex digit or colon for IPv6), nor by a dot beside a digit."""
    whole = normalize_ip(stored)
    if whole is not None:
        return whole == address
    edge = re.escape(address)
    if ":" in address:
        pattern = rf"(?<![0-9a-f:]){edge}(?![0-9a-f:])"
    else:
        pattern = rf"(?<![0-9])(?<![0-9]\.){edge}(?![0-9])(?!\.[0-9])"
    return re.search(pattern, stored) is not None


def match_cases(
    session: Session,
    text: str,
    *,
    indicators: bool = True,
    ioc_type: Optional[str] = None,
) -> CaseMatches:
    """The cases a reader may read that ``text`` finds, each with why, unlimited.

    ``indicators=False`` leaves out recorded and alert indicators. With ``ioc_type``
    only recorded indicators of that type are searched.
    """
    result = CaseMatches()
    needle = _norm(text)
    if not needle:
        return result
    # A type narrows recorded indicators enough to search any length.
    result.indicators_searched = indicators and (
        bool(ioc_type) or len(trim_edges(text)) >= MIN_INDICATOR_CHARS
    )
    skeleton = _skeleton(needle)
    address = normalize_ip(needle)
    # No skeleton (punctuation only): nothing to narrow by, so every row is read.

    def narrow(column):
        return column.icontains(skeleton) if skeleton else true()

    def rows(stmt):
        return session.execute(stmt.execution_options(yield_per=BATCH))

    if not ioc_type:
        stmt = select(Case.case_id, Case.title, Case.description).where(
            case_read_clause(),
            or_(*(narrow(c) for c in (Case.title, Case.description, Case.case_id))),
        )
        for case_id, title, description in rows(stmt):
            for reason, value in (
                ("title", title),
                ("description", description),
                ("case_id", case_id),
            ):
                if needle in _norm(value):
                    result.add(case_id, reason)

    if not result.indicators_searched:
        return result

    stmt = (
        select(CaseIOC.case_id, CaseIOC.value)
        .join(Case, Case.case_id == CaseIOC.case_id)
        .where(case_read_clause(), narrow(CaseIOC.value))
    )
    if ioc_type:
        stmt = stmt.where(CaseIOC.ioc_type == ioc_type)
    for case_id, value in rows(stmt):
        stored = _norm(value)
        if _whole_address(address, stored) if address else needle in stored:
            result.add(case_id, "indicator")

    if ioc_type:
        return result

    def linked(*columns):
        return (
            select(case_findings.c.case_id, *columns)
            .join(Finding, Finding.finding_id == case_findings.c.finding_id)
            .join(Case, Case.case_id == case_findings.c.case_id)
            .where(case_read_clause())
        )

    if address:
        # An address is exact: the GIN-served column decides, with no Python pass.
        hits = linked().where(Finding.ip_addresses.contains([address])).distinct()
        for (case_id,) in rows(hits):
            result.add(case_id, "alert")
        return result
    stmt = linked(Finding.entity_context).where(
        narrow(cast(Finding.entity_context, Text))
    )
    for case_id, context in rows(stmt):
        if "alert" not in result.reasons.get(case_id, ()) and any(
            needle in _norm(value) for value in alert_values(context)
        ):
            result.add(case_id, "alert")
    return result
