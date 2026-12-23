"""The events that proved an overlay copy, kept, and the check against them (#6769).

When a Sigma, Splunk or Elastic copy is proven at save with ``proven_event_ids``
(``save_proof``), up to ``KEPT_EVENTS`` whole events Vigil read from the SIEM are
kept for it in ``detection_rule_proof_events``, each the hit as returned
(``_id`` and ``_source``) and at most ``KEPT_EVENT_BYTES`` as JSON. A larger one
is skipped and counted, never cut. Rows are keyed by rule, not version: a save
with new proof replaces them, sync deletes them when it marks the copy removed.

``check`` writes ``checks['kept']`` on the copy's latest version: whether any kept
event survives the copy's active exceptions (matched on ``_source`` as
``exceptions.split`` does; for the Sigma copy on the flattened event, as
``siem_replay`` does) and, for the Sigma copy, still matches its current form.
``fail`` only when every kept event is gone; a partial loss is a pass with counts.
Each change is recorded through ``sync._record_changes`` (``check_key='kept'``),
so a pass -> fail opens a rule-health flag (``catalog._flags``), and a Splunk or
Elastic copy in shadow is held there (``rollout._due``). It runs in the caller's
transaction: at save (``overlay.save_rule``) and on each exception add or remove
(``exceptions.edit_exception``). Nothing here refuses anything.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

import yaml
from sqlalchemy import delete, select, update

from core.storage.models import (
    DetectionRule,
    DetectionRuleCheckChange,
    DetectionRuleException,
    DetectionRuleProofEvent,
    DetectionRuleVersion,
)

KEY = "kept"
KEPT_EVENTS = 5
KEPT_EVENT_BYTES = 65536
LANGUAGES = ("sigma", "splunk", "elastic")


def _clean(value: Any) -> Any:
    """``value`` without NUL characters, which Postgres JSONB refuses."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def bound(
    hits: Iterable[Tuple[str, str, Mapping[str, Any]]],
) -> Tuple[List[Tuple[str, str, Dict[str, Any]]], int]:
    """(the first ``KEPT_EVENTS`` (siem, event id, hit) that fit, in read order;
    how many were skipped for size)."""
    kept: List[Tuple[str, str, Dict[str, Any]]] = []
    seen, too_large = set(), 0
    for siem, event_id, doc in hits:
        if len(kept) >= KEPT_EVENTS:
            break
        if not event_id or (siem, event_id) in seen:
            continue
        blob = json.dumps(
            _clean({"_id": doc.get("_id"), "_source": doc.get("_source")}), default=str
        )
        if len(blob.encode("utf-8")) > KEPT_EVENT_BYTES:
            too_large += 1
            continue
        seen.add((siem, event_id))
        kept.append((siem, event_id, json.loads(blob)))
    return kept, too_large


def replace(
    session: Any, rule_id: int, kept: List[Tuple[str, str, Dict[str, Any]]]
) -> None:
    """The copy's kept events, replaced by this save's."""
    session.execute(
        delete(DetectionRuleProofEvent).where(
            DetectionRuleProofEvent.rule_id == rule_id
        )
    )
    for siem, event_id, doc in kept:
        session.add(
            DetectionRuleProofEvent(
                rule_id=rule_id, siem=siem, event_id=event_id, document=doc
            )
        )
    session.flush()


def drop(session: Any, rule_id: int) -> None:
    """A removed copy's kept events: gone with it."""
    session.execute(
        delete(DetectionRuleProofEvent).where(
            DetectionRuleProofEvent.rule_id == rule_id
        )
    )


def _last(session: Any, rule_id: int) -> Tuple[Optional[str], Optional[str]]:
    c = DetectionRuleCheckChange
    row = session.execute(
        select(c.new_result, c.reason)
        .where(c.rule_id == rule_id, c.check_key == KEY)
        .order_by(c.changed_at.desc(), c.id.desc())
        .limit(1)
    ).first()
    return (row[0], row[1]) if row else (None, None)


def _too_large(session: Any, rule_id: int) -> int:
    """``too_large`` from the newest version that carries a kept check."""
    checks = session.scalar(
        select(DetectionRuleVersion.checks)
        .where(
            DetectionRuleVersion.rule_id == rule_id,
            DetectionRuleVersion.checks.has_key(KEY),
        )
        .order_by(DetectionRuleVersion.version.desc())
        .limit(1)
    )
    return int(((checks or {}).get(KEY) or {}).get("too_large") or 0)


def _active(session: Any, rule_id: int) -> List[Tuple[int, Dict[str, Any]]]:
    """The copy's active exceptions, oldest first, read in this transaction."""
    return [
        (eid, match or {})
        for eid, match in session.execute(
            select(DetectionRuleException.id, DetectionRuleException.match)
            .where(
                DetectionRuleException.rule_id == rule_id,
                DetectionRuleException.removed_at.is_(None),
            )
            .order_by(DetectionRuleException.id)
        ).all()
    ]


def judge(
    language: str,
    content: Optional[Mapping[str, Any]],
    rows: List[DetectionRuleProofEvent],
    excepted: List[Tuple[int, Dict[str, Any]]],
) -> Tuple[List[Tuple[bool, List[int]]], Optional[str]]:
    """Per kept event, in ``rows`` order: (whether the copy's form still matches
    it, always true off Sigma; the ids of ``excepted`` that match it, oldest
    first), and why the Sigma form could not be read. The Sigma copy is matched
    on the flattened event as ``siem_replay`` does, the others on ``_source`` as
    ``exceptions.split`` does. ``check`` and the kept-events route both read this."""
    from core.detections import exceptions as excepts
    from core.detections.engineering import siem_replay

    matcher, why_form = None, None
    if language == "sigma":
        from core.detections.replay import _compile_rule

        try:
            matcher = _compile_rule(yaml.safe_dump(dict(content or {})))
        except Exception as exc:  # noqa: BLE001 -- an unreadable form matches nothing
            why_form = str(exc) or type(exc).__name__
    out: List[Tuple[bool, List[int]]] = []
    for r in rows:
        if language == "sigma":
            view: Any = siem_replay.event_of(r.siem, r.document).view
            form_ok = matcher is not None and bool(matcher(view))
        else:
            view = (r.document or {}).get("_source") or {}
            form_ok = True
        out.append((form_ok, [e for e, m in excepted if excepts.matches(m, view)]))
    return out, why_form


def events(session: Any, rule_id: int) -> Optional[List[Dict[str, Any]]]:
    """A copy's kept events, each whole with the active exception ids that match
    it (``dropped_by``) and, on Sigma, whether its current form still matches;
    None when no such copy."""
    rule = session.get(DetectionRule, rule_id)
    if rule is None:
        return None
    rows = session.scalars(
        select(DetectionRuleProofEvent)
        .where(DetectionRuleProofEvent.rule_id == rule_id)
        .order_by(DetectionRuleProofEvent.id)
    ).all()
    if not rows:
        return []
    content = session.scalar(
        select(DetectionRuleVersion.content).where(
            DetectionRuleVersion.rule_id == rule_id,
            DetectionRuleVersion.version == rule.latest_version,
        )
    )
    judged, _ = judge(rule.language, content, rows, _active(session, rule_id))
    return [
        {
            "siem": r.siem,
            "event_id": r.event_id,
            "kept_at": r.kept_at.isoformat() if r.kept_at else None,
            "document": r.document,
            "dropped_by": eids,
            **({"form_matches": form_ok} if rule.language == "sigma" else {}),
        }
        for r, (form_ok, eids) in zip(rows, judged)
    ]


def _ids(ids: List[int]) -> str:
    return ("exception " if len(ids) == 1 else "exceptions ") + ", ".join(map(str, ids))


def check(
    session: Any,
    rule_id: int,
    baseline: bool = False,
    too_large: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Write ``checks['kept']`` on the copy's latest version and record a changed
    result; the result, or None for a copy that has none to check. ``baseline``
    applies no exception (the save's first record, so one passed with it flags)."""
    from core.detections.inventory import readers, sync

    rule = session.get(DetectionRule, rule_id)
    if (
        rule is None
        or rule.source != readers.OVERLAY_SOURCE
        or rule.language not in LANGUAGES
    ):
        return None
    where = (DetectionRuleVersion.rule_id == rule_id) & (
        DetectionRuleVersion.version == rule.latest_version
    )
    version = session.execute(
        select(DetectionRuleVersion.checks, DetectionRuleVersion.content).where(where)
    ).first()
    if version is None:
        return None
    checks = dict(version.checks or {})
    rows = session.scalars(
        select(DetectionRuleProofEvent)
        .where(DetectionRuleProofEvent.rule_id == rule_id)
        .order_by(DetectionRuleProofEvent.id)
    ).all()
    now = datetime.now(timezone.utc).isoformat()
    if not rows:
        skipped = too_large or 0  # a save whose every event was too large to keep
        if not (skipped or KEY in checks) and _last(session, rule_id)[0] in (
            None,
            "none",
        ):
            return None
        result: Dict[str, Any] = {
            "result": "none",
            "reason": "no kept events"
            + (f" ({skipped} too large to keep)" if skipped else ""),
            "kept": 0,
            "left": 0,
            "too_large": skipped,
            "dropped_by": [],
            "checked_at": now,
        }
    else:
        # Read in this transaction: an exception added in it counts.
        excepted = [] if baseline else _active(session, rule_id)
        judged, why_form = judge(rule.language, version.content, rows, excepted)
        form_missed, left = 0, 0
        dropped: Dict[int, int] = {}
        for form_ok, eids in judged:
            if not baseline and not form_ok:
                form_missed += 1
            elif not eids:
                left += 1
            else:  # a document two exceptions match counts once, against the first
                dropped[eids[0]] = dropped.get(eids[0], 0) + 1
        kept, dropped_by = len(rows), sorted(dropped)
        if left:
            reason = f"{left} of {kept} kept events left"
        else:
            parts = []
            if dropped_by:
                verb = "drops" if len(dropped_by) == 1 else "drop"
                parts.append(f"{_ids(dropped_by)} {verb} {sum(dropped.values())}")
            if form_missed:
                parts.append(
                    f"the current Sigma form no longer matches {form_missed}"
                    + (f" ({why_form})" if why_form else "")
                )
            reason = (
                " and ".join(parts) + f" of the {kept} kept events: none is left, "
                "so the copy would not alert on the events that proved it"
            )
        result = {
            "result": "pass" if left else "fail",
            "reason": reason,
            "kept": kept,
            "left": left,
            "too_large": (
                _too_large(session, rule_id) if too_large is None else too_large
            ),
            "dropped_by": dropped_by,
            "checked_at": now,
        }
        if form_missed:
            result["form_missed"] = form_missed
        if rule.language != "sigma":
            replay = checks.get("replay") or {}
            result["query_replayed"] = (
                replay.get("result") == "pass" and replay.get("source") == "siem"
            )
    session.execute(
        update(DetectionRuleVersion).where(where).values(checks={**checks, KEY: result})
    )
    old, old_reason = _last(session, rule_id)
    if (old, old_reason) != (result["result"], result["reason"]):
        sync._record_changes(
            session,
            [
                sync._change(
                    rule_id,
                    rule.latest_version,
                    KEY,
                    old,
                    result["result"],
                    result["reason"],
                )
            ],
            now,
        )
    return result


def answer(result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What an exception edit says about the kept events."""
    if result is None:
        return {"result": "none", "reason": "no kept events"}
    return {
        k: result[k]
        for k in ("result", "kept", "left", "dropped_by", "reason")
        if k in result
    }
