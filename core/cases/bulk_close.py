"""Console-only bulk close preview and execution (#7439).

Each ticked case is evaluated and closed on its own through
``CaseWorkflowService().close_case``, in its own transaction, so one skip,
lock contention, or failure never rolls back other cases.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import List, Mapping, Optional, Sequence, Tuple

from core.auth.permissions import may_read_case
from core.cases import case_alarm, case_records_service, close_check, elastic_alert_sync
from core.cases.case_state import case_run_refs, run_ids
from core.cases.case_workflow_service import _CAUSE_OMITTED, CaseWorkflowService
from core.cases.closure import (
    ClosureCategory,
    open_challenge,
    person_concluded,
    says_false,
)
from core.config import is_demo_mode
from core.exceptions import CaseBusy, CaseClosed
from core.storage.models import Case, CaseClosureInfo
from core.storage.service import DECISION, case_for_write
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

_CONFIRM_DISPOSITIONS = frozenset({"malicious", "suspicious"})
_ATTACK_CLOSE_OUTCOMES = frozenset(
    {ClosureCategory.ATTACK_CONFIRMED, ClosureCategory.ATTACK_BLOCKED}
)


def _dedupe_ids(case_ids: Sequence[str]) -> List[str]:
    seen: set[str] = set()
    out: List[str] = []
    for raw in case_ids:
        cid = (raw or "").strip()
        if cid and cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def _latest_completed_run(
    entry, facts: Mapping[str, Mapping]
) -> Tuple[Optional[str], Optional[str]]:
    if entry is None:
        return None, None
    refs = case_run_refs(entry.investigations, entry.runs, facts=facts)
    for ref, _ in refs:
        if not ref.get("withheld") and ref.get("status") == "completed":
            return ref.get("run_id"), ref.get("disposition")
    return None, None


def _confirmation_reasons(
    session,
    case: Case,
    closure: Optional[CaseClosureInfo],
    run_disposition: Optional[str],
) -> List[str]:
    reasons: List[str] = []
    if run_disposition in _CONFIRM_DISPOSITIONS:
        word = run_disposition.replace("_", " ")
        reasons.append(f"Latest completed run concluded {word}")
    if (
        closure is not None
        and person_concluded(session, closure)
        and closure.closure_category in close_check.ATTACK_OUTCOMES
    ):
        word = closure.closure_category.replace("_", " ")
        reasons.append(f"Standing person conclusion is {word}")
    if case.status != "closed" and case_alarm.live(case.alarm) is not None:
        reasons.append("Active attack alarm")
    return reasons


def _case_snapshot(
    session,
    case: Case,
    closure: Optional[CaseClosureInfo],
    items: List[dict],
    latest_run: Tuple[Optional[str], Optional[str]],
) -> str:
    challenge = open_challenge(closure)
    live_alarm = case_alarm.live(case.alarm)
    payload = {
        "status": case.status,
        "updated_at": case.updated_at.isoformat() if case.updated_at else None,
        "unsettled": close_check.fingerprint(items),
        "latest_run": [latest_run[0], latest_run[1]],
        "challenge": challenge.get("raised_at") if challenge else None,
        "standing": (
            [
                person_concluded(session, closure),
                closure.closure_category,
                closure.concluded_at.isoformat() if closure.concluded_at else None,
            ]
            if closure is not None
            else None
        ),
        "alarm": (
            (live_alarm.get("opened_at") or True) if live_alarm is not None else None
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, default=str).encode()
    return hashlib.sha256(encoded).hexdigest()[:24]


def preview_bulk_close(case_ids: Sequence[str]) -> dict:
    """Inspect ticked cases for bulk close without changing anything."""
    ids = _dedupe_ids(case_ids)
    if not ids:
        return {"cases": []}
    if is_demo_mode():
        return {
            "cases": [
                {
                    "case_id": cid,
                    "available": False,
                    "unavailable_reason": "Bulk close is not available in demo mode.",
                }
                for cid in ids
            ]
        }

    results: List[dict] = []
    with unit_of_work() as session:
        rows = {
            c.case_id: c
            for c in session.query(Case).filter(Case.case_id.in_(ids)).all()
            if may_read_case(c)
        }
        readable_ids = [cid for cid in ids if cid in rows]
        closures = (
            {
                cl.case_id: cl
                for cl in session.query(CaseClosureInfo)
                .filter(CaseClosureInfo.case_id.in_(readable_ids))
                .all()
            }
            if readable_ids
            else {}
        )
        found_runs = (
            case_records_service.cases_runs(session, readable_ids)
            if readable_ids
            else {}
        )
        all_run_ids = [
            rid
            for entry in found_runs.values()
            for rid in run_ids(entry.investigations, entry.runs)
        ]
        facts = (
            case_records_service.list_run_facts(session, all_run_ids)
            if all_run_ids
            else {}
        )

        for cid in ids:
            case = rows.get(cid)
            if case is None:
                results.append(
                    {
                        "case_id": cid,
                        "available": False,
                        "unavailable_reason": (
                            "Case not found or you do not have access to it."
                        ),
                    }
                )
                continue

            closure = closures.get(cid)
            already_closed = case.status == "closed"
            has_challenge = open_challenge(closure) is not None
            items = close_check.unsettled(cid)
            held = close_check.holding(items)
            unread_alerts = len(close_check.unread(items))
            latest_run = _latest_completed_run(found_runs.get(cid), facts)
            reasons = _confirmation_reasons(session, case, closure, latest_run[1])
            closable = not already_closed and not has_challenge and len(held) == 0
            results.append(
                {
                    "case_id": cid,
                    "available": True,
                    "title": case.title,
                    "status": case.status,
                    "already_closed": already_closed,
                    "open_challenge": has_challenge,
                    "holding": held,
                    "unread_alerts": unread_alerts,
                    "run_disposition": latest_run[1],
                    "needs_confirmation": bool(reasons),
                    "confirmation_reasons": reasons,
                    "closable": closable,
                    "snapshot": _case_snapshot(
                        session, case, closure, items, latest_run
                    ),
                }
            )
    return {"cases": results}


def execute_bulk_close(
    *,
    case_ids: Sequence[str],
    category: ClosureCategory,
    closed_by: str,
    false_positive_reason: Optional[str] = None,
    false_positive_cause: object = _CAUSE_OMITTED,
    closure_notes: Optional[str] = None,
    reason: Optional[str] = None,
    snapshots: Optional[Mapping[str, str]] = None,
    confirmed_case_ids: Sequence[str] = (),
) -> dict:
    """Close each eligible case in its own transaction, skipping and naming the rest."""
    ids = _dedupe_ids(case_ids)
    if is_demo_mode():
        return {
            "closed": [],
            "skipped": [
                {
                    "case_id": cid,
                    "title": None,
                    "code": "unavailable",
                    "reason": "Bulk close is not available in demo mode.",
                }
                for cid in ids
            ],
        }
    confirmed = set(confirmed_case_ids)
    seen_snapshots: Mapping[str, str] = snapshots or {}
    is_bulk = len(ids) > 1
    effective_reason = (
        (reason or "").strip()
        or (false_positive_reason or "").strip()
        or (closure_notes or "").strip()
        or None
    )
    waive_confirmation = category in _ATTACK_CLOSE_OUTCOMES
    is_false = says_false(category.value)
    fp_reason = (
        (false_positive_reason or "").strip() or effective_reason
        if is_false
        else (false_positive_reason or None)
    )
    notes = (
        (closure_notes or "").strip() or None
        if is_false
        else (closure_notes or "").strip() or effective_reason
    )
    service = CaseWorkflowService()

    closed: List[dict] = []
    skipped: List[dict] = []

    for cid in ids:
        title: Optional[str] = None
        try:
            with unit_of_work() as session:
                case = case_for_write(session, cid, write=DECISION)
                if not isinstance(case, Case):
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": None,
                            "code": "unavailable",
                            "reason": "Case not found or unavailable.",
                        }
                    )
                    continue

                title = case.title
                if case.status == "closed":
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "already_closed",
                            "reason": (
                                "Already closed; existing outcome and reason "
                                "left unchanged."
                            ),
                        }
                    )
                    continue

                closure = session.get(CaseClosureInfo, cid, populate_existing=True)
                if open_challenge(closure) is not None:
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "open_challenge",
                            "reason": (
                                "Has an open agent challenge that needs its own answer."
                            ),
                        }
                    )
                    continue

                items = close_check.unsettled(cid, outcome=category.value)
                held = close_check.holding(items)
                if held:
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "holding",
                            "reason": close_check.said(held),
                        }
                    )
                    continue

                found_runs = case_records_service.cases_runs(session, [cid])
                entry = found_runs.get(cid)
                rids = run_ids(entry.investigations, entry.runs) if entry else []
                facts = (
                    case_records_service.list_run_facts(session, rids) if rids else {}
                )
                latest_run = _latest_completed_run(entry, facts)
                current_snapshot = _case_snapshot(
                    session, case, closure, items, latest_run
                )
                expected_snapshot = seen_snapshots.get(cid)
                if expected_snapshot is None:
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "changed",
                            "reason": (
                                "Not previewed before closing; reopen the dialog "
                                "and try again."
                            ),
                        }
                    )
                    continue
                if expected_snapshot != current_snapshot:
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "changed",
                            "reason": "Changed while the dialog was open.",
                        }
                    )
                    continue

                if not waive_confirmation:
                    reasons = _confirmation_reasons(
                        session, case, closure, latest_run[1]
                    )
                    if reasons and cid not in confirmed:
                        skipped.append(
                            {
                                "case_id": cid,
                                "title": title,
                                "code": "needs_confirmation",
                                "reason": (
                                    "; ".join(reasons)
                                    + " — requires separate confirmation."
                                ),
                            }
                        )
                        continue

                kwargs = {}
                if false_positive_cause is not _CAUSE_OMITTED:
                    kwargs["false_positive_cause"] = false_positive_cause

                closed_row = service.close_case(
                    session,
                    cid,
                    closure_category=category,
                    closed_by=closed_by,
                    false_positive_reason=fp_reason,
                    closure_notes=notes,
                    reason=effective_reason,
                    closed_over=items,
                    bulk_close=is_bulk,
                    **kwargs,
                )
                if closed_row is None:
                    skipped.append(
                        {
                            "case_id": cid,
                            "title": title,
                            "code": "unavailable",
                            "reason": "Case not found or unavailable.",
                        }
                    )
                    continue
                elastic_alert_sync.queue(session, cid, closed_by)
            closed.append({"case_id": cid, "title": title})
        except CaseBusy:
            skipped.append(
                {
                    "case_id": cid,
                    "title": title,
                    "code": "busy",
                    "reason": "Case is busy with another update; try again.",
                }
            )
        except CaseClosed:
            skipped.append(
                {
                    "case_id": cid,
                    "title": title,
                    "code": "already_closed",
                    "reason": (
                        "Already closed; existing outcome and reason left unchanged."
                    ),
                }
            )
        except Exception:  # noqa: BLE001 — isolate per-case failures
            logger.exception("Bulk close failed for case %s", cid)
            skipped.append(
                {
                    "case_id": cid,
                    "title": title,
                    "code": "error",
                    "reason": "Could not close this case; try again.",
                }
            )

    return {"closed": closed, "skipped": skipped}
