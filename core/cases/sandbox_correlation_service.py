"""Correlate completed sandbox reports into case evidence + IOCs.

Sandbox reports (CAPE, Joe, Hybrid Analysis, Any.Run) are large JSON blobs.
This service normalises their salient parts into Vigil's existing
``CaseEvidence`` and ``CaseIOC`` tables so they show up on the case view
alongside human-entered evidence, without needing a new schema.

Design notes
------------
- ``CaseEvidence.analysis_results`` (JSONB) is the natural home for the raw
  sandbox report. We also populate ``file_hash_*`` when the report exposes a
  primary sample hash.
- ``CaseIOC`` is used for extracted IOCs (network IPs/domains/URLs, dropped
  file hashes, mutexes). Per-IOC ``enrichment_data`` captures which sandbox
  report it came from, for back-reference.
- ``_normalise_hybrid`` and ``_normalise_cape`` return ``score`` on CAPE's
  0-10 malscore scale, so ``reputation_score``, threat level and confidence
  read one scale for both. Other vendors' scores are not rescaled yet.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.auth.permissions import builtin_reader
from core.cases import case_trail
from core.cases.case_ioc_service import mark_fields
from core.integrations.cape_sandbox.report import extract_iocs
from core.storage.models import Case, CaseEvidence, CaseIOC, case_findings
from core.storage.service import OPEN, case_for_write, in_database
from core.storage.shared_ioc_repository import reconcile_case_safely
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

POLLER = "sandbox-poller"


class SandboxCorrelationService:
    """Attach a sandbox report to a finding's cases as evidence + IOCs."""

    def attach_report(
        self,
        finding_id: str,
        sandbox_name: str,
        task_id: str,
        report: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Insert one ``CaseEvidence`` row + N ``CaseIOC`` rows per linked case.

        A report already attached for (case, sandbox, task) is not inserted
        again. Raises on any DB failure, after rolling the whole report back.
        Returns a small summary dict for caller logging.

        Every linked case is taken through the gate in case-id order before
        anything is inserted (#6965), a restricted one included, so the report
        and an indicator's sandbox history are written under the case's lock.
        Each case gets a ``case.evidence`` entry for the report and a
        ``case.ioc`` entry per new indicator.
        """
        with builtin_reader(), unit_of_work() as session:
            case_ids = sorted(
                set(
                    session.scalars(
                        select(case_findings.c.case_id).where(
                            case_findings.c.finding_id == finding_id
                        )
                    )
                )
            )
            # Waits: nothing would retry the poller's attach. The result of an
            # action under way: a closed case takes it, marked (#6967).
            taken = [
                case_id
                for case_id in case_ids
                if isinstance(
                    case_for_write(
                        in_database(session), case_id, wait=True, write=OPEN
                    ),
                    Case,
                )
            ]
            normalised = _normalise_report(sandbox_name, report)
            evidence_ids = []
            iocs_added = 0
            for case_id in taken:
                existing = (
                    session.query(CaseEvidence)
                    .filter(
                        CaseEvidence.case_id == case_id,
                        CaseEvidence.evidence_type == "sandbox_report",
                        CaseEvidence.source == sandbox_name,
                        CaseEvidence.analysis_results["task_id"].as_string() == task_id,
                    )
                    .first()
                )
                if existing:
                    evidence_ids.append(existing.evidence_id)
                    continue

                evidence = CaseEvidence(
                    case_id=case_id,
                    evidence_type="sandbox_report",
                    name=f"{sandbox_name} report {task_id}",
                    description=f"Automated sandbox detonation from {sandbox_name}",
                    file_path=None,
                    file_size=None,
                    file_hash_md5=normalised.get("md5"),
                    file_hash_sha256=normalised.get("sha256"),
                    source=sandbox_name,
                    collected_by=POLLER,
                    collected_at=utcnow(),
                    chain_of_custody=[
                        {
                            "timestamp": utcnow().isoformat(),
                            "action": "collected",
                            "user": POLLER,
                            "notes": f"Retrieved from {sandbox_name} task {task_id}",
                        }
                    ],
                    analysis_results={
                        "sandbox": sandbox_name,
                        "task_id": task_id,
                        "verdict": normalised.get("verdict"),
                        "score": normalised.get("score"),
                        "mitre_techniques": normalised.get("mitre_techniques", []),
                        "raw": report,
                    },
                    tags=["sandbox", sandbox_name],
                )
                session.add(evidence)
                session.flush()
                evidence_ids.append(evidence.evidence_id)
                case_trail.append_or_legacy(
                    session,
                    action=case_trail.EVIDENCE,
                    signed_in=POLLER,
                    case_id=case_id,
                    operator_text=evidence.name,
                    ids=lambda: {
                        "evidence_id": evidence.evidence_id,
                        "file_hash_sha256": evidence.file_hash_sha256,
                        "file_hash_md5": evidence.file_hash_md5,
                    },
                )

                for ioc_type, value in _iter_iocs(normalised.get("iocs", {})):
                    ioc = self._upsert_ioc(
                        session=session,
                        case_id=case_id,
                        ioc_type=ioc_type,
                        value=value,
                        source=sandbox_name,
                        sandbox_task_id=task_id,
                        score=normalised.get("score"),
                    )
                    if ioc is None:
                        continue
                    iocs_added += 1
                    session.flush()
                    case_trail.append_or_legacy(
                        session,
                        action=case_trail.IOC,
                        signed_in=POLLER,
                        case_id=case_id,
                        operator_text=value,
                        ids=lambda: {
                            "ioc_id": ioc.ioc_id,
                            "ioc_type": ioc.ioc_type,
                        },
                    )
                reconcile_case_safely(session, case_id)

            return {
                "evidence_ids": evidence_ids,
                "iocs_added": iocs_added,
                "verdict": normalised.get("verdict"),
            }

    # ---------- internals ----------

    def _upsert_ioc(
        self,
        session: Session,
        case_id: str,
        ioc_type: str,
        value: str,
        source: str,
        sandbox_task_id: str,
        score: Optional[float],
    ) -> Optional[CaseIOC]:
        """The new indicator, or None when there is none (an existing one has
        this run added to its sandbox history, read under the case's lock)."""
        if not value:
            return None
        existing = (
            session.query(CaseIOC)
            .filter(
                CaseIOC.case_id == case_id,
                CaseIOC.ioc_type == ioc_type,
                CaseIOC.value == value,
            )
            .populate_existing()
            .first()
        )
        now = utcnow()
        enrichment_chunk = {
            "sandbox": source,
            "task_id": sandbox_task_id,
            "observed_at": now.isoformat(),
        }
        if existing:
            existing.last_seen = now
            merged = dict(existing.enrichment_data or {})
            runs = list(merged.get("sandbox_runs") or [])
            runs.append(enrichment_chunk)
            merged["sandbox_runs"] = runs[-10:]
            existing.enrichment_data = merged
            if score is not None:
                existing.reputation_score = max(
                    existing.reputation_score or 0.0, float(score)
                )
            return None

        ioc = CaseIOC(
            case_id=case_id,
            ioc_type=ioc_type,
            value=value,
            threat_level=_score_to_threat_level(score),
            confidence=_score_to_confidence(score),
            source=source,
            first_seen=now,
            last_seen=now,
            enrichment_data={"sandbox_runs": [enrichment_chunk]},
            reputation_score=float(score) if score is not None else None,
            tags=["sandbox", source],
            is_active=True,
            **mark_fields(session, case_id, ioc_type, value),
        )
        session.add(ioc)
        return ioc


# ---------- pure helpers (unit-testable without a DB) ----------


def _normalise_report(sandbox_name: str, report: Dict[str, Any]) -> Dict[str, Any]:
    """Pick a common subset of fields across sandbox vendors."""
    normalise = {
        "cape": _normalise_cape,
        "joe_sandbox": _normalise_joe,
        "hybrid_analysis": _normalise_hybrid,
        "anyrun": _normalise_anyrun,
    }.get(sandbox_name)
    if normalise:
        return normalise(report)
    return {"iocs": {}, "mitre_techniques": [], "verdict": None, "score": None}


def _normalise_cape(report: Dict[str, Any]) -> Dict[str, Any]:
    analysis = report.get("data") if isinstance(report.get("data"), dict) else report
    target = (analysis.get("target") or {}).get("file", {}) or {}
    info = analysis.get("info") or {}
    malscore = info.get("score")
    signatures = analysis.get("signatures") or []

    mitre = []
    for sig in signatures:
        for tech in sig.get("ttp", []) or []:
            if isinstance(tech, str) and tech.upper().startswith("T"):
                mitre.append(tech)

    return {
        "md5": target.get("md5"),
        "sha256": target.get("sha256"),
        "score": malscore,
        "verdict": _cape_verdict(malscore),
        "mitre_techniques": sorted(set(mitre)),
        "iocs": extract_iocs(analysis),
    }


def _normalise_joe(report: Dict[str, Any]) -> Dict[str, Any]:
    analysis = report.get("analysis") or report
    score = analysis.get("detection", {}).get("score")
    verdict = analysis.get("detection", {}).get("category")
    return {
        "md5": analysis.get("md5"),
        "sha256": analysis.get("sha256"),
        "score": score,
        "verdict": verdict,
        "mitre_techniques": analysis.get("mitre", []) or [],
        "iocs": _flatten_iocs(analysis.get("iocs", {})),
    }


def _normalise_hybrid(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "md5": report.get("md5"),
        "sha256": report.get("sha256"),
        "score": _percent_to_tenths(report.get("threat_score")),
        "verdict": report.get("verdict"),
        "mitre_techniques": report.get("mitre_attcks", []) or [],
        "iocs": _flatten_iocs(
            {
                "ip": report.get("hosts", []) or [],
                "domain": report.get("domains", []) or [],
            }
        ),
    }


def _normalise_anyrun(report: Dict[str, Any]) -> Dict[str, Any]:
    data = report.get("data") or report
    return {
        "md5": (data.get("sample") or {}).get("md5"),
        "sha256": (data.get("sample") or {}).get("sha256"),
        "score": data.get("scores", {}).get("malconf"),
        "verdict": data.get("verdict"),
        "mitre_techniques": [],
        "iocs": _flatten_iocs(data.get("iocs", {})),
    }


def _percent_to_tenths(score: Any) -> Optional[float]:
    try:
        return float(score) / 10.0
    except (TypeError, ValueError):
        return None


def _flatten_iocs(raw: Dict[str, Any]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {
        "ip": [],
        "domain": [],
        "url": [],
        "hash": [],
        "mutex": [],
    }
    for key, bucket in (raw or {}).items():
        norm = key.lower()
        if norm in out and isinstance(bucket, list):
            for item in bucket:
                if isinstance(item, str):
                    out[norm].append(item)
                elif isinstance(item, dict):
                    val = item.get("value") or item.get("address") or item.get("url")
                    if val:
                        out[norm].append(val)
    return out


def _iter_iocs(iocs: Dict[str, List[str]]):
    seen = set()
    for ioc_type, values in iocs.items():
        for v in values or []:
            key = (ioc_type, v)
            if key in seen or not v:
                continue
            seen.add(key)
            yield ioc_type, v


def _cape_verdict(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 8:
        return "malicious"
    if s >= 5:
        return "suspicious"
    if s > 0:
        return "benign"
    return "clean"


def _score_to_threat_level(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 8:
        return "critical"
    if s >= 6:
        return "high"
    if s >= 3:
        return "medium"
    return "low"


def _score_to_confidence(score: Optional[float]) -> Optional[float]:
    if score is None:
        return None
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    return max(0.0, min(1.0, s / 10.0))
