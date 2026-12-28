"""What became of each KEV entry in the Day 1 Report's list (#6002), read when viewed.

Nothing here is stored: no CVE, host or hunt state enters the report's record, an AI
summary or an email. Each answer comes from the code that decides it, so the list cannot
disagree with the run: the techniques from CTID (``kev_ctid``), their standing from the
gaps run's own judge (``gap_run.KevJudge``) over cheap catalog reads (not
``identify_gaps``, which also reads alerts and the ledger), a draft's stage from its
proposal and its copy's rollout facts, and a host's hunt from the offer pass's own hold
(``kev_hunts.hunt_states``). The draft side needs ``detections.read``.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from core import kev_ctid
from core.auth.permissions import missing_permission
from core.config import get_settings
from core.detections import gap_run
from core.detections.engineering import proposals
from core.detections.gaps import technique_check
from core.detections.inventory import catalog
from core.integrations.readiness import DESKTOP_LINE
from core.reporting.kev_hunts import (
    HUNTED,
    NO_HOST_NAME,
    QUEUED,
    RULE_NAMES,
    daemon_wait,
    hunt_states,
)
from core.storage.models import DetectionProposal
from core.storage.models.detection_proposal import ProposalState
from core.time import utcnow

NEEDS_DRAFTS = "detections.read"
# Where a draft opens: the Detections screen's Proposed tab.
PROPOSAL_LINK = "/detections?tab=proposed&proposal="
# Stages that are not a draft's own: the entry has none yet.
DUE = "due"
NOT_DRAFTED = "not drafted: blind spot"
WAITING = "waiting for the gaps run"


class Follow:
    """One view's reader. Entries repeat on each source's row, so each CVE is read once."""

    def __init__(
        self, session: Session, user_id: Optional[str], daemon: Optional[str] = None
    ) -> None:
        """``user_id`` None is a machine (the build's totals): no reader's permission.
        ``daemon`` is the background service's state when the view read it; None makes
        no claim about it (the totals, /mcp)."""
        self.session = session
        self.user_id = user_id
        self.daemon = daemon
        self.wait = daemon_wait(daemon)
        self._gaps_off: Optional[bool] = None
        self.desktop = get_settings().vigil_desktop_app
        self.drafts_ok = (
            user_id is None
            or missing_permission(user_id, NEEDS_DRAFTS, session) is None
        )
        self._entries: Dict[str, dict] = {}
        self._covered: Dict[str, bool] = {}
        self._drafts: Optional[Dict[Any, Any]] = None

    def _cover(self, cves: List[str]) -> None:
        """Whether a rule names each CVE not read yet, in one bulk read."""
        new = [c for c in dict.fromkeys(cves) if c not in self._covered]
        if new:
            hit = catalog.covered_cves(new)
            self._covered.update((c, c in hit) for c in new)

    def covered(self, cve: str) -> bool:
        self._cover([cve])
        return self._covered[cve]

    def attach(self, entries: List[dict]) -> None:
        """Set each entry's ``follow`` and ``hunt``, and each host's ``hunt``, in place.
        A host's ``hunt`` is the pass's own ``Held`` (it carries its ``reason``) or "due".
        A host's ``result`` and ``case_link`` are its newest hunt's outcome, for a signed-in
        reader only (a machine's totals have none).
        """
        self._read([e["cve"] for e in entries])
        hunts: Dict[Tuple[str, str], Optional[str]] = {}
        found: Dict[Tuple[str, str], dict] = {}
        if not self.desktop:
            hunts, found = hunt_states(
                self.session,
                [(e["cve"], h["host"]) for e in entries for h in e["hosts"]],
                utcnow(),
                self.covered,
                self.user_id,
            )
        for entry in entries:
            entry["follow"] = self._entries[entry["cve"]]
            for host in entry["hosts"]:
                host["hunt"] = (
                    DESKTOP_LINE
                    if self.desktop
                    else hunts[entry["cve"], host["host"]]
                    or (f"waiting: {self.wait}" if self.wait else DUE)
                )
                if result := found.get((entry["cve"], host["host"])):
                    host["result"] = result["outcome"]
                    host["case_link"] = result["link"]
            entry["hunt"] = DESKTOP_LINE if self.desktop else _summary(entry["hosts"])

    def _read(self, cves: List[str]) -> None:
        self._cover(cves)  # hunt_states and the judge below ask each of these
        new = [c for c in dict.fromkeys(cves) if c not in self._entries]
        mapped = {c: kev_ctid.mapped(c) for c in new}
        techniques = {
            t for m in mapped.values() if m for t, _ in gap_run.kev_techniques(m)
        }
        judge = None
        if techniques:
            report = {
                "techniques_checked": technique_check(
                    techniques,
                    catalog.rules_by_technique(),
                    catalog.siem_checks_by_technique(),
                ),
                "blind_spots": catalog.blind_spots(),
            }
            judge = gap_run.KevJudge(
                report,
                {
                    c
                    for c, m in mapped.items()
                    if m and m.exploitation and self.covered(c)
                },
                catalog.siem_rules_by_technique(),
            )
        for cve, found in mapped.items():
            follow: Dict[str, Any] = {
                "unmapped": None if found else kev_ctid.unmapped_text(),
                "techniques": [],
                "draft_needs": None if self.drafts_ok else NEEDS_DRAFTS,
            }
            for technique, exploitation in (
                gap_run.kev_techniques(found) if found else ()
            ):
                kind, detail = judge.verdict(technique, exploitation, cve)
                follow["techniques"].append(
                    {
                        "technique": technique,
                        "exploitation": exploitation,
                        **_standing(kind, detail, exploitation),
                        "draft": self._draft(
                            technique, exploitation, cve, kind, detail
                        ),
                    }
                )
            self._entries[cve] = follow

    def _draft(
        self, technique: str, exploitation: bool, cve: str, kind: str, detail: str
    ) -> Optional[dict]:
        if not self.drafts_ok:
            return None
        if self.desktop:
            return {"stage": DESKTOP_LINE, "state": DESKTOP_LINE}
        found = self._proposals().get((technique, cve if exploitation else None))
        if found:
            return found
        if kind == "blind":
            return {
                "stage": NOT_DRAFTED,
                "state": f"not drafted: blind spot {detail}",
            }
        if kind == "gap":
            if self.wait:
                # An unread service is not a draft that will never come.
                words = (
                    f"{WAITING}: {self.wait}"
                    if self.daemon == "unknown"
                    else f"not drafted: {self.wait}"
                )
                return {"stage": words, "state": words}
            if self.daemon == "running" and self._gaps_run_off():
                words = "not drafted: gaps run switched off"
                return {"stage": words, "state": words}
            return {"stage": WAITING, "state": WAITING}
        return None

    def _gaps_run_off(self) -> bool:
        if self._gaps_off is None:
            self._gaps_off = gap_run.gaps_run_off()
        return self._gaps_off

    def _proposals(self) -> Dict[Tuple[str, Optional[str]], dict]:
        """The gaps run's KEV drafts by (technique, CVE); a technique that is not an
        entry's exploitation technique has one draft whichever CVE raised it (its gap
        is per technique). A draft not rejected wins, then the newest."""
        if self._drafts is not None:
            return self._drafts
        drafts = _kev_drafts(self.session)
        out: Dict[Tuple[str, Optional[str]], dict] = {}
        # Oldest first, rejected before the rest: the last write is the one that shows.
        for p, stage, state in sorted(
            reversed(drafts), key=lambda d: d[0].state != ProposalState.REJECTED
        ):
            gap = (p.origin or {}).get("gap") or {}
            key = (
                p.technique or "",
                gap.get("cve") if gap.get("exploitation") else None,
            )
            out[key] = {
                "stage": stage,
                "state": state,
                "proposal_id": p.proposal_id,
                "link": PROPOSAL_LINK + p.proposal_id,
                "cve": gap.get("cve"),
            }
        self._drafts = out
        return out


def _kev_drafts(session: Session) -> List[Tuple[DetectionProposal, str, str]]:
    """Every gaps-run KEV proposal, newest first, with its (stage, in words)."""
    rows = session.scalars(
        select(DetectionProposal)
        .where(
            DetectionProposal.origin["source"].astext == proposals.GAPS_RUN,
            DetectionProposal.origin["gap"]["kind"].astext == gap_run.KEV,
        )
        .order_by(DetectionProposal.created_at.desc())
    ).all()
    steps = proposals._link_steps(session, [p.proposal_id for p in rows])
    links = {
        p.proposal_id: proposals._links(p, steps.get(p.proposal_id, ())) for p in rows
    }
    copies = _copies(session, {r for v in links.values() for r in v["rule_ids"]})
    return [(p, *_state(p, links[p.proposal_id], copies)) for p in rows]


def _standing(kind: str, detail: str, exploitation: bool) -> Dict[str, Any]:
    """Whether a technique is covered, in the gaps run's terms."""
    if kind == "unknown":
        return {"covered": None, "release": f"not in Vigil's ATT&CK release ({detail})"}
    if kind == "skip":
        return {"covered": None, "release": "not a technique id"}
    if kind == "covered":
        return {
            "covered": True,
            "coverage": (
                "an active rule names this CVE"
                if exploitation
                else "an active SIEM rule passes Runs and Sees on it"
            ),
        }
    return {
        "covered": False,
        "coverage": (
            "no active rule names this CVE in a field Vigil reads"
            if exploitation
            else "no SIEM rule passes both Runs and Sees on it"
        ),
    }


def _summary(hosts: List[dict]) -> str:
    return ", ".join(
        f"{label} ({n} host{'' if n == 1 else 's'})"
        for label, n in Counter(h["hunt"] for h in hosts).most_common()
    )


def _copies(session: Session, rule_ids: set) -> Dict[int, dict]:
    """Each attached copy's stage, Runs check, why it is unproven and its shadow hits."""
    if not rule_ids:
        return {}
    from core.detections.inventory.rollout import _week
    from core.detections.inventory.rollout_limits import read_limits

    rows = catalog._copy_rows(session, rule_ids)
    stage = catalog.CURRENT_STAGE
    staged = {
        rid: (st, at)
        for rid, st, at in session.execute(
            select(stage).where(stage.c.rule_id.in_(rule_ids))
        )
    }
    stages = {rid: st for rid, (st, _) in staged.items()}
    unproven = catalog._unproven(rows, catalog._sensor_counts(session, rows, staged))
    week = _week(datetime.now(timezone.utc), read_limits().shadow_days)
    out = {}
    for r in rows:
        checks = r.checks or {}
        days = (checks.get("shadow") or {}).get("days") or {}
        out[r.id] = {
            "language": r.language,
            "stage": stages.get(r.id),
            "runs": checks.get("runs") or {},
            "unproven": unproven.get(r.id),
            "hits": sum(int(days.get(d) or 0) for d in week),
        }
    return out


def _state(
    p: DetectionProposal, links: dict, copies: Dict[int, dict]
) -> Tuple[str, str]:
    """A draft's (stage, in words): its proposal's, then its copy's (the latest save's,
    else a SIEM copy before its Sigma form) as the rollout holds it. The stage is the
    words without a reason, a hit count or a date, so a count can group by it."""
    if not links["rule_ids"]:
        stage = (
            "rejected"
            if p.state == ProposalState.REJECTED
            else "drafted, no rule saved yet"
        )
        return stage, stage
    held = [copies[r] for r in links["rule_ids"] if r in copies]
    mine = copies.get(p.rule_id) if p.rule_id is not None else None
    main = (
        mine
        or next((c for c in held if c["language"] != "sigma"), None)
        or (held[0] if held else None)
    )
    if main is None:
        return "its rule was removed", "its rule was removed"
    stage = main["stage"]
    if stage == "shadow":
        runs = main["runs"]
        if runs.get("result") == "unknown" and runs.get("reason"):
            return (
                "cannot run in shadow on this SIEM",
                f"cannot run in shadow on this SIEM: {runs['reason']}",
            )
        if main["unproven"]:
            from core.detections.inventory.rollout import KEPT_HELD

            if main["unproven"].startswith(KEPT_HELD):  # its exceptions drop its proof
                return KEPT_HELD, main["unproven"]
            n = main["hits"]
            hits = f"{n} shadow {'hit' if n == 1 else 'hits'}"
            # A Wazuh copy is shown to fire by a shadow run's hit; the others by a person.
            if main["language"] == "wazuh":
                words = "in shadow until a shadow run sees it hit"
                return words, f"{words} ({hits})"
            words = "waiting for a person: no attack evidence"
            return words, f"{words} ({hits})"
        return "in shadow", "in shadow"
    words = {"live": "live", "off": "switched off"}.get(stage, "saved, not staged")
    return words, words


def totals(session: Session) -> Dict[str, Any]:
    """The Day 1 Report's frozen counts, over the entries detected on a served host: the
    list's own reads, as a machine, so they cannot disagree with it. Counts only: no CVE,
    host, user, Case or hunt result. An entry is hunted when a hunt has launched on any of
    its hosts; otherwise it is held for one reason (a rule names it, queued, no usable
    host name) or due. Drafts are counted by stage, one per draft (or per CVE and technique
    where none is drafted); an entry CTID does not map counts as one "not mapped"."""
    from core.reporting import kev_hosts  # kev_hosts imports this module

    entries = kev_hosts.detected_entries(session)
    follow = Follow(session, None)
    follow.attach(entries)
    out: Dict[str, Any] = {"entries": len(entries)}
    if follow.desktop:
        return {**out, "hunts_line": DESKTOP_LINE, "drafts_line": DESKTOP_LINE}
    hunted, due = 0, 0
    held: Counter = Counter()
    drafts: Counter = Counter()
    seen = set()
    for entry in entries:
        reasons = {getattr(h["hunt"], "reason", DUE) for h in entry["hosts"]}
        # One reason each, the one that comes first; none is due.
        first = next(
            (
                r
                for r in (*HUNTED, RULE_NAMES, QUEUED, DUE, NO_HOST_NAME)
                if r in reasons
            ),
            DUE,
        )
        if first in HUNTED:
            hunted += 1
        elif first == DUE:
            due += 1
        else:
            held[first] += 1
        if entry["follow"]["unmapped"]:
            drafts["not mapped"] += 1
        for t in entry["follow"]["techniques"]:
            d = t["draft"]
            key = d and (d.get("proposal_id") or (entry["cve"], t["technique"]))
            if d and key not in seen:
                seen.add(key)
                drafts[d["stage"]] += 1
    return {
        **out,
        "hunted": hunted,
        "due": due,
        "not_hunted": dict(held),
        "drafts": dict(drafts),
    }


ENDINGS = ("proven", "disproven", "handed_off", "inconclusive")


def per_catalog(session: Session) -> Dict[str, Any]:
    """What each catalog is worth at this site (#7370), counted when read: its entries
    and those found on a host, its KEV hunts by how they ended, its KEV rules drafted
    and live, and for This site its adds by people and by runs and a person's removals.
    Counts only: no CVE, host, Case or link. A hunt or rule is counted under the names
    stored with it (``CISA KEV`` when it predates them; none when no catalog listed it
    then), so a removed catalog keeps its past ones. Read as Vigil: no reader's
    permission or Case access narrows it."""
    from core import kev
    from core.reporting import kev_hosts
    from core.reporting.kev_hunts import _coverage, kev_rows, names

    def blank(name: str, current: bool) -> Dict[str, Any]:
        return {
            "name": name,
            "current": current,
            "entries": 0,
            "on_hosts": 0,
            "hunts": dict.fromkeys(ENDINGS, 0),
            "rules": {"drafted": 0, "live": 0},
            "site": None,
        }

    # CISA's first, the added catalogs, then This site, as the catalogs card lists them.
    added = [r["name"] for r in kev._catalogs(session) if not r.get("site")]
    out = {n: blank(n, True) for n in [kev.CISA_NAME, *added, kev.SITE_NAME]}

    def at(name: str) -> Dict[str, Any]:
        return out.setdefault(name, blank(name, False))

    detected = {e["cve"] for e in kev_hosts.detected_entries(session)}
    for entry in kev.effective(session)["vulnerabilities"]:
        for name in dict.fromkeys(c["name"] for c in entry["catalogs"]):
            at(name)["entries"] += 1
            at(name)["on_hosts"] += entry["cveID"] in detected

    log = kev._site(session).get("log", [])
    out[kev.SITE_NAME]["site"] = {
        "adds_by_people": sum(
            e["act"] == "add" and e["kind"] == kev.PERSON for e in log
        ),
        "adds_by_agents": sum(
            e["act"] == "add" and e["kind"] == kev.AGENT for e in log
        ),
        "removals": sum(e["act"] == "remove" for e in log),
    }

    lines: Dict[str, str] = {}
    if get_settings().vigil_desktop_app:
        lines = {"hunts_line": DESKTOP_LINE, "rules_line": DESKTOP_LINE}
    else:
        rows = kev_rows(session)
        # A hunt's own coverage entries, one per host it covered.
        outcomes: Dict[str, set] = {}
        for entries in _coverage(session, rows).values():
            for e in entries:
                if e.outcome:
                    outcomes.setdefault(e.investigation_id, set()).add(e.outcome)
        for row in rows:
            got = (
                outcomes.get(row.investigation_id) if row.state == "launched" else None
            )
            if not got:
                continue  # queued, running, or ended without concluding
            # The most decided of its hosts' endings speaks for the hunt.
            ending = next((o for o in ENDINGS[:3] if o in got), "inconclusive")
            for name in dict.fromkeys(
                (kev.CISA_NAME,) if row.catalogs is None else row.catalogs
            ):
                at(name)["hunts"][ending] += 1
        # One per proposal (not folded per technique and CVE, as the list shows them).
        for p, stage, _ in _kev_drafts(session):
            sources = names(((p.origin or {}).get("gap") or {}).get("sources"))
            for name in dict.fromkeys(sources or (kev.CISA_NAME,)):
                at(name)["rules"]["drafted"] += 1
                at(name)["rules"]["live"] += stage == "live"
    if lines:
        for c in out.values():
            c["hunts"] = c["rules"] = None
    return {"catalogs": list(out.values()), **lines}
