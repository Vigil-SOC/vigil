"""An insider lead: a finding that names an account, as a hunt on that account's
data movement (#4745).

The proposal is an execute body: one falsifiable hypothesis per ``user`` Entity
Key on the finding, that key its subject, on a restricted case. Nothing here
starts a hunt or asks the identity provider anything: the hunt does that.

The lead list (#4778) is one SystemConfig row per kind (#5872): insider,
``workflows.insider_leads``, decoy, ``workflows.decoy_leads``, and credential,
``workflows.credential_leads`` (#6588), each ``{sources, rule_names, readers,
teams}``, the decoy row also ``steps``, the
step map of ``core.workflows.decoy_steps``. A finding is a lead when its
``data_source`` is in ``sources`` or its title is in ``rule_names``. No row, an
unreadable one, or no matchers is off: there is no separate switch. The readers
and teams are checked when a person writes the row, and are who read the cases
those leads open. One matcher is on one kind only; when a finding matches two,
the rule name beats the source.

A decoy lead hunts whichever ``agent:`` key read the decoy, else the ``user``
key it was read as, else the source address it was read from (#6350 decision
5), with two claims per subject naming what the applied site declares about it
(#5863 decisions 1 and 6).

A credential lead hunts the application identity an alert says was used from a
new source: the finding's ``user`` keys, else its ``arn``, else its ``email``,
one claim each that someone else holds its credential, naming the finding's
source addresses (or hosts) and any declared agent listing the identity.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.memory.entity_keys import finding_entity_keys
from core.memory.hunt_coverage import EXECUTE_PATH, build_proposal
from core.workflows.hypothesis_subjects import subject_refusal

logger = logging.getLogger(__name__)

LEADS_KEY = "workflows.insider_leads"
DECOY_LEADS_KEY = "workflows.decoy_leads"
CREDENTIAL_LEADS_KEY = "workflows.credential_leads"
LIST_KEYS = {
    "insider": LEADS_KEY,
    "decoy": DECOY_LEADS_KEY,
    "credential": CREDENTIAL_LEADS_KEY,
}
PERSON_MUST_LEADS = (
    "A person must do this: adding a source, rule name, reader or team widens "
    "which findings start an insider hunt and who reads its cases"
)
NO_ACCOUNT = "names no account, so it is not an insider lead"
NO_READER_KEY = "names no agent, account or source address, so it is not a decoy lead"
NO_IDENTITY = (
    "names no identity (account, ARN or email), so it is not a credential lead"
)
# Names past this many are counted, so a claim stays one readable line.
NAMED = 5


class LeadRefused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def _claim(key: str, finding_id: str) -> str:
    # One line, whatever the key holds: subjects are keyed by the exact statement.
    return " ".join(
        f"Account {key} moved data beyond its own usual volume or destinations "
        f"(bulk download, external share, personal cloud or removable media) "
        f"in the days around finding {finding_id}".split()
    )


def _keys(
    finding: Dict[str, Any], kind: str, lead: str, refused: Optional[List[str]] = None
) -> List[str]:
    """The finding's ``kind`` Entity Keys the subject rule takes, in the order it
    names them.

    One the start would refuse (``user:-``) would fail the whole run (#5668), so
    it is left out, logged with its reason, and appended to ``refused`` if given.
    """
    if kind == "src_ip":
        # The source role only: a destination address never read the decoy.
        from core.memory.entity_keys import entity_key
        from core.storage.entity_context import context_candidates

        minted = [
            entity_key(c, v)
            for c, v, typed in context_candidates(finding)
            if typed == "src_ip"
        ]
        found = list(dict.fromkeys(k for k in minted if k))
    else:
        found = [k for k in finding_entity_keys([finding]) if k.startswith(f"{kind}:")]
    keys = []
    for key in found:
        if (why := subject_refusal(key)) is None:
            keys.append(key)
        else:
            if refused is not None:
                refused.append(f"{key}: {why}")
            logger.info(
                "Finding %s: %s left out of the %s lead: %s",
                finding.get("finding_id", "unknown"),
                key,
                lead,
                why,
            )
    return keys


def account_keys(
    finding: Dict[str, Any], refused: Optional[List[str]] = None
) -> List[str]:
    """The finding's ``user`` Entity Keys the subject rule takes; none left is a
    finding that names no account."""
    return _keys(finding, "user", "insider", refused)


def decoy_subjects(
    finding: Dict[str, Any],
    refused: Optional[List[str]] = None,
    decoy: Optional[str] = None,
) -> List[str]:
    """Who read the decoy: the finding's ``agent:`` keys, else its ``user`` keys
    (#5863 decision 1), else its source ``ip:`` keys (#6350 decision 5), those
    the subject rule takes. A key the tied ``decoy``'s ``identified_by`` matches
    is the decoy itself, never its reader."""
    from core.decoys import identified_by
    from core.site import selector_matches

    selectors = identified_by(decoy)
    for kind in ("agent", "user", "src_ip"):
        keys = [
            k
            for k in _keys(finding, kind, "decoy", refused)
            if not any(selector_matches(s, k) for s in selectors)
        ]
        if keys:
            return keys
    return []


def credential_subjects(
    finding: Dict[str, Any], refused: Optional[List[str]] = None
) -> List[str]:
    """The identity whose credential was used: the finding's ``user`` keys, else
    its ``arn`` keys, else its ``email`` keys, those the subject rule takes."""
    for kind in ("user", "arn", "email"):
        if keys := _keys(finding, kind, "credential", refused):
            return keys
    return []


def _one_line(text: str) -> str:
    # Subjects are keyed by the exact statement, so a claim is one line whatever
    # a key or a declared name holds.
    return " ".join(text.split())


def _listed(values: Sequence[str]) -> str:
    shown = ", ".join(values[:NAMED])
    return shown + (f" and {len(values) - NAMED} more" if len(values) > NAMED else "")


def _agents(names: Sequence[str]) -> str:
    return ("agent " if len(names) == 1 else "agents ") + _listed(names)


def _declared_agents() -> List[Dict[str, Any]]:
    from core.site import applied_site

    agents = ((applied_site() or {}).get("items") or {}).get("agents") or []
    return [a for a in agents if isinstance(a, dict)]


def _declared_zones() -> List[Dict[str, Any]]:
    from core.site import applied_site

    zones = ((applied_site() or {}).get("items") or {}).get("zones") or []
    return [z for z in zones if isinstance(z, dict)]


def _decoy_claims(key: str, finding_id: str) -> List[str]:
    """Two one-line claims on one subject: it acted beyond what it is declared,
    and an agent sharing its identities or MCP servers did the same. They carry
    the site facts the hunt cannot look up (#5863 decision 6)."""
    from core.site import selector_matches

    agents = _declared_agents()
    beyond = (
        "acted beyond its declared identities, MCP servers or usual tools in the "
        f"days around finding {finding_id}, at another party's direction"
    )
    if key.startswith("agent:"):
        mine = [
            a
            for a in agents
            if any(selector_matches(s, key) for s in a.get("selectors") or [])
        ]
        if not mine:
            return [
                _one_line(f"{key}, an agent the site does not declare, {beyond}"),
                _one_line(
                    f"An agent sharing an identity or MCP server with {key} "
                    f"{beyond}; the site declares none for {key} to compare"
                ),
            ]
        names = [str(a.get("name")) for a in mine]
        ids = list(dict.fromkeys(i for a in mine for i in a.get("identities") or []))
        mcp = list(dict.fromkeys(m for a in mine for m in a.get("mcp_servers") or []))
        declared = (
            f"declared as {_listed(names)} with identities {_listed(ids) or 'none'} "
            f"and MCP servers {_listed(mcp) or 'none'}"
        )
        return [
            _one_line(f"{key}, {declared}, {beyond}"),
            _one_line(
                f"An agent other than {key} sharing one of its identities "
                f"({_listed(ids) or 'none declared'}) or MCP servers "
                f"({_listed(mcp) or 'none declared'}) {beyond}"
            ),
        ]
    if key.startswith("ip:"):
        # A host: what the site declares about the address is its zones.
        zones = [
            str(z.get("name"))
            for z in _declared_zones()
            if any(selector_matches(s, key) for s in z.get("selectors") or [])
        ]
        where = (
            f"in declared {'zone' if len(zones) == 1 else 'zones'} {_listed(zones)}"
            if zones
            else "in no zone the site declares"
        )
        reached = (
            "reached systems or services beyond its usual destinations in the days "
            f"around finding {finding_id}, at another party's direction"
        )
        return [
            _one_line(f"Host {key}, {where}, {reached}"),
            _one_line(f"An agent or account acting from host {key} {beyond}"),
        ]
    # An account: the candidates are the agents listing it literally, since an
    # identity says who an action was taken as, not which agent took it.
    names = [
        str(a.get("name"))
        for a in agents
        if key in [i for i in a.get("identities") or [] if "*" not in i]
    ]
    if not names:
        return [
            _one_line(
                f"Account {key}, which no declared agent lists as an identity, {beyond}"
            ),
            _one_line(
                f"An agent acting as account {key} or sharing its MCP servers "
                f"{beyond}; no declared agent lists {key}"
            ),
        ]
    return [
        _one_line(f"Account {key}, an identity of declared {_agents(names)}, {beyond}"),
        _one_line(
            f"An agent sharing an identity or MCP server with {_listed(names)}, "
            f"the declared {'agent' if len(names) == 1 else 'agents'} acting as "
            f"{key}, {beyond}"
        ),
    ]


def _credential_claim(key: str, finding: Dict[str, Any], finding_id: str) -> str:
    """One line: someone else used ``key``'s credential from the finding's source
    addresses, else its hosts. A declared agent listing ``key`` literally is
    named, as ``_decoy_claims`` names declarations."""
    from core.storage.entity_context import context_candidates

    found = context_candidates(finding)
    sources = list(dict.fromkeys(v for _, v, t in found if t == "src_ip")) or list(
        dict.fromkeys(v for k, v, _ in found if k == "host")
    )
    names = [
        str(a.get("name"))
        for a in _declared_agents()
        if key in [i for i in a.get("identities") or [] if "*" not in i]
    ]
    whose = f", an identity of declared {_agents(names)}," if names else ""
    where = _listed(sources) if sources else "a source the finding does not name"
    return _one_line(
        f"The credential of {key}{whose} was used from {where} by a party other "
        f"than the workloads that usually hold it, in the days around finding "
        f"{finding_id}"
    )


def _proposal(finding_id: str, claims: Sequence[Tuple[str, str]]) -> Dict[str, Any]:
    """The execute proposal for ``(key, claim)`` pairs, one hypothesis each."""
    hypotheses: List[str] = []
    subjects: Dict[str, List[str]] = {}
    for key, claim in claims:
        one = build_proposal([key], [], claim=claim)
        hypotheses.append(one["hypothesis"])
        subjects.update(one["hypothesis_subjects"])
    return {
        "finding_id": finding_id,
        # execute_workflow reads each line as its own hypothesis.
        "hypothesis": "\n".join(hypotheses),
        "hypothesis_subjects": subjects,
        "approve_hypotheses": True,
        "restricted": True,
    }


def lead_for(
    finding_id: str,
    finding: Dict[str, Any],
    kind: str = "insider",
    entry: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """The execute body for an already-read finding; ``LeadRefused`` 400 when it
    names no key the kind can hunt. ``entry`` is the matched ``{kind, by,
    value}``, carried on a decoy body."""
    refused: List[str] = []  # `key: reason`, for what the rule left out
    if kind == "credential":
        keys = credential_subjects(finding, refused)
        if not keys:
            raise LeadRefused(400, f"Finding {finding_id} {NO_IDENTITY}")
        return {
            "execute_path": EXECUTE_PATH,
            "kind": "credential",
            "by": (entry or {}).get("by"),
            "value": (entry or {}).get("value"),
            "subjects": keys,
            "refused": refused,
            "proposal": _proposal(
                finding_id,
                [(k, _credential_claim(k, finding, finding_id)) for k in keys],
            ),
        }
    if kind == "decoy":
        keys = decoy_subjects(finding, refused, (entry or {}).get("decoy"))
        if not keys:
            raise LeadRefused(400, f"Finding {finding_id} {NO_READER_KEY}")
        return {
            "execute_path": EXECUTE_PATH,
            "kind": "decoy",
            "by": (entry or {}).get("by"),
            "value": (entry or {}).get("value"),
            "subjects": keys,
            "refused": refused,
            "proposal": _proposal(
                finding_id,
                [(k, c) for k in keys for c in _decoy_claims(k, finding_id)],
            ),
        }
    keys = account_keys(finding, refused)
    if not keys:
        raise LeadRefused(400, f"Finding {finding_id} {NO_ACCOUNT}")
    return {
        "execute_path": EXECUTE_PATH,
        "accounts": keys,
        "refused": refused,
        "proposal": _proposal(finding_id, [(k, _claim(k, finding_id)) for k in keys]),
    }


def lead_proposal(finding_id: str) -> Dict[str, Any]:
    """The execute body for ``finding_id``, of the kind the list matches it to
    (insider when on no entry); ``LeadRefused`` when there is none."""
    from core.storage.database_data_service import get_database_data_service

    finding = get_database_data_service().get_finding(finding_id)
    if not finding:
        raise LeadRefused(404, f"Finding {finding_id} not found")
    entry = lead_entry(finding)
    if entry and entry["kind"] == "decoy":
        from core.decoys import tie

        if decoy := tie(finding, entry):
            entry = {**entry, "decoy": decoy}
        return lead_for(finding_id, finding, "decoy", entry)
    if entry and entry["kind"] == "credential":
        return lead_for(finding_id, finding, "credential", entry)
    return lead_for(finding_id, finding)


# ---------------------------------------------------------------------------
# The lead list
# ---------------------------------------------------------------------------


def _names(values: Any) -> List[str]:
    """Strings, stripped, blanks and duplicates (exact) dropped, order kept."""
    out: List[str] = []
    for value in values if isinstance(values, list) else []:
        text = value.strip() if isinstance(value, str) else ""
        if text and text not in out:
            out.append(text)
    return out


def _titles(values: Any) -> List[str]:
    """Rule names: as ``_names``, duplicates ignoring case."""
    out: List[str] = []
    for text in _names(values):
        if text.lower() not in {t.lower() for t in out}:
            out.append(text)
    return out


def _row(row: Any, kind: str = "insider") -> Dict[str, Any]:
    row = row if isinstance(row, dict) else {}
    out: Dict[str, Any] = {
        "sources": _names(row.get("sources")),
        "rule_names": _titles(row.get("rule_names")),
        "readers": _names(row.get("readers")),
        "teams": _names(row.get("teams")),
    }
    if kind == "decoy":
        from core.workflows.decoy_steps import step_map

        out["steps"] = step_map(row.get("steps"))
    return out


def leads(kind: str = "insider") -> Dict[str, Any]:
    """The saved list of ``kind``; every field empty when there is no row or it
    can't be read, and a decoy row's ``steps`` the shipped map."""
    from core.storage.config_service import get_config_service

    return _row(get_config_service().get_system_config(LIST_KEYS[kind]), kind)


def _entry(finding: Dict[str, Any], row: Dict[str, List[str]]) -> Optional[str]:
    """Which of ``row``'s matchers the finding is on: ``rule_name`` (its title,
    ignoring case), else ``source`` (exact); None for neither."""
    title = finding.get("title")
    if isinstance(title, str) and title.strip().lower() in {
        r.lower() for r in row["rule_names"]
    }:
        return "rule_name"
    source = finding.get("data_source")
    return "source" if isinstance(source, str) and source in row["sources"] else None


def matches(finding: Dict[str, Any], kind: str = "insider") -> bool:
    """Whether the finding is on an entry of ``kind``: its source is listed
    exactly, or its title is a listed rule name ignoring case."""
    return _entry(finding, leads(kind)) is not None


def lead_entry(
    finding: Dict[str, Any], rows: Optional[Dict[str, Dict]] = None
) -> Optional[Dict[str, str]]:
    """The kind and entry a finding is on, ``{kind, by, value}``, or None.

    A rule name beats a source (#5863 decision 5); one matcher is on one kind
    only, so no tie is left within a type. ``rows``: the lists, read once by
    a caller asking for many findings.
    """
    rows = rows or {kind: leads(kind) for kind in LIST_KEYS}
    for by in ("rule_name", "source"):
        for kind, row in rows.items():
            if _entry(finding, row) == by:
                value = (
                    finding["data_source"]
                    if by == "source"
                    else next(
                        r
                        for r in row["rule_names"]
                        if r.lower() == finding["title"].strip().lower()
                    )
                )
                return {"kind": kind, "by": by, "value": value}
    return None


def configured_readers(kind: str = "insider") -> Tuple[List[str], List[str]]:
    """The people and teams who read the cases ``kind``'s leads open, as saved."""
    row = leads(kind)
    return row["readers"], row["teams"]


def _live_teams(session: Any, team_ids: Sequence[str]) -> None:
    """A narrowing write keeps teams the person need not be allowed to name: each
    must still exist, unarchived, and not be the default team."""
    from sqlalchemy import select

    from core.cases import case_readers
    from core.storage.models import Team

    found = {
        t.team_id: t
        for t in session.scalars(select(Team).where(Team.team_id.in_(list(team_ids))))
    }
    for team_id in team_ids:
        team = found.get(team_id)
        if team is None or team.archived_at is not None:
            raise case_readers.ReadersRefused(f"{team_id} is not a team")
        if team.is_default:
            raise case_readers.ReadersRefused(case_readers.DEFAULT_TEAM)


def _a(kind: str) -> str:
    return f"an {kind}" if kind == "insider" else f"a {kind}"


def _check_row(session: Any, actor: Any, kind: str, new: Dict[str, List[str]]) -> None:
    """Refuse a row ``actor`` may not save. Widening is judged against this row's
    saved value, so moving a matcher into a row is a person's own act."""
    from core.cases import case_readers

    old = leads(kind)
    folded = {t.lower() for t in old["rule_names"]}
    widens = (
        any(s not in old["sources"] for s in new["sources"])
        or any(r.lower() not in folded for r in new["rule_names"])
        or any(r not in old["readers"] for r in new["readers"])
        or any(t not in old["teams"] for t in new["teams"])
    )
    if widens and not actor.person_direct:
        raise case_readers.ReadersRefused(
            PERSON_MUST_LEADS.replace("an insider", _a(kind)), 403
        )
    if new["sources"] or new["rule_names"]:
        if not (new["readers"] or new["teams"]):
            raise case_readers.ReadersRefused(case_readers.NAME_ONE)
        case_readers._checked(session, new["readers"], actor)
        if widens:
            case_readers._checked_teams(session, new["teams"], actor)
        else:
            _live_teams(session, new["teams"])
    elif new["teams"]:
        # With no matchers the row still names who reads decoys (_is_reader).
        added = [t for t in new["teams"] if t not in old["teams"]]
        case_readers._checked_teams(session, added, actor)
        _live_teams(session, [t for t in new["teams"] if t not in added])


def save_lists(
    session: Any,
    actor: Any,
    user_id: str,
    rows: Dict[str, Dict[str, Sequence[str]]],
) -> Dict[str, Dict[str, List[str]]]:
    """Write the given kinds' rows as ``actor`` (a ``case_readers.Restricter``),
    audited as ``user_id``; a kind not given is left as saved. Returns every kind.

    Every row is checked before any is written. Adding a matcher, reader or team
    that a row's saved value lacks widens, and is a person's own act. A list left
    on needs a reader or team, and every reader and team on it is checked, so a
    stale one is named and can be removed. Removing, or emptying the matchers,
    needs nothing more. A matcher on two kinds is refused, compared as
    submitted. A decoy row with no ``steps`` keeps the saved map; ``slow``
    for an account or host is refused. Raises ``ReadersRefused`` (its
    ``status_code``), or ``LeadRefused`` 400 for a matcher on two kinds or a
    refused step map, 500 when a save fails.
    """
    from core.storage.config_service import get_config_service
    from core.workflows.decoy_steps import StepsRefused, step_map

    new = {kind: _row(row, kind) for kind, row in rows.items()}
    if "decoy" in new:
        given = rows["decoy"].get("steps")
        try:
            new["decoy"]["steps"] = (
                leads("decoy")["steps"]
                if given is None
                else step_map(given, strict=True)
            )
        except StepsRefused as refused:
            raise LeadRefused(400, f"Step map: {refused}") from None
    whole = {kind: new.get(kind) or leads(kind) for kind in LIST_KEYS}
    kinds = list(LIST_KEYS)
    for i, one in enumerate(kinds):
        for other in kinds[i + 1 :]:
            a, b = whole[one], whole[other]
            folded = {r.lower() for r in b["rule_names"]}
            both = [s for s in a["sources"] if s in b["sources"]]
            both += [r for r in a["rule_names"] if r.lower() in folded]
            if both:
                raise LeadRefused(
                    400,
                    f"{both[0]} is on both the {one} and the {other} list: one "
                    "matcher is one kind of lead",
                )
    for kind, row in new.items():
        _check_row(session, actor, kind, row)
    for kind, row in new.items():
        saved = get_config_service(user_id=user_id).set_system_config(
            key=LIST_KEYS[kind],
            value=row,
            description=f"Findings that start {_a(kind)} hunt, and who reads its cases",
            config_type="workflows",
            # In the caller's session: the rows commit together or not at all.
            session=session,
            change_reason=(
                f"{kind.capitalize()} leads: {len(row['sources'])} sources, "
                f"{len(row['rule_names'])} rule names, {len(row['readers'])} "
                f"readers, {len(row['teams'])} teams"
            ),
        )
        if not saved:
            raise LeadRefused(500, f"Could not save the {kind} lead list")
    return whole


def save_leads(
    session: Any,
    actor: Any,
    user_id: str,
    sources: Sequence[str],
    rule_names: Sequence[str],
    readers: Sequence[str],
    teams: Sequence[str],
    kind: str = "insider",
) -> Dict[str, List[str]]:
    """Write one kind's list (:func:`save_lists`); returns it as saved."""
    row = {
        "sources": sources,
        "rule_names": rule_names,
        "readers": readers,
        "teams": teams,
    }
    return save_lists(session, actor, user_id, {kind: row})[kind]


# ---------------------------------------------------------------------------
# What each entry yielded (#5874)
# ---------------------------------------------------------------------------

# How a lead's hunts ended; ``none`` is a lead whose runs left no outcome (failed,
# stopped, or never ran).
OUTCOMES = ("proven", "disproven", "inconclusive", "handed_off", "running", "none")
NOT_STARTS_SHOWN = 5
# A decoy is noisy when this many of its leads came from one subject key and
# every one was disproven (#6350 decision 12).
NOISY_LEADS = 3


def _is_reader(kind: str, row: Dict[str, List[str]]) -> bool:
    """A current reader of ``kind``: named on it, on one of its teams, or the
    built-in reader. No person reads every restricted Case."""
    from core.auth.permissions import current_case_reader, teams_of

    reader = current_case_reader()
    if reader.builtin:
        return True
    if not reader.principal_id:
        return False
    if reader.principal_id in row["readers"]:
        return True
    held = (
        reader.team_ids
        if reader.team_ids is not None
        else teams_of(reader.principal_id)
    )
    named = [t for t in row["teams"] if t in held]
    if not named:
        return False
    from sqlalchemy import select

    from core.storage.models import Team
    from core.storage.unit_of_work import unit_of_work

    # As when a lead case opens: an archived team, or the default team every
    # new account joins, names no reader even if saved on the list.
    with unit_of_work() as session:
        return (
            session.scalar(
                select(Team.team_id)
                .where(
                    Team.team_id.in_(named),
                    Team.archived_at.is_(None),
                    Team.is_default.is_(False),
                )
                .limit(1)
            )
            is not None
        )


def _fold(by: Any, value: Any) -> Tuple[str, str]:
    value = str(value or "")
    return str(by or ""), value.lower() if by == "rule_name" else value


def _case_outcomes(
    session: Any, case_ids: Sequence[str]
) -> Dict[str, Tuple[str, bool]]:
    """``case_id -> (outcome, changed)``: a hunt still going, or assigned and not
    yet launched, is ``running``, else the newest hunt check's outcome (``hunt_coverage._checks``), else ``none``.
    ``changed`` is a person's entry after an agent's on the same key."""
    from sqlalchemy import String, and_, cast, or_, select

    from core.memory.hunt_coverage import _checks
    from core.storage.models import Investigation, WorkflowRun
    from core.storage.models.episodic import EpisodicCoverageEntry as E
    from core.storage.models.workflow import LIVE_INVESTIGATION_STATUSES
    from core.workflows.run_status import LIVE_RUN_STATUSES

    if not case_ids:
        return {}
    run_case = WorkflowRun.trigger_context["case_id"].astext
    # A run going, or a hunt the daemon has assigned but not yet launched.
    running = set(
        session.scalars(
            select(run_case).where(
                run_case.in_(case_ids), WorkflowRun.status.in_(LIVE_RUN_STATUSES)
            )
        )
    ) | set(
        session.scalars(
            select(Investigation.case_id).where(
                Investigation.case_id.in_(case_ids),
                Investigation.status.in_(LIVE_INVESTIGATION_STATUSES),
            )
        )
    )
    # A hunt entry's Case is its run's, as the daemon's lead attachment reads it;
    # a Case entry names its Case.
    entries: Dict[str, List[Any]] = {c: [] for c in case_ids}
    for entry, run in session.execute(
        select(E, run_case)
        .outerjoin(WorkflowRun, WorkflowRun.run_id == cast(E.run_id, String))
        .where(
            or_(
                run_case.in_(case_ids),
                and_(E.investigation_kind == "case", E.investigation_id.in_(case_ids)),
            )
        )
        .order_by(E.concluded_at.desc(), E.id.desc())
    ):
        entries[run or entry.investigation_id].append(entry)
    out: Dict[str, Tuple[str, bool]] = {}
    for case_id, rows in entries.items():
        checks = _checks(
            [e for e in rows if e.investigation_kind == "hunt" and e.outcome]
        )
        outcome = (
            "running"
            if case_id in running
            else (checks[0].outcome if checks else "none")
        )
        agent_at: Dict[str, Any] = {}
        for e in reversed(rows):  # oldest first
            if e.trust == "agent":
                agent_at.setdefault(e.key, e.concluded_at)
        changed = any(
            e.trust == "analyst"
            and e.key in agent_at
            and e.concluded_at > agent_at[e.key]
            for e in rows
        )
        out[case_id] = (outcome, changed)
    return out


def _not_starts(
    session: Any, kinds: Sequence[str], by_decoy: bool = False
) -> Dict[Tuple[str, ...], Dict]:
    """``(kind, by, folded value) -> {count, recent}``: intake rows whose lead
    started no hunt, newest ``NOT_STARTS_SHOWN`` per entry with the reason.
    ``by_decoy`` keys them ``(kind, by, folded value, decoy)``, tied rows only."""
    from sqlalchemy import func, select

    from core.storage.models import IntakeTrigger as T

    lead = T.payload["lead"]
    entry = (lead["kind"].astext, lead["by"].astext, lead["value"].astext)
    decoy = lead["decoy"].astext
    part = (*entry, decoy) if by_decoy else entry
    ranked = (
        select(
            entry[0].label("kind"),
            entry[1].label("by"),
            entry[2].label("value"),
            decoy.label("decoy"),
            T.finding_id,
            lead["not_started"].astext.label("reason"),
            T.created_at,
            func.row_number()
            .over(partition_by=part, order_by=(T.created_at.desc(), T.id.desc()))
            .label("n"),
            func.count().over(partition_by=part).label("total"),
        )
        .where(
            lead["not_started"].astext.isnot(None),
            entry[0].in_(kinds),
            *([decoy.isnot(None)] if by_decoy else []),
        )
        .subquery()
    )
    out: Dict[Tuple[str, ...], Dict] = {}
    for row in session.execute(
        select(ranked).where(ranked.c.n <= NOT_STARTS_SHOWN).order_by(ranked.c.n)
    ).mappings():
        key = (row["kind"], *_fold(row["by"], row["value"]))
        key = (*key, row["decoy"]) if by_decoy else key
        held = out.setdefault(key, {"count": 0, "recent": []})
        if row["n"] == 1:
            held["count"] += row["total"]
        at = row["created_at"]
        held["recent"].append(
            {
                "finding_id": row["finding_id"],
                "reason": row["reason"],
                "at": at.isoformat() + "Z" if at else None,  # stored as naive UTC
            }
        )
    # Rule names differing only in case fold into one entry: newest first again.
    for held in out.values():
        held["recent"].sort(key=lambda r: r["at"] or "", reverse=True)
        del held["recent"][NOT_STARTS_SHOWN:]
    return out


def _case_subjects(
    session: Any, case_ids: Sequence[str], outcomes: Dict[str, Tuple[str, bool]]
) -> Dict[str, Dict[str, str]]:
    """``case_id -> {Entity Key its runs hunted: that key's own outcome}``. The
    keys are each run's ``hypothesis_subjects``: who a lead's read was taken to
    be by. A key's outcome is ``running`` while the Case's hunt is, else the
    newest check of that key's own hunt coverage entries on the Case, else
    ``none``: a shared hunt's verdict counts only for a reader it names."""
    from sqlalchemy import String, cast, select

    from core.memory.hunt_coverage import _checks
    from core.storage.models import WorkflowRun
    from core.storage.models.episodic import EpisodicCoverageEntry as E

    out: Dict[str, Dict[str, str]] = {c: {} for c in case_ids}
    if not case_ids:
        return out
    run_case = WorkflowRun.trigger_context["case_id"].astext
    for case_id, subjects in session.execute(
        select(run_case, WorkflowRun.trigger_context["hypothesis_subjects"]).where(
            run_case.in_(case_ids)
        )
    ):
        for keys in (subjects or {}).values() if isinstance(subjects, dict) else []:
            out[case_id].update((k, "none") for k in keys or [] if isinstance(k, str))
    entries: Dict[Tuple[str, str], List[Any]] = {}
    for entry, case_id in session.execute(
        select(E, run_case)
        .join(WorkflowRun, WorkflowRun.run_id == cast(E.run_id, String))
        .where(
            run_case.in_(case_ids),
            E.investigation_kind == "hunt",
            E.outcome.isnot(None),
        )
        .order_by(E.concluded_at.desc(), E.id.desc())
    ):
        entries.setdefault((case_id, entry.key), []).append(entry)
    for case_id, held in out.items():
        running = outcomes.get(case_id, ("none", False))[0] == "running"
        for key in held:
            checks = _checks(entries.get((case_id, key), []))
            held[key] = (
                "running" if running else (checks[0].outcome if checks else "none")
            )
    return out


def _noisy(
    held: Sequence[Tuple[str, bool, bool]], subjects: Dict[str, Dict[str, str]]
) -> List[str]:
    """Subject keys with ``NOISY_LEADS`` or more leads, every one disproven for
    that key itself."""
    per_key: Dict[str, List[str]] = {}
    for case_id, _, _ in held:
        for key, outcome in subjects.get(case_id, {}).items():
            per_key.setdefault(key, []).append(outcome)
    return sorted(
        k
        for k, seen in per_key.items()
        if len(seen) >= NOISY_LEADS and all(o == "disproven" for o in seen)
    )


def decoy_noisy(
    entry: Dict[str, Any], decoy: str, exclude: Optional[str] = None
) -> List[str]:
    """:func:`_noisy` for the reads ``entry`` tied to ``decoy``, as the decoy
    row of :func:`lead_yield` counts them, leaving out Case ``exclude`` (the
    read being decided). Read as Vigil's own work: every Case."""
    from core.auth.permissions import builtin_reader
    from core.storage.unit_of_work import unit_of_work

    key = (entry["kind"], *_fold(entry["by"], entry["value"]), decoy)
    with builtin_reader(), unit_of_work() as session:
        held = [h for h in _lead_cases(session).get(key, []) if h[0] != exclude]
        cases = sorted({c for c, _, _ in held})
        return _noisy(
            held, _case_subjects(session, cases, _case_outcomes(session, cases))
        )


STEP_COUNTS = ("proposed", "carried_out", "undone")


def _case_steps(
    session: Any, case_ids: Sequence[str], acts: Optional[Dict[str, List]] = None
) -> Dict[str, Dict[str, int]]:
    """``case_id -> {proposed, carried_out, undone}``: the containment steps
    filed on each Case, those carried out, and those a person undid. ``acts``,
    when given, gets each Case's acts as ``(action_id, target, action_type,
    status, executed_at, undone)``, for the per-reader times (#7595)."""
    from sqlalchemy import select
    from sqlalchemy.dialects.postgresql import array

    from core.response.approval_service import CONTAINMENT_TYPES
    from core.response.reversals import by_person
    from core.storage.models import ApprovalAction as Row

    out = {c: {k: 0 for k in STEP_COUNTS} for c in case_ids}
    if not case_ids:
        return out
    rows = session.execute(
        select(
            Row.action_id,
            Row.action_type,
            Row.status,
            Row.approved_by,
            Row.approved_by_principal_id,
            Row.parameters,
            Row.target,
            Row.executed_at,
        ).where(
            Row.action_type.in_(list(CONTAINMENT_TYPES)),
            Row.parameters["case_ids"].op("?|")(array(list(case_ids))),
        )
    ).all()
    # An undo row a person made, carried out, counts its act as undone.
    undone = {
        (r.parameters or {}).get("undoes")
        for r in rows
        if (r.parameters or {}).get("undoes")
        and r.status == "executed"
        and by_person(r.approved_by, r.approved_by_principal_id)
    }
    for r in rows:
        if (r.parameters or {}).get("undoes"):
            continue
        for case_id in (r.parameters or {}).get("case_ids") or []:
            if case_id in out:
                out[case_id]["proposed"] += 1
                out[case_id]["carried_out"] += r.status == "executed"
                out[case_id]["undone"] += r.action_id in undone
                if acts is not None:
                    acts.setdefault(case_id, []).append(
                        (
                            r.action_id,
                            r.target,
                            r.action_type,
                            r.status,
                            r.executed_at,
                            r.action_id in undone,
                        )
                    )
    return out


def _counted(
    held: Sequence[Tuple[str, bool, bool]],
    outcomes: Dict[str, Tuple[str, bool]],
    not_starts: Dict,
    steps: Optional[Dict[str, Dict[str, int]]] = None,
) -> Dict[str, Any]:
    """The counts one entry or decoy shows: leads, outcomes, changed,
    not-starts, and the steps filed on its Cases."""
    tally = {o: 0 for o in OUTCOMES}
    changed = 0
    stepped = {k: 0 for k in STEP_COUNTS}
    for case_id in {c for c, _, _ in held}:
        for k, n in (steps or {}).get(case_id, {}).items():
            stepped[k] += n
    for case_id, _, _ in held:
        outcome, person = outcomes.get(case_id, ("none", False))
        tally[outcome] += 1
        changed += person
    joined = sum(j for _, _, j in held)
    return {
        "shown": "counted" if held else "no_leads",
        "leads": {"opened": len(held) - joined, "joined": joined},
        "outcomes": tally,
        "changed": changed,
        "not_starts": not_starts,
        "steps": stepped,
    }


def _hidden(by: str, value: str) -> Dict[str, Any]:
    return {"by": by, "value": value, "shown": "not_shown_to_you"}


def _lead_cases(
    session: Any, reads: Optional[Dict[str, List[Tuple]]] = None
) -> Dict[Tuple[str, ...], List[Tuple[str, bool, bool]]]:
    """Every lead entry on every Case, ``(kind, by, folded value) -> [(case_id,
    readable to the caller, joined)]``; those tied to a decoy also keyed with
    its name. ``reads``, when given, gets each decoy's reads as ``(case_id,
    readable, readers, finding_id, entry timestamp)`` (#7595)."""
    from sqlalchemy import select

    from core.auth.permissions import case_read_clause
    from core.storage.models import Case

    found: Dict[Tuple[str, ...], List[Tuple[str, bool, bool]]] = {}
    for case_id, activities, readable in session.execute(
        select(
            Case.case_id, Case.activities, case_read_clause().label("readable")
        ).where(Case.activities.contains([{"activity_type": "lead"}]))
    ):
        for a in activities or []:
            if not isinstance(a, dict) or a.get("activity_type") != "lead":
                continue
            d = a.get("details")
            d = d if isinstance(d, dict) else {}
            key = (d.get("kind") or "insider", *_fold(d.get("by"), d.get("value")))
            one = (case_id, bool(readable), bool(d.get("joined")))
            found.setdefault(key, []).append(one)
            if d.get("decoy"):
                found.setdefault((*key, d["decoy"]), []).append(one)
                if reads is not None:
                    reads.setdefault(d["decoy"], []).append(
                        (
                            case_id,
                            bool(readable),
                            list(d.get("readers") or []),
                            d.get("finding_id"),
                            a.get("timestamp"),
                        )
                    )
    return found


# Decoy yield times (#7595, epic #7590 decisions 8 and 17): worked out on read.
CUT_SHORT_SECONDS = 3600  # a Case closed this soon after the last activity
MEDIAN_FROM = 3  # counted readers a median needs
LAST_SCAN = 50  # findings read per reader and page, newest first
LAST_PAGES = 20  # pages read at most before a reader's last activity is its read


def _utc_iso(at: Any) -> Optional[str]:
    from datetime import timezone

    return (
        (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).isoformat()
        if at
        else None
    )


def _naive_utc(raw: Any) -> Any:
    """An entry's ISO timestamp as naive UTC, as ``findings.timestamp`` holds it."""
    from datetime import datetime, timezone

    try:
        at = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at


def _measured(values: List[int], readers: int) -> Dict[str, Any]:
    from statistics import median

    return {
        "counted": readers,
        "median": int(median(values)) if readers >= MEDIAN_FROM and values else None,
    }


def _no_times() -> Dict[str, Any]:
    return {
        "read_to_last_activity": _measured([], 0),
        "step_to_last_activity": _measured([], 0),
    }


def _reader_times(
    session: Any, reads: Dict[str, List[Tuple]], acts: Dict[str, List]
) -> Dict[str, Dict[str, Any]]:
    """``decoy -> {readers, times}``: for each reader key on the decoy's Cases,
    its first read, the steps filed on it, and its last activity (the newest
    finding naming the key while one of its Cases is open), with the two times
    in seconds and their medians over readers neither active nor cut short.
    Times Vigil observed in findings, not time the reader spent."""
    from sqlalchemy import Text, cast, func, literal, select, union_all

    from core.storage.ip_address import normalize_ip
    from core.storage.models import Case, CaseClosureInfo, Finding
    from core.workflows.decoy_steps import (
        MARK_ACT,
        SLOW_ACT,
        STOP_ACTS,
        _step_of,
        reader_of,
    )

    case_ids = sorted({r[0] for rs in reads.values() for r in rs})
    read_ids = sorted({r[3] for rs in reads.values() for r in rs if r[3]})
    if not case_ids:
        return {}
    state = {
        c: (status, closed)
        for c, status, closed in session.execute(
            select(
                Case.case_id,
                Case.status,
                func.coalesce(CaseClosureInfo.closed_at, Case.updated_at),
            )
            .outerjoin(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
            .where(Case.case_id.in_(case_ids))
        )
    }
    read_at = (
        dict(
            session.execute(
                select(Finding.finding_id, Finding.timestamp).where(
                    Finding.finding_id.in_(read_ids)
                )
            ).all()
        )
        if read_ids
        else {}
    )
    # (decoy, key) -> its Cases and first read
    per: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for decoy, rs in reads.items():
        for case_id, _, keys, finding_id, entry_at in rs:
            at = read_at.get(finding_id) or _naive_utc(entry_at)
            for key in keys:
                one = per.setdefault((decoy, key), {"cases": set(), "first": None})
                one["cases"].add(case_id)
                if at and (one["first"] is None or at < one["first"]):
                    one["first"] = at
    for one in per.values():
        mine = [state.get(c, ("closed", None)) for c in one["cases"]]
        one["open"] = any(st != "closed" for st, _ in mine)
        closed = [at for _, at in mine if at]
        one["until"] = None if one["open"] else (max(closed) if closed else None)
    # Each distinct (key, from, until) window: its findings newest first, a page
    # at a time for every window still open in one query, until one is named by
    # the key in its own Entity Keys (the text match also finds "malice").
    windows = sorted(
        {(k, o["first"], o["until"]) for (_, k), o in per.items() if o["first"]},
        key=str,
    )
    last: Dict[Tuple, Any] = {}
    todo = set(range(len(windows)))
    for page in range(LAST_PAGES):
        selects = []
        for i in sorted(todo):
            key, start, until = windows[i]
            kind, _, value = key.partition(":")
            address = normalize_ip(value) if kind == "ip" else None
            named = (
                Finding.ip_addresses.contains([address])
                if address
                else cast(Finding.entity_context, Text).ilike(
                    f"%{value.rsplit(chr(92), 1)[-1]}%"
                )
            )
            q = select(
                literal(i).label("w"),
                Finding.timestamp,
                Finding.entity_context.op("-")("source_evidence").label("ec"),
            ).where(named, Finding.timestamp >= start)
            if until is not None:
                q = q.where(Finding.timestamp <= until)
            q = q.order_by(Finding.timestamp.desc(), Finding.finding_id)
            selects.append(q.offset(page * LAST_SCAN).limit(LAST_SCAN))
        if not selects:
            break
        stmt = union_all(*selects) if len(selects) > 1 else selects[0]
        got: Dict[int, int] = {}
        for w, at, ec in session.execute(stmt).all():
            got[w] = got.get(w, 0) + 1
            window = windows[w]
            if (
                at
                and (window not in last or at > last[window])
                and window[0] in finding_entity_keys([{"entity_context": ec}])
            ):
                last[window] = at
        # Done: a window with its key found, or with no more rows to read.
        todo = {
            i for i in todo if windows[i] not in last and got.get(i, 0) == LAST_SCAN
        }
    out: Dict[str, Dict[str, Any]] = {}
    for (decoy, key), one in sorted(per.items()):
        first = one["first"]
        end = (
            max(last.get((key, first, one["until"])) or first, first) if first else None
        )
        reader, target = reader_of(key)
        # The step ladder's acts only; a stop is this reader kind's own.
        ladder = {SLOW_ACT, MARK_ACT, STOP_ACTS[reader]}
        seen: set = set()
        steps = []
        for c in sorted(one["cases"]):
            for action_id, tgt, act, status, done_at, undone in acts.get(c, []):
                if tgt != target or action_id in seen or act not in ladder:
                    continue
                seen.add(action_id)
                steps.append(
                    {
                        "act": act,
                        "step": _step_of(act),
                        "status": status,
                        "carried_out_at": _utc_iso(done_at),
                        "undone": undone,
                        "to_last_activity": (
                            max(0, int((end - done_at).total_seconds()))
                            if status == "executed" and done_at and end
                            else None
                        ),
                    }
                )
        cut = None
        if any(s["step"] == "stop" and s["status"] == "executed" for s in steps):
            cut = "stopped"
        elif (
            end
            and one["until"]
            and (one["until"] - end).total_seconds() < CUT_SHORT_SECONDS
        ):
            cut = "closed"
        out.setdefault(decoy, {"readers": []})["readers"].append(
            {
                "key": key,
                "first_read": _utc_iso(first),
                "last_activity": _utc_iso(end),
                "active": one["open"],
                "cut_short": cut,
                "read_to_last_activity": (
                    int((end - first).total_seconds()) if first else None
                ),
                "steps": steps,
            }
        )
    for row in out.values():
        counted = [
            r
            for r in row["readers"]
            if not r["active"] and not r["cut_short"] and r["first_read"]
        ]
        stepped = [
            [
                s["to_last_activity"]
                for s in r["steps"]
                if s["to_last_activity"] is not None
            ]
            for r in counted
        ]
        stepped = [v for v in stepped if v]
        row["times"] = {
            "read_to_last_activity": _measured(
                [r["read_to_last_activity"] for r in counted], len(counted)
            ),
            "step_to_last_activity": _measured(
                [t for v in stepped for t in v], len(stepped)
            ),
        }
    return out


def _bait_yield(
    session: Any, bait: str, reads: Dict[str, List[Tuple]], names: Sequence[str]
) -> Dict[str, Any]:
    """What a planted bait linked: the links between Cases holding a read of
    any decoy planted as ``bait``, with their reasons and a person's removals,
    the readers on a linked Case, and how each linked Case ended. Not shown when
    the caller cannot read one of those Cases."""
    from sqlalchemy import select

    from core.storage.models import Case
    from core.storage.models import CaseRelationship as Rel

    mine = [r for n in names for r in reads.get(n, [])]
    if not all(r[1] for r in mine):
        return {"value": bait, "shown": "not_shown_to_you"}
    on_case: Dict[str, set] = {}
    for case_id, _, keys, _, _ in mine:
        on_case.setdefault(case_id, set()).update(keys)
    links: Dict[Tuple, Dict[str, Any]] = {}
    for rel in session.scalars(
        select(Rel)
        .where(Rel.case_id.in_(list(on_case)), Rel.related_case_id.in_(list(on_case)))
        .order_by(Rel.created_at, Rel.relationship_id)
    ):
        # A two-way link is two rows: one entry for the pair.
        pair = (*sorted((rel.case_id, rel.related_case_id)), rel.relationship_type)
        links.setdefault(
            pair,
            {
                "cases": list(pair[:2]),
                "type": rel.relationship_type,
                "reason": rel.notes,
                "by": rel.created_by,
                "at": _utc_iso(rel.created_at),
                "removed": (
                    {
                        "at": _utc_iso(rel.removed_at),
                        "by": rel.removed_by,
                        "reason": rel.removed_reason,
                    }
                    if rel.removed_at
                    else None
                ),
            },
        )
    linked = sorted({c for link in links.values() for c in link["cases"]})
    kept = {c for link in links.values() if not link["removed"] for c in link["cases"]}
    outcomes = _case_outcomes(session, linked)
    status = (
        dict(
            session.execute(
                select(Case.case_id, Case.status).where(Case.case_id.in_(linked))
            ).all()
        )
        if linked
        else {}
    )
    return {
        "value": bait,
        "shown": "counted",
        "readers_linked": len({k for c in kept for k in on_case.get(c, ())}),
        "links": list(links.values()),
        "removed": sum(1 for link in links.values() if link["removed"]),
        "cases": [
            {
                "case_id": c,
                "status": status.get(c),
                "outcome": outcomes.get(c, ("none", False))[0],
            }
            for c in linked
        ],
    }


def lead_yield() -> Dict[str, List[Dict[str, Any]]]:
    """Per kind, one row per source and rule name on its list, read as the caller
    (#5863 decision 9). ``shown`` is ``not_shown_to_you`` for every entry of a
    kind the caller is not a current reader of, and for an entry with any lead
    Case they cannot read; ``no_leads`` when no Case carries the entry; else
    ``counted`` with ``leads`` (opened, joined), ``outcomes`` per lead (one of
    ``OUTCOMES``), ``changed`` (leads a person later changed), ``steps``
    (containment steps filed on its Cases: proposed, carried out, undone by a
    person) and ``not_starts``
    (matching findings that started no hunt: count and the newest few), and
    ``precedent``: one row per kind among its lead Cases' earliest findings, with
    people's ``analyst`` and ``false_person`` counts and ``bound``, the Wilson
    lower bound of "real" that step confidence would score (#6371). Counts
    start with the release that writes ``lead`` Case activity entries.

    A decoy entry shown to the caller also has ``decoys``: the same counts for
    each declared decoy it reports, from the reads tied to that decoy, under the
    same ``not_shown_to_you`` rule, with ``reads`` and ``noisy`` (subject keys
    with ``NOISY_LEADS`` or more leads, all disproven). The entry's own counts
    stay every read's, tied or not (#6350 decision 12).

    Each such decoy also has ``readers`` and ``times`` (#7595): per reader key on
    its Cases, the first read, the steps filed on it, and the last activity, the
    newest finding naming the key while one of its Cases is open. These are
    times Vigil observed in findings, not time the reader spent, and say
    nothing of why activity stopped. ``read_to_last_activity`` and each carried
    out step's ``to_last_activity`` are seconds. ``active``: a Case of it is
    still open, so its times are not final. ``cut_short``: ``stopped`` (a stop
    act on it was carried out) or ``closed`` (its Cases closed within an hour
    of its last activity). ``times`` gives each measure's median over readers
    neither active nor cut short, and how many that is; no median under
    ``MEDIAN_FROM``. ``readers_shown`` is ``not_shown_to_you``, with no readers,
    when a read of the decoy under another entry is on a Case the caller cannot
    read. A decoy planted as a bait has ``bait``: the links between
    Cases holding reads of that bait, each with its reason and a person's
    removal, ``readers_linked`` (readers on a Case a kept link joins), and each
    linked Case's status and outcome; ``not_shown_to_you`` when the caller
    cannot read one of those Cases. ``past_cap`` (#7631): reads of the decoy that
    reached a push source past its cap and the decoy's allowance, counted from
    ``decoys.unread`` and not kept, with ``first``, ``last`` and the row's note;
    keyed by decoy, so every entry reporting it shows the same. Not readers."""
    from core.decoys import _reports, applied_decoys, sharing_bait, unread
    from core.response.step_confidence import (
        _bound,
        _finding_kind,
        _first,
        finding_precedent,
    )
    from core.storage.unit_of_work import unit_of_work

    rows = {kind: leads(kind) for kind in LIST_KEYS}
    entries = {
        kind: [("rule_name", v) for v in row["rule_names"]]
        + [("source", v) for v in row["sources"]]
        for kind, row in rows.items()
    }
    readable_kinds = [k for k, row in rows.items() if entries[k] and _is_reader(k, row)]
    out: Dict[str, List[Dict[str, Any]]] = {
        kind: [_hidden(by, v) for by, v in entries[kind]] for kind in LIST_KEYS
    }
    if not readable_kinds:
        return out
    Held = List[Tuple[str, bool, bool]]
    with unit_of_work() as session:
        reads: Dict[str, List[Tuple]] = {}
        found: Dict[Tuple[str, ...], Held] = _lead_cases(session, reads)
        wanted = {
            (kind, *_fold(by, v)) for kind in readable_kinds for by, v in entries[kind]
        }
        cases = sorted(
            {
                c
                for key, held in found.items()
                if key[:3] in wanted and all(r for _, r, _ in held)
                for c, _, _ in held
            }
        )
        outcomes = _case_outcomes(session, cases)
        decoy_reads = "decoy" in readable_kinds
        # Reader times only for decoys whose every Case the caller reads.
        timed_reads = (
            {n: rs for n, rs in reads.items() if all(r[1] for r in rs)}
            if decoy_reads
            else {}
        )
        acts: Dict[str, List] = {}
        steps = _case_steps(
            session,
            sorted({*cases, *(r[0] for rs in timed_reads.values() for r in rs)}),
            acts,
        )
        not_starts = _not_starts(session, readable_kinds)
        tied_not_starts = (
            _not_starts(session, ["decoy"], by_decoy=True) if decoy_reads else {}
        )
        subjects = _case_subjects(session, cases, outcomes) if decoy_reads else {}
        declared = applied_decoys().get("decoys") or [] if decoy_reads else []
        timed = _reader_times(session, timed_reads, acts) if timed_reads else {}
        past_cap = unread(session) if decoy_reads else {}
        baits = {
            b: _bait_yield(session, b, reads, sharing_bait(b))
            for b in {d.get("bait") for d in declared if d.get("bait")}
        }
        # Each lead Case's earliest finding's kind, keyed to one finding of it.
        case_kind: Dict[str, str] = {}
        by_kind: Dict[str, str] = {}
        for case_id in cases:
            first = _first(session, case_id)
            kind_of = first and _finding_kind(session, first.finding_id, first.title)
            if kind_of:
                k = json.dumps(kind_of, sort_keys=True)
                case_kind[case_id] = k
                by_kind.setdefault(k, first.finding_id)
    # finding_precedent opens its own unit of work: read once per kind, after.
    precedents = {}
    for k, finding_id in by_kind.items():
        read = finding_precedent(finding_id)
        analyst, false_person = read["analyst"], read["false_person"]
        precedents[k] = {
            "kind": read["kind"],
            "analyst": analyst,
            "false_person": false_person,
            "bound": _bound(analyst - false_person, analyst),
        }
    none: Dict[str, Any] = {"count": 0, "recent": []}
    for kind in readable_kinds:
        shown = []
        for by, value in entries[kind]:
            key = (kind, *_fold(by, value))
            held = found.get(key, [])
            if not all(r for _, r, _ in held):
                shown.append(_hidden(by, value))
                continue
            row = {
                "by": by,
                "value": value,
                **_counted(held, outcomes, not_starts.get(key, none), steps),
            }
            if held:
                ks = sorted({case_kind[c] for c, _, _ in held if c in case_kind})
                row["precedent"] = [precedents[k] for k in ks]
            if kind == "decoy":
                row["decoys"] = []
                for d in (d for d in declared if _reports(d, by, value)):
                    mine = found.get((*key, d["name"]), [])
                    if not all(r for _, r, _ in mine):
                        row["decoys"].append(
                            {"name": d["name"], "shown": "not_shown_to_you"}
                        )
                        continue
                    counts = _counted(
                        mine,
                        outcomes,
                        tied_not_starts.get((*key, d["name"]), none),
                        steps,
                    )
                    row["decoys"].append(
                        {
                            "name": d["name"],
                            **counts,
                            "reads": len(mine) + counts["not_starts"]["count"],
                            "noisy": _noisy(mine, subjects),
                            **timed.get(
                                d["name"],
                                {
                                    "readers": [],
                                    "times": _no_times(),
                                    # A read of it elsewhere the caller cannot read.
                                    **(
                                        {}
                                        if d["name"] in timed_reads
                                        or d["name"] not in reads
                                        else {"readers_shown": "not_shown_to_you"}
                                    ),
                                },
                            ),
                            **({"bait": baits[d["bait"]]} if d.get("bait") else {}),
                            **(
                                {"past_cap": past_cap[d["name"]]}
                                if d["name"] in past_cap
                                else {}
                            ),
                        }
                    )
            shown.append(row)
        out[kind] = shown
    return out
