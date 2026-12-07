"""An insider lead: a finding that names an account, as a hunt on that account's
data movement (#4745).

The proposal is an execute body: one falsifiable hypothesis per ``user`` Entity
Key on the finding, that key its subject, on a restricted case. Nothing here
starts a hunt or asks the identity provider anything: the hunt does that.

The lead list (#4778) is one SystemConfig row per kind (#5872): insider,
``workflows.insider_leads``, and decoy, ``workflows.decoy_leads``, each
``{sources, rule_names, readers, teams}``. A finding is a lead when its
``data_source`` is in ``sources`` or its title is in ``rule_names``. No row, an
unreadable one, or no matchers is off: there is no separate switch. The readers
and teams are checked when a person writes the row, and are who read the cases
those leads open. One matcher is on one kind only; when a finding matches both,
the rule name beats the source.

A decoy lead hunts whichever ``agent:`` key read the decoy, else the ``user``
key it was read as, with two claims per subject naming what the applied site
declares about it (#5863 decisions 1 and 6).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.memory.entity_keys import finding_entity_keys, well_formed
from core.memory.hunt_coverage import EXECUTE_PATH, build_proposal

logger = logging.getLogger(__name__)

LEADS_KEY = "workflows.insider_leads"
DECOY_LEADS_KEY = "workflows.decoy_leads"
LIST_KEYS = {"insider": LEADS_KEY, "decoy": DECOY_LEADS_KEY}
PERSON_MUST_LEADS = (
    "A person must do this: adding a source, rule name, reader or team widens "
    "which findings start an insider hunt and who reads its cases"
)
NO_ACCOUNT = "names no account, so it is not an insider lead"
NO_READER_KEY = "names no agent or account, so it is not a decoy lead"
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


def _keys(finding: Dict[str, Any], kind: str, lead: str) -> List[str]:
    """The finding's well-formed ``kind`` Entity Keys, in the order it names them.

    One the hunt cannot read (``user:-``) would refuse the whole run (#5668), so
    it is left out and logged.
    """
    keys = []
    for key in finding_entity_keys([finding]):
        if not key.startswith(f"{kind}:"):
            continue
        if well_formed(kind, key[len(kind) + 1 :]):
            keys.append(key)
        else:
            logger.info(
                "Finding %s: %s left out of the %s lead, not a well-formed entity key",
                finding.get("finding_id", "unknown"),
                key,
                lead,
            )
    return keys


def account_keys(finding: Dict[str, Any]) -> List[str]:
    """The finding's well-formed ``user`` Entity Keys; none left is a finding
    that names no account."""
    return _keys(finding, "user", "insider")


def decoy_subjects(finding: Dict[str, Any]) -> List[str]:
    """Who read the decoy: the finding's well-formed ``agent:`` keys, else its
    well-formed ``user`` keys (#5863 decision 1)."""
    return _keys(finding, "agent", "decoy") or _keys(finding, "user", "decoy")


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
    if kind == "decoy":
        keys = decoy_subjects(finding)
        if not keys:
            raise LeadRefused(400, f"Finding {finding_id} {NO_READER_KEY}")
        return {
            "execute_path": EXECUTE_PATH,
            "kind": "decoy",
            "by": (entry or {}).get("by"),
            "value": (entry or {}).get("value"),
            "subjects": keys,
            "proposal": _proposal(
                finding_id,
                [(k, c) for k in keys for c in _decoy_claims(k, finding_id)],
            ),
        }
    keys = account_keys(finding)
    if not keys:
        raise LeadRefused(400, f"Finding {finding_id} {NO_ACCOUNT}")
    return {
        "execute_path": EXECUTE_PATH,
        "accounts": keys,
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
        return lead_for(finding_id, finding, "decoy", entry)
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


def _row(row: Any) -> Dict[str, List[str]]:
    row = row if isinstance(row, dict) else {}
    return {
        "sources": _names(row.get("sources")),
        "rule_names": _titles(row.get("rule_names")),
        "readers": _names(row.get("readers")),
        "teams": _names(row.get("teams")),
    }


def leads(kind: str = "insider") -> Dict[str, List[str]]:
    """The saved list of ``kind``; every field empty when there is no row or it
    can't be read."""
    from core.storage.config_service import get_config_service

    return _row(get_config_service().get_system_config(LIST_KEYS[kind]))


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


def lead_entry(finding: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """The kind and entry a finding is on, ``{kind, by, value}``, or None.

    A rule name beats a source (#5863 decision 5); one matcher is on one kind
    only, so no tie is left within a type.
    """
    rows = {kind: leads(kind) for kind in LIST_KEYS}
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
    needs nothing more. A matcher on both kinds is refused, compared as
    submitted. Raises ``ReadersRefused`` (its ``status_code``), or
    ``LeadRefused`` 400 for a matcher on both kinds, 500 when a save fails.
    """
    from core.storage.config_service import get_config_service

    new = {kind: _row(row) for kind, row in rows.items()}
    whole = {kind: new.get(kind) or leads(kind) for kind in LIST_KEYS}
    insider, decoy = whole["insider"], whole["decoy"]
    both = [s for s in insider["sources"] if s in decoy["sources"]]
    folded = {r.lower() for r in decoy["rule_names"]}
    both += [r for r in insider["rule_names"] if r.lower() in folded]
    if both:
        raise LeadRefused(
            400,
            f"{both[0]} is on both the insider and the decoy list: one matcher "
            "is one kind of lead",
        )
    for kind, row in new.items():
        _check_row(session, actor, kind, row)
    for kind, row in new.items():
        saved = get_config_service(user_id=user_id).set_system_config(
            key=LIST_KEYS[kind],
            value=row,
            description=f"Findings that start {_a(kind)} hunt, and who reads its cases",
            config_type="workflows",
            # In the caller's session: both rows commit together or not at all.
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
