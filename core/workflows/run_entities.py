"""The Entity Keys one hunt run holds, named as Vigil holds them now (#7549).

Keys come from the run's projection (evidence ``entity_keys``, hypothesis
``subjects``, open leads' and directives' ``entity_key``), read at the ceiling
the Watch run page reads, so they match the marks the graph draws. Names come
from the applied site's declared subjects (through ``entity_links.linked``) and
held ``entity_facts`` rows; nothing is fetched or stored.

A hidden reader gets no names, no fact fields and no linked key outside the
run: the reply edge only knows to hide what the run's calls returned.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import or_, select

from core.agents.projections import read_projection
from core.memory.entity_keys import normalise_key
from core.memory.entity_links import SITE_SOURCE, linked, said_by
from core.time import utcnow

# The rows Watch run asks getRun for (WorkflowsScreen RunView), so these keys
# are the keys of the marks it draws.
GRAPH_ROWS = 1000
HIDDEN_SUBJECT = "declared subject"


def run_keys(hunt: Optional[Dict[str, Any]]) -> List[str]:
    """Every key the projection names, in first-seen order and as it holds them,
    so the console matches them to its marks (a lead's key may be unnormalised)."""
    if not isinstance(hunt, dict):
        return []
    found: List[Any] = []
    for row in [*(hunt.get("evidence") or []), *(hunt.get("declared_gaps") or [])]:
        found += row.get("entity_keys") or []
    for h in hunt.get("hypotheses") or []:
        found += h.get("subjects") or []
    for item in [*(hunt.get("open_questions") or []), *(hunt.get("directives") or [])]:
        found.append(item.get("entity_key"))
    return list(dict.fromkeys(k for k in found if isinstance(k, str) and k))


def _display(facts: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """A person's name and a host's role from a fact row's allowlisted fields
    (core/integrations/bindings.yaml labels); the rest is left out."""

    def text(name: str) -> Optional[str]:
        v = facts.get(name)
        return v.strip() if isinstance(v, str) and v.strip() else None

    first_last = " ".join(t for t in (text("first name"), text("last name")) if t)
    return {
        "name": text("display name") or first_last or None,
        "role": text("role") or text("title"),
    }


def _held_facts(keys: List[str], case_id: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Per key, the newest unexpired row's display fields, from rows held with no
    case or the run's origin case. A read-only select."""
    from core.storage.models.entity_fact import EntityFact
    from core.storage.unit_of_work import unit_of_work

    scope = EntityFact.case_id.is_(None)
    if case_id:
        scope = or_(scope, EntityFact.case_id == case_id)
    with unit_of_work() as session:
        rows = session.execute(
            select(EntityFact.entity_key, EntityFact.source, EntityFact.facts)
            .where(
                EntityFact.entity_key.in_(keys),
                EntityFact.expires_at > utcnow(),
                scope,
            )
            .order_by(EntityFact.fetched_at.desc())
        ).all()
    out: Dict[str, Dict[str, Any]] = {}
    for key, source, facts in rows:
        shown = _display(facts or {})
        held = out.setdefault(key, {"name": None, "role": None, "source": None})
        for field in ("name", "role"):
            if not held[field] and shown[field]:
                held[field] = shown[field]
                held["source"] = held["source"] or source
    return out


def run_entities(
    hunt: Optional[Dict[str, Any]], case_id: Optional[str], hidden: bool
) -> Dict[str, Any]:
    """The reply: one entry per run key. ``linked`` and the site raise when
    unread, so an error reply is told apart from "no links"."""
    from core.site import applied_site, crown_jewel

    keys = run_keys(hunt)
    if not keys:
        return {"entities": [], "held_at": utcnow().isoformat()}
    site = applied_site(strict=True)
    # lookups by normalised key; the reply names each key as the run holds it
    norm = {k: normalise_key(k) or k for k in keys}
    held_as = {n: k for k, n in reversed(norm.items())}
    links: Dict[str, List[Dict[str, Any]]] = {n: [] for n in held_as}
    subject: Dict[str, str] = {}
    for link in linked(held_as, now_only=True):
        if link["refused"] is not None:
            continue  # a declared split: not in force
        other = link["linked_key"]
        if hidden and other not in held_as:
            continue
        site_link = link["source"] == SITE_SOURCE
        if site_link and link.get("subject"):
            subject.setdefault(link["key"], link["subject"].get("name") or "")
        entry = {
            "entity_key": held_as.get(other, other),
            "source": link["source"],
            "said_by": HIDDEN_SUBJECT if hidden and site_link else said_by(link),
        }
        if entry not in links.setdefault(link["key"], []):
            links[link["key"]].append(entry)
    facts = {} if hidden else _held_facts(list(held_as), case_id)
    out = []
    for key in keys:
        n = norm[key]
        jewel = crown_jewel([key], site, exact=True)
        held = facts.get(n) or {}
        out.append(
            {
                "entity_key": key,
                "crown_jewel": jewel is not None,
                "crown_jewel_name": None if hidden or not jewel else jewel.get("name"),
                "subject": None if hidden else (subject.get(n) or None),
                "display_name": held.get("name"),
                "display_role": held.get("role"),
                "display_source": held.get("source"),
                "links": links.get(n, []),
            }
        )
    return {"entities": out, "held_at": utcnow().isoformat()}


async def read_run_entities(
    run_id: str, case_id: Optional[str], hidden: bool
) -> Dict[str, Any]:
    import asyncio

    hunt = await read_projection(
        run_id, GRAPH_ROWS, strict=True, moves_limit=GRAPH_ROWS
    )
    return await asyncio.to_thread(run_entities, hunt, case_id, hidden)
