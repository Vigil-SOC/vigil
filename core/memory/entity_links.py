"""Entity Links (#6581, epic #6573): two Entity Keys that name one subject,
with the source that states it.

The single home of the concept. Links come from two places:

- **Stated**: a fact read (``core/integrations/bindings.py``) marks fields as
  ``links: {label: key kind}``. When entity facts fetches a row from a source,
  :func:`state` links the key read to each key its marked values mint, and ends
  the links that source earlier stated for that key and no longer does. Stored
  in ``entity_links``, one row per (key pair, source).
- **Declared**: a ``subjects`` item of the applied site (``core/site.py``) links
  all its selectors to each other. Read from ``site.applied``, never stored. Its
  ``not`` keys are a split: a stated link joining one of its selectors to one
  of them is reported as refused, with its source.

:func:`linked` is the one read. An agent is never linked: it is not the
identity it acts as. Keys are minted by ``entity_keys``, and nothing here
changes how; there is no TypeScript half.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import text

from core.memory.entity_keys import entity_key, normalise_key, well_formed

SITE_SOURCE = "site"


def _agent(key: str) -> bool:
    return key.startswith("agent:")


def minted(marks: Optional[Dict[str, str]], facts: Dict[str, Any]) -> List[str]:
    """The keys a fact row's marked fields mint, in order: one per value of a
    list, an address read without its mask, values ``well_formed`` refuses left
    out, and never an ``agent:`` key."""
    out: List[str] = []
    for label, kind in (marks or {}).items():
        value = facts.get(label)
        for v in value if isinstance(value, list) else [value]:
            if not isinstance(v, (str, int)) or isinstance(v, bool):
                continue
            v = str(v).strip()
            if kind == "ip":
                v = v.split("/", 1)[0]
            key = entity_key(kind, v)
            if key and not _agent(key) and well_formed(kind, key.partition(":")[2]):
                out.append(key)
    return list(dict.fromkeys(out))


def state(reads: Iterable[Tuple[str, str, List[str], bool]], now: datetime) -> int:
    """For each successful read (key read, source, keys it states, whole): upsert
    each link, reopening an ended one; then, for a whole read, end every open link
    that source stated for that key and this read no longer states. An open link
    stays with the key that first stated it, so its own reads end it. One
    transaction; links touched."""
    from core.storage.unit_of_work import unit_of_work

    touched = 0
    with unit_of_work() as session:
        for key, source, others, whole in reads:
            key = normalise_key(key)
            if not key or _agent(key):
                continue
            others = [o for o in dict.fromkeys(others) if o and o != key]
            others = [o for o in others if not _agent(o)]
            for other in others:
                a, b = sorted((key, other))
                session.execute(
                    text("""
                        INSERT INTO public.entity_links (key_a, key_b, source,
                            stated_by_key, first_stated_at, last_stated_at)
                        VALUES (:a, :b, :source, :key, :now, :now)
                        ON CONFLICT (key_a, key_b, source) DO UPDATE SET
                            stated_by_key = CASE
                                WHEN entity_links.ended_at IS NULL
                                THEN entity_links.stated_by_key
                                ELSE EXCLUDED.stated_by_key END,
                            last_stated_at = EXCLUDED.last_stated_at,
                            ended_at = NULL
                    """),
                    {"a": a, "b": b, "source": source, "key": key, "now": now},
                )
            touched += len(others)
            if not whole:
                continue
            touched += (
                session.execute(
                    text("""
                        UPDATE public.entity_links SET ended_at = :now
                        WHERE source = :source AND stated_by_key = :key
                          AND ended_at IS NULL
                          AND (CASE WHEN key_a = :key THEN key_b ELSE key_a END)
                              <> ALL(CAST(:others AS varchar[]))
                    """),
                    {"source": source, "key": key, "now": now, "others": others},
                ).rowcount
                or 0
            )
    return touched


def held() -> Dict[str, Tuple[int, Optional[datetime]]]:
    """Per source: links held (ended ones included) and the newest stated."""
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = session.execute(text("""
            SELECT source, count(*), max(last_stated_at)
            FROM public.entity_links GROUP BY source
        """)).all()
    return {source: (n, newest) for source, n, newest in rows}


def linked(keys: Iterable[str], *, now_only: bool = False) -> List[Dict[str, Any]]:
    """Every link of ``keys``, stated and declared, one entry per (key asked,
    linked key, source).

    Each carries ``key`` (as asked, normalised), ``linked_key``, ``source`` (a
    server id, or ``site`` with the ``subject``'s name, file, line and revision),
    ``stated_by_key`` and ``first_stated_at``/``last_stated_at``/``ended_at``
    (None on a declared link, which holds while its revision is applied), and
    ``refused``: None, or the subject whose ``not`` splits this stated link.
    ``now_only`` leaves out ended links. Raises when the links or the applied
    site cannot be read, so a caller can tell "unread" from "none"."""
    from core.site import applied_site, declared
    from core.storage.unit_of_work import unit_of_work

    asked = [k for k in dict.fromkeys(normalise_key(str(k)) for k in keys) if k]
    asked = [k for k in asked if not _agent(k)]
    if not asked:
        return []
    row = applied_site(strict=True)
    items = (row.get("items") or {}) if declared(row) else {}
    subjects = items.get("subjects") or []

    def subject(item: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "name": item.get("name"),
            "file": item.get("file"),
            "line": item.get("line"),
            "revision": row.get("revision"),
        }

    def refusal(a: str, b: str) -> Optional[Dict[str, Any]]:
        for item in subjects:
            sel, split = item.get("selectors") or [], item.get("not") or []
            if (a in sel and b in split) or (b in sel and a in split):
                return subject(item)
        return None

    with unit_of_work() as session:
        rows = session.execute(
            text(f"""
                SELECT key_a, key_b, source, stated_by_key, first_stated_at,
                       last_stated_at, ended_at
                FROM public.entity_links
                WHERE (key_a = ANY(:keys) OR key_b = ANY(:keys))
                {"AND ended_at IS NULL" if now_only else ""}
                ORDER BY last_stated_at DESC, id
            """),
            {"keys": asked},
        ).all()

    out: List[Dict[str, Any]] = []
    for key in asked:
        for a, b, source, by, first, last, ended in rows:
            if key not in (a, b):
                continue
            other = b if key == a else a
            out.append(
                {
                    "key": key,
                    "linked_key": other,
                    "source": source,
                    "subject": None,
                    "stated_by_key": by,
                    "first_stated_at": first,
                    "last_stated_at": last,
                    "ended_at": ended,
                    "refused": refusal(key, other),
                }
            )
        for item in subjects:
            if key not in (item.get("selectors") or []):
                continue
            for other in item["selectors"]:
                if other != key:
                    out.append(
                        {
                            "key": key,
                            "linked_key": other,
                            "source": SITE_SOURCE,
                            "subject": subject(item),
                            "stated_by_key": None,
                            "first_stated_at": None,
                            "last_stated_at": None,
                            "ended_at": None,
                            "refused": None,
                        }
                    )
    return out


def said_by(link: Dict[str, Any]) -> str:
    """The source of a :func:`linked` entry as a hold reason names it (#6583)."""
    sub = link.get("subject")
    if link.get("source") == SITE_SOURCE and sub:
        return (
            f"declared subject {sub.get('name')} "
            f"({sub.get('file')}:{sub.get('line')}, revision {sub.get('revision')})"
        )
    return str(link.get("source"))
