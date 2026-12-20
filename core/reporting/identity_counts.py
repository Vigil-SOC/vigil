"""Each identity provider's admins without MFA, stale enabled accounts and
application identities, kept current (#6168, #6577).

One ``system_config`` row (``KEY``) holds a provider's last complete counts,
how many accounts the read covered, when, and the last failure, under the
provider's key (``entra``, ``okta``). Counts only: no
user, ID, name or address is stored, logged, or put in a reason. A count older
than 7 days reads "not checked". The report build reads this state and never
calls a provider. While the module is switched off nothing is read or served.

The refresh runs in the KEV task (services/api/kev.py) daily, and on a trigger:
the module being switched on, a save of an Entra or Okta integration, and a
change of the selection (the stale period and the rotation period follow it). Each provider's pass runs
in its own thread under its own lock, so one never waits on the other or makes
a request wait. A second pass of a provider finds its lock taken and returns; a
request that arrived during a pass is run when that pass ends.

Switched-on Day 1 conditions (the ``identity.findings`` row) raise one finding
per matching application identity, through the normal import path under the
``vigil-identity`` source; the stored (data_source, external_id) pair is what
makes a repeat a skip, so a finding is never raised twice.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.integrations import health
from core.integrations._base.identity_result import CONDITIONS, Apps, NotRead
from core.integrations.azure_ad import identity as entra
from core.integrations.okta import identity as okta
from core.reporting.checks import IDENTITY, resolve, scope_label, spec_for
from core.reporting.enablement import disabled_module_ids
from core.reporting.kev_hosts import _at, _now, _time, _z
from core.reporting.selection import read_view
from core.storage.connection import get_db_manager
from core.storage.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

KEY = "identity.providers"
# Advisory lock for a provider's pass, LOCK + its index in SOURCE. Distinct from the KEV ones (5914, 59141, 59151).
LOCK = 61680
KEEP = timedelta(days=7)
DAILY = timedelta(days=1)
ENTRA = "entra"
OKTA = "okta"
SOURCE = {ENTRA: "azure-ad", OKTA: "okta"}
LABEL = {ENTRA: "Entra", OKTA: "Okta"}
_UNVERIFIED = {ENTRA: entra.UNVERIFIED, OKTA: okta.UNVERIFIED}
_READERS = {ENTRA: entra, OKTA: okta}

PASS = "pass"
FAIL = "fail"
NOT_CHECKED = "not_checked"
NEEDS_A_PERSON = "needs_a_person"
_SETUP_ID = "identity.setup"
# A credential that ends within this many days is counted as expiring.
EXPIRY_WARN_DAYS = 30
NO_PROVIDER = "not checked: no identity provider set up; set up Entra or Okta"
_UNREAD = "not checked: could not read which identity provider is set up"
# What the counts leave out, stated beside them.
_ADMIN_LIMITS = {
    ENTRA: (
        "Registered means a method is on file, not that Entra enforces it. Federated "
        "admins register MFA elsewhere, partner admins and Directory Synchronization "
        "Accounts are not counted, phishing-resistant methods are not told apart from other methods, "
        "and break-glass accounts count like any other admin."
    ),
    OKTA: (
        "Registered means an active factor other than a security question or email is on "
        "file, not that Okta enforces it. Every admin role, standard or custom, counts, "
        "held directly or through a group, and so does the user who owns Vigil's own API token. "
        "Phishing-resistant factors are not told apart from other factors, "
        "and Okta's government environments are unverified."
    ),
}
_STALE_LIMITS = {
    ENTRA: "Enabled shared or resource mailboxes, service users and on-premises-only users all count.",
    OKTA: (
        "Enabled means ACTIVE, PASSWORD_EXPIRED, LOCKED_OUT or RECOVERY. An empty "
        "last login is read as never, and counts once the account is older than the "
        "period. Service users all count."
    ),
}

_APP_LIMITS = {
    ENTRA: (
        "Service principals of apps registered in this tenant, enabled ones only; "
        "owners and credentials of the service principal and its app registration count together. "
        "Microsoft first-party apps, apps registered in another tenant and managed identities "
        "have no owner or credential to rotate here by design, and are counted apart. "
        "Last use is the beta servicePrincipalSignInActivities report (with none, the app's creation); "
        "if it is refused only unused is not checked. A credential is old when a live secret or "
        "certificate was added before the period, and expiring when no live one lasts past it; "
        "one whose every credential has already expired is neither. "
        "The list is in the Entra admin center under Enterprise applications and App registrations."
    ),
    OKTA: (
        "Active apps and API service integrations; only OAuth clients' active client "
        "secrets are dated, by when each was created. Okta records no owner, last use or "
        "secret end date, so those read not checked. "
        "The list is in the Okta Admin Console under Applications."
    ),
}
_CONDITION_TEXT = {
    "no_owner": "no owner",
    "unused": "no sign-in within {days} days",
    "old_credential": "a credential older than {rotation} days",
    "expiring": "a credential expiring within {warn} days",
}


# --- state ------------------------------------------------------------------


def states(session: Session) -> dict[str, dict]:
    row = session.execute(
        text("SELECT value FROM system_config WHERE key = :k"), {"k": KEY}
    ).scalar()
    return dict(row or {})


def _patch(session: Session, provider: str, patch: dict) -> None:
    """Merge ``patch`` into one provider's state; a trigger and a pass never undo each other."""
    session.execute(
        text(
            "INSERT INTO system_config (key, value, description, config_type) "
            "VALUES (:k, jsonb_build_object(:s, CAST(:p AS jsonb)), "
            "'Identity counts: each provider''s last read', 'identity') "
            "ON CONFLICT (key) DO UPDATE SET value = system_config.value || "
            "jsonb_build_object(:s, COALESCE(system_config.value -> :s, '{}'::jsonb) "
            "|| CAST(:p AS jsonb))"
        ),
        {"k": KEY, "s": provider, "p": json.dumps(patch)},
    )


def _on(provider: str) -> bool:
    return health.switched_on(SOURCE[provider])


def period_days() -> Optional[int]:
    """The stale period: ``settings.dormancy``'s value for the selection, the
    same pick the Day 1 settings check makes. None when the selection can't be read."""
    try:
        view = read_view()
    except Exception as exc:  # noqa: BLE001 - the stale check is not checked
        logger.error("Identity stale period not read: %s", type(exc).__name__)
        return None
    return _period(view)


def rotation_days(provider: str) -> Optional[int]:
    """The rotation period: the value ``identity.<provider>.apps`` cites for the selection."""
    try:
        view = read_view()
    except Exception as exc:  # noqa: BLE001 - the apps check is not checked
        logger.error("Identity rotation period not read: %s", type(exc).__name__)
        return None
    return _rotation(provider, view)


def _rotation(provider: str, view) -> Optional[int]:
    if view is None:
        return None
    scored = resolve(
        f"identity.{provider}.apps", list(view.jurisdictions), list(view.kinds)
    ).scored
    return int(scored.bound) if scored is not None else None


def _period(view) -> Optional[int]:
    if view is None:
        return None
    scored = resolve(
        "settings.dormancy", list(view.jurisdictions), list(view.kinds)
    ).scored
    return int(scored.bound) if scored is not None else None


# --- findings -----------------------------------------------------------------

FINDINGS_KEY = "identity.findings"
FINDINGS_SOURCE = "vigil-identity"
_CONDITION_TEXT_SHORT = {
    "no_owner": "has no owner",
    "unused": "has not signed in within the dormant period",
    "old_credential": "has a credential older than the rotation period",
    "expiring": "has no live credential lasting past 30 days",
}


def finding_switches(session: Session) -> dict[str, bool]:
    """One row of per-condition booleans; every condition off until written."""
    row = session.execute(
        text("SELECT value FROM system_config WHERE key = :k"), {"k": FINDINGS_KEY}
    ).scalar()
    stored = dict(row or {})
    return {c: bool(stored.get(c, False)) for c in CONDITIONS}


def read_finding_switches() -> dict[str, bool]:
    """The switches for the console; all off when the row was never written."""
    with unit_of_work() as session:
        return finding_switches(session)


def write_finding_switches(switches: dict[str, bool]) -> dict[str, bool]:
    """Store the row, one boolean per condition; unknown conditions are refused."""
    unknown = sorted(set(switches) - set(CONDITIONS))
    if unknown:
        raise ValueError(f"unknown identity finding condition: {', '.join(unknown)}")
    cleaned = {c: bool(switches.get(c, False)) for c in CONDITIONS}
    with unit_of_work() as session:
        session.execute(
            text(
                "INSERT INTO system_config (key, value, description, config_type) "
                "VALUES (:k, CAST(:p AS jsonb), "
                "'Identity findings: a finding per application identity meeting a switched-on condition', "
                "'identity') "
                "ON CONFLICT (key) DO UPDATE SET value = CAST(:p AS jsonb)"
            ),
            {"k": FINDINGS_KEY, "p": json.dumps(cleaned)},
        )
    return cleaned


def finding_external_id(provider: str, condition: str, key: str) -> str:
    """The once-only identity of a finding: provider, condition and entity key."""
    return f"{provider}:{condition}:{key}"


def _finding_rows(provider: str, found: Apps, switches: dict[str, bool]) -> list[dict]:
    """One row per switched-on, measured condition per matching identity key."""
    rows = []
    for condition in CONDITIONS:
        # Off, or the provider can't measure it: raises nothing.
        if not switches.get(condition) or condition not in found.counts:
            continue
        for key in dict.fromkeys(found.keys.get(condition) or ()):
            external_id = finding_external_id(provider, condition, key)
            _, _, value = key.partition(":")
            rows.append(
                {
                    "finding_id": (
                        "ident-" + hashlib.sha256(external_id.encode()).hexdigest()[:16]
                    ),
                    "external_id": external_id,
                    "data_source": FINDINGS_SOURCE,
                    "timestamp": datetime.now(timezone.utc),
                    "title": (
                        f"{LABEL[provider]} application identity "
                        f"{_CONDITION_TEXT_SHORT[condition]}"
                    ),
                    "description": (
                        f"The Day 1 identity pass met the '{condition}' condition "
                        f"for this application identity. See the identity card of "
                        f"the Day 1 Report."
                    ),
                    "entity_context": {"user": value},
                }
            )
    return rows


def raise_findings(provider: str, found: Apps, switches: dict[str, bool]) -> None:
    """Raise one finding per matching identity through the normal import path.

    The existing (data_source, external_id) uniqueness turns a repeat into a
    skip, open or closed, so nothing here tracks what was already raised. A
    failure never fails the pass; the next pass tries again.
    """
    rows = _finding_rows(provider, found, switches)
    if not rows:
        return
    try:
        from core.storage.service import DatabaseService

        result = DatabaseService().bulk_create_findings(rows)
        logger.info("Identity findings for %s raised: %s", provider, result)
    except Exception as exc:  # noqa: BLE001 - the next pass tries again
        logger.error(
            "Identity findings for %s not raised: %s", provider, type(exc).__name__
        )


# --- the refresh --------------------------------------------------------------


def _due(state: dict, now: datetime, interval: timedelta) -> bool:
    started = _at(state.get("started_at"))
    if started is None:
        return True
    requested = _at(state.get("requested_at"))
    return (requested is not None and requested >= started) or (
        now - started >= interval * 0.9
    )


@contextmanager
def _try_lock(provider: str) -> Iterator[bool]:
    """The provider's lock at session level, outside a transaction (a pass runs up to an
    hour, past the idle-in-transaction timeout); False when another pass holds it."""
    key = LOCK + list(SOURCE).index(provider)
    engine = get_db_manager().engine
    if engine is None:
        raise RuntimeError("Database not initialized")
    with engine.connect() as conn:
        got = conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}).scalar()
        conn.commit()
        try:
            yield bool(got)
        finally:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
                conn.commit()


def _off(provider: str) -> bool:
    """The module, or the provider, switched off: a pass in progress stops reading and stores nothing."""
    return IDENTITY.id in disabled_module_ids() or not _on(provider)


def refresh(provider: str, interval: timedelta = DAILY) -> None:
    """Passes under the provider's lock while it is due; with the lock taken, nothing."""
    while True:
        with _try_lock(provider) as got:
            if not got:
                return
            # A request made during a pass is run when it ends.
            while IDENTITY.id not in disabled_module_ids() and _pass(
                provider, interval
            ):
                pass
        # A request that found the lock taken just as it was released is not lost.
        if IDENTITY.id in disabled_module_ids() or not _pending(provider, interval):
            return


def _pending(provider: str, interval: timedelta) -> bool:
    with unit_of_work() as session:
        state = states(session).get(provider, {})
        now = datetime.fromisoformat(_now(session))
    return _on(provider) and _due(state, now, interval)


def _pass(provider: str, interval: timedelta) -> bool:
    """One read of the provider if it is switched on and due. True when it was read."""
    if not _on(provider):
        return False
    reader = _READERS[provider]
    with unit_of_work() as session:
        now = _now(session)
        if not _due(
            states(session).get(provider, {}), datetime.fromisoformat(now), interval
        ):
            return False
        _patch(session, provider, {"started_at": now})
    stop = lambda: _off(provider)  # noqa: E731
    _store(
        provider,
        "admins",
        _guard(provider, "admins", lambda: reader.read_admins(stop=stop)),
        ("read", "unregistered", "no_record", "guests", "eligible_unread"),
    )
    if _off(provider):
        return True
    days = period_days()
    if days is None:
        found: Any = NotRead("the selection could not be read")
    else:
        found = _guard(provider, "stale", lambda: reader.read_stale(days, stop=stop))
    _store(
        provider,
        "stale",
        found,
        ("members", "guests", "read", "total"),
        period_days=days,
    )
    if _off(provider):
        return True
    rotation = rotation_days(provider)
    switches: dict[str, bool] = {}
    if days is None or rotation is None:
        found = NotRead("the selection could not be read")
    else:
        try:
            with unit_of_work() as session:
                switches = finding_switches(session)
        except Exception as exc:  # noqa: BLE001 - all off; the pass still counts
            logger.error("Identity finding switches not read: %s", type(exc).__name__)
        want = [c for c in CONDITIONS if switches.get(c)]
        found = _guard(
            provider,
            "apps",
            lambda: reader.read_apps(
                days, rotation, EXPIRY_WARN_DAYS, stop=stop, want=want
            ),
        )
    _store(
        provider,
        "apps",
        found,
        ("read", "total", "counted", "apart", "counts", "unread"),
        period_days=days,
        rotation_days=rotation,
    )
    if isinstance(found, Apps) and not _off(provider):
        raise_findings(provider, found, switches)
    return True


def _guard(provider: str, what: str, read):
    try:
        return read()
    except Exception as exc:  # noqa: BLE001 - not checked; the next pass tries again
        # The type only: a message can carry a URL with a user's ID in it.
        logger.error("%s %s read failed: %s", LABEL[provider], what, type(exc).__name__)
        return NotRead(f"{LABEL[provider]} could not be read")


def _store(provider: str, part: str, found, fields: tuple[str, ...], **extra) -> None:
    """A complete read replaces the part's counts; a failed one leaves them."""
    if _off(provider):
        return  # switched off while it read: nothing is stored
    try:
        with unit_of_work() as session:
            now = _now(session)
            if isinstance(found, NotRead):
                _patch(
                    session,
                    provider,
                    {f"{part}_failure": {"reason": found.reason, "at": now}},
                )
            else:
                counts = {f: getattr(found, f) for f in fields}
                _patch(
                    session,
                    provider,
                    {part: {"at": now, **counts, **extra}, f"{part}_failure": None},
                )
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "Identity %s of %s not stored: %s", part, provider, type(exc).__name__
        )
        return
    if isinstance(found, NotRead):
        logger.warning(
            "Identity %s of %s not checked: %s", part, provider, found.reason
        )
    else:
        logger.info("Identity %s of %s complete", part, provider)


def request(providers: Optional[list[str]] = None) -> None:
    """Ask for a read now and start a pass without waiting for it.

    For an integration save, the module being switched on and a selection
    change. Only with the module on and the provider switched on; the request
    is stored first, so whichever process holds the lock next reads once."""
    if IDENTITY.id in disabled_module_ids():
        return
    with unit_of_work() as session:
        for provider in providers or SOURCE:
            if _on(provider):
                _patch(session, provider, {"requested_at": _now(session)})
    start()


def start(interval: timedelta = DAILY) -> None:
    """Each provider's pass in its own thread; the caller (a request, the daily task) never waits."""

    def run(provider: str) -> None:
        try:
            refresh(provider, interval)
        except Exception as exc:  # noqa: BLE001 - the daily pass tries again
            logger.error("Identity refresh pass failed: %s", type(exc).__name__)

    for provider in SOURCE:
        threading.Thread(
            target=run,
            args=(provider,),
            name=f"identity-refresh-{provider}",
            daemon=True,
        ).start()


# --- the report module ----------------------------------------------------------


def _check(check_id: str, outcome: str, reason: str, evidence: dict) -> dict[str, Any]:
    return {
        "id": check_id,
        "module": IDENTITY.id,
        "outcome": outcome,
        "reason": reason,
        "evidence": {k: v for k, v in evidence.items() if v not in (None, "", [])},
    }


def _cited(check: dict[str, Any], value) -> dict[str, Any]:
    """The citation beside the check, in the stored shape the report reads."""
    if value is not None:
        check["citation"] = {
            "cited_value": value.cited_value,
            "source_id": value.source_id,
            "clause": value.clause,
            "link": value.link,
            "date_checked": value.date_checked,
            "scope": scope_label(value),
            "proposed": [],
        }
    return check


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _part(
    state: dict, part: str, now: datetime
) -> tuple[Optional[dict], Optional[str]]:
    """A part's last complete counts if fresh, else why it is not checked."""
    done = (state.get(part) or {}).get("at")
    failure = state.get(f"{part}_failure")
    last = f"; last complete read {_time(done)}" if done else ""
    if failure and (done is None or failure["at"] > done):
        return None, f"not checked: {failure['reason']}{last}"
    if done is None:
        started = state.get("started_at")
        first = f": first read started {_time(started)}" if started else ""
        return None, f"not checked: not read yet{first}"
    if now - datetime.fromisoformat(done) > KEEP:
        return None, f"not checked: last complete read {_time(done)}"
    return state[part], None


def _notes(provider: str, limits: str) -> str:
    return f"{limits} {_UNVERIFIED[provider][0].upper()}{_UNVERIFIED[provider][1:]}."


def admins_check(provider: str, state: dict, now: datetime) -> dict[str, Any]:
    check_id = f"identity.{provider}.admins_mfa"
    value = spec_for(check_id).values[0]
    unverified = _UNVERIFIED[provider]
    counts, why = _part(state, "admins", now)
    notes = _notes(provider, _ADMIN_LIMITS[provider])
    if counts is None:
        return _cited(
            _check(
                check_id, NOT_CHECKED, f"{why}. {notes}", {"unverified": unverified}
            ),
            value,
        )
    read, bad, none = counts["read"], counts["unregistered"], counts["no_record"]
    evidence = {
        "admins": read,
        "unregistered": bad,
        "no_record": none,
        "guests": counts["guests"],
        "eligible_unread": counts["eligible_unread"] or None,
        "refreshed_at": _z(counts["at"]),
        "unverified": unverified,
    }
    tail = []
    if counts["guests"]:
        tail.append(
            f"{_n(counts['guests'], 'guest admin', 'guest admins')} counted apart."
        )
    if counts["eligible_unread"]:
        tail.append(
            "Eligible (PIM) assignments could not be read, so only active ones count."
        )
    tail.append(f"Read {_time(counts['at'])}.")
    if bad:
        outcome = FAIL
        head = (
            f"{bad} of {_n(read, 'enabled admin', 'enabled admins')} "
            f"{'has' if bad == 1 else 'have'} no MFA method registered."
        )
        if none:
            head += f" {_n(none, 'more has', 'more have')} no registration record yet."
    elif none:
        outcome = NOT_CHECKED
        head = f"not checked: {_n(none, 'admin has', 'admins have')} no registration record yet."
    elif read:
        outcome = PASS
        head = f"All {_n(read, 'enabled admin has', 'enabled admins have')} an MFA method registered."
    else:
        outcome = NOT_CHECKED
        head = "not checked: no enabled admin was read."
    return _cited(
        _check(check_id, outcome, " ".join([head, *tail, notes]), evidence), value
    )


def stale_check(
    provider: str, state: dict, now: datetime, days: Optional[int], cite
) -> dict[str, Any]:
    check_id = f"identity.{provider}.stale"
    unverified = _UNVERIFIED[provider]
    counts, why = _part(state, "stale", now)
    notes = _notes(provider, _STALE_LIMITS[provider])
    if days is None:
        why, counts = "not checked: the selection could not be read", None
    elif counts is not None and counts.get("period_days") != days:
        # Counted for another period: the selection changed since the pass.
        why = (
            f"not checked: counted for {counts.get('period_days')} days and the "
            f"selection now says {days}; the next read recounts"
        )
        counts = None
    if counts is None:
        return _cited(
            _check(
                check_id, NOT_CHECKED, f"{why}. {notes}", {"unverified": unverified}
            ),
            cite,
        )
    members, guests = counts["members"], counts["guests"]
    stale = members + guests
    evidence = {
        "period_days": days,
        "members": members,
        "guests": guests,
        "read": counts["read"],
        "total": counts["total"],
        "refreshed_at": _z(counts["at"]),
        "unverified": unverified,
    }
    head = (
        f"{_n(stale, 'enabled account has', 'enabled accounts have')} not signed in "
        f"within {days} days (members {members}, guests {guests}), of "
        f"{counts['read']} accounts read."
        if stale
        else f"No enabled account is past {days} days without a sign-in, of {counts['read']} accounts read."
    )
    reason = f"{head} Read {_time(counts['at'])}. {notes}"
    return _cited(
        _check(check_id, NEEDS_A_PERSON if stale else PASS, reason, evidence), cite
    )


def apps_check(
    provider: str,
    state: dict,
    now: datetime,
    days: Optional[int],
    rotation: Optional[int],
    cite,
) -> dict[str, Any]:
    """Each condition on its own: a count, or "not checked" with its reason."""
    check_id = f"identity.{provider}.apps"
    unverified = _UNVERIFIED[provider]
    counts, why = _part(state, "apps", now)
    notes = _notes(provider, _APP_LIMITS[provider])
    if days is None or rotation is None:
        why, counts = "not checked: the selection could not be read", None
    elif counts is not None and (
        counts.get("period_days") != days or counts.get("rotation_days") != rotation
    ):
        # Counted for other periods: the selection changed since the pass.
        why = (
            f"not checked: counted for {counts.get('period_days')} days unused and "
            f"{counts.get('rotation_days')} days rotation, and the selection now says "
            f"{days} and {rotation}; the next read recounts"
        )
        counts = None
    if counts is None:
        return _cited(
            _check(
                check_id, NOT_CHECKED, f"{why}. {notes}", {"unverified": unverified}
            ),
            cite,
        )
    found, unread = counts.get("counts") or {}, counts.get("unread") or {}
    parts = []
    for condition in CONDITIONS:
        label = _CONDITION_TEXT[condition].format(
            days=days, rotation=rotation, warn=EXPIRY_WARN_DAYS
        )
        if condition in found:
            parts.append(f"{label}: {found[condition]}")
        else:
            parts.append(f"{label}: not checked ({unread.get(condition, 'not read')})")
    apart = counts.get("apart") or {}
    kinds = {
        "first_party": "Microsoft first-party",
        "other_tenant": "registered in another tenant",
        "managed": "managed identities",
    }
    aside = ", ".join(f"{kinds[k]} {apart[k]}" for k in kinds if apart.get(k))
    head = (
        f"Of {_n(counts['read'], 'application identity', 'application identities')} read, "
        f"{counts['counted']} counted"
        + (f" and {sum(apart.values())} counted apart ({aside})" if aside else "")
        + ": "
        + "; ".join(parts)
        + "."
    )
    if any(found.values()):
        outcome = NEEDS_A_PERSON
    elif found:
        outcome = PASS
    else:
        outcome = NOT_CHECKED
        head = f"not checked: no condition could be answered. {head}"
    evidence = {
        "period_days": days,
        "rotation_days": rotation,
        "expiry_days": EXPIRY_WARN_DAYS,
        "read": counts["read"],
        "total": counts["total"],
        "counted": counts["counted"],
        **{f"apart_{k}": n for k, n in apart.items()},
        **found,
        "not_checked": unread or None,
        "refreshed_at": _z(counts["at"]),
        "unverified": unverified,
    }
    reason = f"{head} Read {_time(counts['at'])}. {notes}"
    return _cited(_check(check_id, outcome, reason, evidence), cite)


def produce(sources: Optional[list], health_failed: bool, view) -> list[dict[str, Any]]:
    """One check pair per provider switched on; with none, one not-checked line.

    Reads the stored state only: no provider is called."""
    if health_failed or sources is None:
        return [_check(_SETUP_ID, NOT_CHECKED, _UNREAD, {})]
    on = {row.get("source_id") for row in sources if row.get("switched_on")}
    try:
        # The refresh's own test too: a polled source's row ignores its MCP switch.
        set_up = [p for p in SOURCE if SOURCE[p] in on and _on(p)]
    except Exception as exc:  # noqa: BLE001 - the report still completes
        logger.error("day1 identity providers not read: %s", type(exc).__name__)
        return [_check(_SETUP_ID, NOT_CHECKED, _UNREAD, {})]
    if not set_up:
        return [_check(_SETUP_ID, NOT_CHECKED, NO_PROVIDER, {})]
    days = _period(view)
    scored = (
        resolve("settings.dormancy", list(view.jurisdictions), list(view.kinds)).scored
        if view is not None
        else None
    )
    out = []
    for provider in set_up:
        # Each on its own: one provider that can't be read never hides another.
        try:
            with unit_of_work() as session:
                state = states(session).get(provider, {})
                now = datetime.fromisoformat(_now(session))
            out.extend(
                [
                    admins_check(provider, state, now),
                    stale_check(provider, state, now, days, scored),
                    apps_check(
                        provider,
                        state,
                        now,
                        days,
                        _rotation(provider, view),
                        (
                            resolve(
                                f"identity.{provider}.apps",
                                list(view.jurisdictions),
                                list(view.kinds),
                            ).scored
                            if view is not None
                            else spec_for(f"identity.{provider}.apps").values[0]
                        ),
                    ),
                ]
            )
        except Exception as exc:  # noqa: BLE001 - the report still completes
            logger.error("day1 identity check %s: %s", provider, type(exc).__name__)
            out.extend(
                _check(
                    f"identity.{provider}.{part}",
                    NOT_CHECKED,
                    "not checked: identity results could not be read",
                    {"unverified": _UNVERIFIED[provider]},
                )
                for part in ("admins_mfa", "stale", "apps")
            )
    return out
