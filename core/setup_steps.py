"""Home's setup steps and milestones, and the Not needed choices (#6946, #7212).

One model of setup state: ``GET /api/config/setup-steps`` and the setup
guide's ``get_setup_state`` tool both read it through :func:`setup_steps`, and
``PUT /api/config/setup-steps/not-needed`` and ``mark_setup_step_not_needed``
both write through :func:`set_not_needed` (#7213).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import exists, func, select, text
from sqlalchemy.orm import Session

from core.auth.permissions import missing_permission
from core.config import (
    get_settings,
    in_container,
    is_demo_mode,
    load_integrations_config,
)
from core.integrations._base.descriptor import iter_descriptors
from core.integrations.integration_secrets import secret_fields_for
from core.integrations.readiness import sources_settled
from core.reporting import deployment_score, deployment_survey
from core.reporting.enablement import disabled_module_ids
from core.secrets import get_secret
from core.skills.skill_library import (
    is_bundled,
    load_skills,
    operator_skills_root,
    skill_roots,
)
from core.storage.config_service import get_config_service
from core.storage.database_data_service import get_database_data_service
from core.storage.models import AIModelConfig, HistoryImport, SystemConfig, User
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)


class NotAStep(ValueError):
    """Ids sent to Not needed that are not setup steps."""


def assigned_model_ids(session) -> set[str]:
    """Distinct models actually assigned. ``fallback_model`` is not one of them."""
    found: set[str] = set()
    for (value,) in session.query(AIModelConfig.model_id).all():
        text = value.strip() if isinstance(value, str) else ""
        if text:
            found.add(text)
    return found


def _secrets_set_map(integrations: dict) -> dict:
    """Per-integration ``{secret_field: bool}`` — booleans only, never the
    values, so the wizard can show "saved" without the browser seeing a secret."""
    result: dict = {}
    for iid in integrations:
        fields = secret_fields_for(iid)
        if fields:
            result[iid] = {
                field: bool(get_secret(env)) for field, env in fields.items()
            }
    return result


# Whether the site reaches the internet: a statement an admin makes, not a
# probe. No row means it does, so an upgrade changes nothing.
ROUTE_OUT_KEY = "site.route_out"


def _route_out(raw: Any) -> bool:
    return not (isinstance(raw, dict) and raw.get("route_out") is False)


_SURVEY_LABELS = {
    "compose": "Docker Compose",
    "helm": "Kubernetes (Helm)",
    "native": "start.sh or systemd",
}


def _survey_shape(session: Session, user: User) -> Optional[str]:
    """The shape to show the survey step for, or None to leave it out: only for
    someone who can upload it, not on the desktop app, and not while its module
    is off. On the host (``start.sh``, or the systemd server on it) it is native."""
    if get_settings().vigil_desktop_app or "deployment" in disabled_module_ids():
        return None
    if missing_permission(str(user.user_id), "platform.write", session):
        return None
    if deployment_survey.in_kubernetes():
        return "helm"
    return "compose" if in_container() else "native"


def _step(step_id: str, title: str, state_line: str, done: bool, href: str) -> dict:
    return {
        "id": step_id,
        "title": title,
        "state_line": state_line,
        "done": done,
        "href": href,
    }


# Every id build_setup_steps can serve; Not needed accepts only these.
SETUP_STEP_IDS = (
    "connect_tools",
    "notify",
    "rules",
    "history",
    "per_agent",
    "custom_skill",
    "deployment_survey",
)
# Steps an admin decided this install does not need, kept for the install so
# they stay gone in every browser and after sign-out (#6946).
SETUP_NOT_NEEDED_KEY = "setup.not_needed"
SETUP_NOT_NEEDED_LOCK = 48752


def _not_needed_ids(raw: Any) -> List[str]:
    """The stored ids, minus anything a hand edit left that is not a step."""
    ids = raw.get("ids") if isinstance(raw, dict) else None
    return [i for i in SETUP_STEP_IDS if isinstance(ids, list) and i in ids]


def build_setup_steps(
    *,
    loaded: dict,
    secrets_set: dict,
    sources: list,
    model_ids: set[str],
    descriptor_count: int,
    alerts_exist: int,
    demo_enabled: bool,
    skills_root_set: bool = False,
    custom_skills: int = 0,
    history_imported: bool = False,
    tools_done: Optional[bool] = None,
    survey_shape: Optional[str] = None,
    survey_kept: bool = False,
    route_out: bool = True,
) -> dict:
    """Five to seven setup steps from config that already exists. No ranking, no dismissal.

    ``route_out`` False (the site has no route to the internet) leaves out notify: Slack and PagerDuty can't be reached.

    ``survey_shape`` (compose, helm or native) serves the Run the Deployment Survey step: the caller decides who sees it. It is optional work, never counted as readiness.

    The custom skill step is served unless operator skills are off (``VIGIL_SKILLS_PATH`` set empty), so it can always be finished.
    """
    integrations = loaded.get("integrations") or {}
    connected = len(integrations)
    slack = (secrets_set.get("slack") or {}).get("bot_token") is True
    pagerduty = (secrets_set.get("pagerduty") or {}).get("api_token") is True
    notify_done = slack or pagerduty
    rules_done = any(
        source.get("status") == "ready" and (source.get("rule_count") or 0) > 0
        for source in sources
    )
    distinct = len(model_ids)
    if distinct == 0:
        model_line = "No model assigned"
    elif distinct == 1:
        model_line = "All agents use one model"
    else:
        model_line = "Agents use more than one model"
    integrations_href = "/settings?section=integrations"
    # The tick is sources_settled on the web stack, so the detail says what it measured.
    if tools_done is None:
        # Desktop app: it does not judge sources, so done is "a row exists".
        tools_done = connected >= 1
        # saved configs, not Settings' Connected (which also counts tool servers and LogLM): say so
        tools_line = (
            f"{connected} of {descriptor_count} integrations "
            f"{'has' if connected == 1 else 'have'} saved settings"
        )
    elif tools_done:
        tools_line = (
            "An alert source is on, and every switched-on source healthy and collecting"
        )
    else:
        tools_line = "Needs an alert source on, and every switched-on source healthy and collecting"
    steps = [
        _step(
            "connect_tools",
            "Connect your sources",
            tools_line,
            tools_done,
            integrations_href,
        ),
        _step(
            "notify",
            "Where Vigil pings you",
            (
                "Slack or PagerDuty route is set"
                if notify_done
                else "No Slack or PagerDuty route yet"
            ),
            notify_done,
            integrations_href,
        ),
        _step(
            "rules",
            "Link detection rules",
            (
                "Detection rules are on disk"
                if rules_done
                else "No detection rules on disk"
            ),
            rules_done,
            "/settings?section=data&tab=detection",
        ),
        _step(
            "history",
            "Bring your alert and ticket history",
            (
                "History is in agent memory"
                if history_imported
                else "No alert or ticket history imported"
            ),
            history_imported,
            "/settings?section=data&tab=history",
        ),
        _step(
            "per_agent",
            "Pick a model per agent",
            model_line,
            distinct >= 1,
            "/settings?section=ai-config&tab=assignment",
        ),
    ]
    if not route_out:
        steps = [s for s in steps if s["id"] != "notify"]
    if skills_root_set:
        steps.append(
            _step(
                "custom_skill",
                "Add a custom skill",
                (
                    "Teach Vigil your team’s playbooks"
                    if custom_skills == 0
                    else f"{custom_skills} custom skill{'s' if custom_skills != 1 else ''}"
                ),
                custom_skills >= 1,
                "/workflows?tab=skills",
            )
        )
    help_ = None
    if survey_shape in _SURVEY_LABELS:
        steps.append(
            _step(
                "deployment_survey",
                "Run the Deployment Survey",
                (
                    "A survey is kept; re-run it after an upgrade"
                    if survey_kept
                    else "Not run yet: Vigil can't see its own host or cluster"
                ),
                survey_kept,
                "/report",
            )
        )
        order = [survey_shape, *(k for k in _SURVEY_LABELS if k != survey_shape)]
        help_ = {
            "shape": survey_shape,
            "commands": [
                {
                    "shape": k,
                    "label": _SURVEY_LABELS[k],
                    "command": deployment_score.SURVEY_COMMANDS[k],
                }
                for k in order
            ],
        }
    return {
        "steps": steps,
        "deployment_survey": help_,
        "alerts_exist": alerts_exist,
        "demo_enabled": demo_enabled,
    }


# Setup milestones (#7212): what Vigil can do now, checked from records. Order
# matters: the first one not met is next.
SETUP_MILESTONES_KEY = "setup.milestones"
SETUP_MILESTONES_LOCK = 48754
# id -> (title, what it gives, present clause for the line, missing clause)
MILESTONES = {
    "connected": (
        "Connected",
        "Vigil collects alerts from your sources.",
        "collects alerts from your sources",
        "collect alerts from your sources",
    ),
    "seeing": (
        "Seeing",
        "Vigil triages your alerts and gives each a verdict.",
        "triages your alerts",
        "triage alerts of your own",
    ),
    "placed": (
        "Placed",
        "Vigil knows your zones and crown jewels, and weighs alerts by what they touch.",
        "knows your crown jewels",
        "know your crown jewels",
    ),
    "checked": (
        "Checked",
        "Vigil has rechecked its verdicts against your own past tickets.",
        "has checked itself against your history",
        "check itself against your history",
    ),
    "acting": (
        "Acting",
        "Your team decides the actions Vigil proposes on real cases.",
        "acts on your team's decisions",
        "act on a decision from your team",
    ),
}
# Each step moves at most one milestone; the rest have none.
STEP_MILESTONE = {
    "connect_tools": "connected",
    "rules": "seeing",
    "history": "checked",
    "notify": "acting",
}


def build_setup_milestones(
    checks: Dict[str, Tuple[str, Optional[str]]],
    reached: Dict[str, str],
    steps: Optional[List[dict]] = None,
) -> dict:
    """Milestones, in order, and one line from ``checks`` (id -> (state, reason))
    and the stored ``reached`` dates. Tags each of ``steps`` with its milestone."""
    out: List[dict] = []
    next_id = next((m for m in MILESTONES if checks[m][0] != "met"), None)
    for mid, (title, gives, _, _) in MILESTONES.items():
        state, reason = checks[mid]
        out.append(
            {
                "id": mid,
                "title": title,
                "gives": gives,
                "state": state,
                "reason": reason,
                "reached_at": reached.get(mid),
                "next": mid == next_id,
            }
        )
    can = [MILESTONES[m][2] for m in MILESTONES if checks[m][0] == "met"]
    if not can:
        line = "Vigil is not doing anything with your own data yet."
    elif len(can) == 1:
        line = f"Vigil {can[0]}."
    else:
        line = f"Vigil {', '.join(can[:-1])} and {can[-1]}."
    # Not checked is no lack Vigil can name, so the line skips it.
    lack = next(
        (m for m in MILESTONES if checks[m][0] in ("not_yet", "sample_only")), None
    )
    if lack:
        line += f" It does not yet {MILESTONES[lack][3]}."
    for step in steps or []:
        step["milestone"] = STEP_MILESTONE.get(step["id"])
    return {"milestones": out, "line": line}


def _practice():
    """Practice findings: the sample alerts and the probe. One place, as
    ``step_confidence._title_counts`` reads them."""
    from core.ingestion.sample_alerts import SAMPLE_DATA_SOURCE
    from core.reporting.production_tuning import PROBE
    from core.storage.models import Finding

    return Finding.data_source.in_((SAMPLE_DATA_SOURCE, PROBE))


def _seeing(session: Session) -> Tuple[str, Optional[str]]:
    from core.storage.models import Finding

    triaged = Finding.first_verdict_at.isnot(None)
    if session.scalar(select(exists().where(triaged, ~_practice()))):
        return "met", None
    if session.scalar(select(exists().where(triaged, _practice()))):
        return "sample_only", None
    return "not_yet", None


def _placed() -> Tuple[str, Optional[str]]:
    from core.site import SITE_APPLIED_KEY
    from core.site_example import is_example

    row = get_config_service().read_system_config(SITE_APPLIED_KEY) or {}
    items = row.get("items") if isinstance(row.get("items"), dict) else {}
    if (
        not row.get("revision")
        or not items.get("zones")
        or not items.get("crown_jewels")
    ):
        return "not_yet", None
    return ("sample_only", None) if is_example(row) else ("met", None)


def _checked(session: Session) -> Tuple[str, Optional[str]]:
    from core.storage.models import CappedRecheckBatch

    if not session.scalar(select(exists().where(HistoryImport.status == "done"))):
        return (
            "not_checked",
            "No alert or ticket history imported, so Vigil has no past verdicts to check itself against.",
        )
    if session.scalar(select(exists().where(CappedRecheckBatch.status == "complete"))):
        return "met", None
    return "not_yet", None


# Rows the newest of which Acting reads; a site past this many decisions has
# long since reached it.
_ACTING_ROWS = 500


def _acting(session: Session) -> Tuple[str, Optional[str]]:
    """A person accepted or rejected an action on a case that is not practice."""
    from core.auth.principals import PERSON
    from core.response import approval_service as aps
    from core.response.containment import CEILING_APPROVER
    from core.storage.models import (
        ApprovalAction,
        Case,
        Finding,
        Principal,
        case_findings,
    )

    rows = (
        session.query(ApprovalAction)
        .join(
            Principal, Principal.principal_id == ApprovalAction.approved_by_principal_id
        )
        .filter(
            Principal.kind == PERSON,
            ApprovalAction.status.notin_(
                (aps.ActionStatus.PENDING.value, aps.ActionStatus.NOT_TAKEN.value)
            ),
            ApprovalAction.approved_by.notin_(
                ("system", "agent", aps.SETTLED_BY, CEILING_APPROVER)
            ),
            # a run's direct call (containment._direct_by)
            ~ApprovalAction.approved_by.startswith("run "),
        )
        .order_by(ApprovalAction.approved_at.desc().nullslast())
        .limit(_ACTING_ROWS)
        .all()
    )
    rows = [r for r in rows if aps.disposition_of(r) in (aps.ACCEPTED, aps.REJECTED)]
    if not rows:
        return "not_yet", None
    lookups = aps._case_lookups(rows, session)
    cases = {c for r in rows for c in aps._case_ids_for_action(r, *lookups[:3])}
    if not cases:
        return "not_yet", None
    # A case is practice when it has findings and every one is practice.
    counts = (
        session.query(
            case_findings.c.case_id,
            func.count(),
            func.count().filter(_practice()),
        )
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .filter(case_findings.c.case_id.in_(cases))
        .group_by(case_findings.c.case_id)
    )
    practice = {case_id for case_id, total, fake in counts if total and total == fake}
    # only cases that exist; a row can name one since deleted
    cases = {c for (c,) in session.query(Case.case_id).filter(Case.case_id.in_(cases))}
    if cases - practice:
        return "met", None
    return ("sample_only", None) if cases else ("not_yet", None)


def milestone_checks(
    session: Session, tools_done: Optional[bool]
) -> Dict[str, Tuple[str, Optional[str]]]:
    """Each milestone's (state, reason) from records. ``tools_done`` is
    ``sources_settled``: None on the desktop app, which does not judge sources."""
    if tools_done is None:
        connected = ("not_checked", "The desktop app does not check its sources.")
    else:
        connected = ("met", None) if tools_done else ("not_yet", None)
    return {
        "connected": connected,
        "seeing": _seeing(session),
        "placed": _placed(),
        "checked": _checked(session),
        "acting": _acting(session),
    }


def _reached(raw: Any) -> Dict[str, str]:
    reached = raw.get("reached_at") if isinstance(raw, dict) else None
    return {
        k: v
        for k, v in (reached or {}).items()
        if k in MILESTONES and isinstance(v, str)
    }


def record_milestones(checks: Dict[str, Tuple[str, Optional[str]]]) -> Dict[str, str]:
    """The stored reached dates, adding today's for any milestone met for the
    first time, with one notice per such milestone to each active
    ``platform.write`` holder. A read that finds nothing new writes nothing."""
    from core.auth.principals import holders
    from core.platform.notices import notify, send_notices

    met = {m for m, (state, _) in checks.items() if state == "met"}
    reached = _reached(get_config_service().get_system_config(SETUP_MILESTONES_KEY))
    if met <= reached.keys():
        return reached
    sent: List[int] = []
    with unit_of_work() as session:
        # Re-read under the lock, so two reads cannot both record and notify.
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"), {"key": SETUP_MILESTONES_LOCK}
        )
        row = (
            session.query(SystemConfig)
            .filter_by(key=SETUP_MILESTONES_KEY)
            .one_or_none()
        )
        reached = _reached(row.value if row is not None else None)
        new = [m for m in MILESTONES if m in met and m not in reached]
        if not new:
            return reached
        now = utcnow().isoformat()
        reached.update({m: now for m in new})
        payload = {"reached_at": reached}
        if row is None:
            session.add(
                SystemConfig(
                    key=SETUP_MILESTONES_KEY,
                    value=payload,
                    description="When each Home setup milestone was first met",
                    config_type="setup",
                    updated_by="system",
                )
            )
        else:
            row.value = payload
            row.updated_by = "system"
        people = sorted(holders(session, "platform.write"))
        for m in new:
            title, gives, _, _ = MILESTONES[m]
            for principal_id in people:
                notice = notify(
                    principal_id,
                    "setup_milestone",
                    f"Vigil reached {title}",
                    gives,
                    link="/",
                    metadata={"milestone": m},
                    session=session,
                )
                if notice is not None:
                    sent.append(notice)
    send_notices(sent)  # the row and its notices have committed
    return reached


async def setup_steps(
    session: Session,
    user: User,
    detection_rules: Any,
    readiness: Optional[Dict[str, Any]],
) -> dict:
    """Home's setup list: tools, a notify route, rules on disk, imported history,
    model variety, a custom skill; the Not needed ids; the milestones and line.

    ``readiness`` is ``core.integrations.readiness.evaluate``'s result, or None
    when it could not be read: sources are then not judged, as on the desktop app.
    """
    loaded = load_integrations_config(get_config_service())
    skills_root_set = operator_skills_root() is not None
    try:
        custom_skills = sum(1 for s in load_skills(skill_roots()) if not is_bundled(s))
    except Exception:  # a bad skills folder must not fail the setup read
        logger.warning("Could not count custom skills", exc_info=True)
        custom_skills = 0
    survey_shape = _survey_shape(session, user)
    tools_done = sources_settled(readiness) if readiness is not None else None
    result = build_setup_steps(
        loaded=loaded,
        secrets_set=_secrets_set_map(loaded.get("integrations") or {}),
        sources=detection_rules.list_sources(),
        model_ids=assigned_model_ids(session),
        descriptor_count=len(iter_descriptors()),
        alerts_exist=get_database_data_service().count_findings(),
        demo_enabled=is_demo_mode(),
        skills_root_set=skills_root_set,
        custom_skills=custom_skills,
        # Only a finished import counts; a running or failed one does not.
        history_imported=bool(
            session.scalar(select(exists().where(HistoryImport.status == "done")))
        ),
        tools_done=tools_done,
        survey_shape=survey_shape,
        # Any kept survey counts, an old one too: an upgrade does not reopen the step.
        survey_kept=survey_shape is not None
        and deployment_survey.stored(session) is not None,
        route_out=_route_out(get_config_service().get_system_config(ROUTE_OUT_KEY)),
    )
    not_needed = set(
        _not_needed_ids(get_config_service().get_system_config(SETUP_NOT_NEEDED_KEY))
    )
    result["not_needed"] = [s["id"] for s in result["steps"] if s["id"] in not_needed]
    result["steps"] = [s for s in result["steps"] if s["id"] not in not_needed]
    checks = milestone_checks(session, tools_done)
    try:
        # notices may mail on this thread: keep it off the event loop
        reached = await asyncio.to_thread(record_milestones, checks)
    except Exception:  # a failed record must not fail the setup read
        logger.exception("setup milestones were not recorded")
        reached = _reached(get_config_service().get_system_config(SETUP_MILESTONES_KEY))
    result.update(build_setup_milestones(checks, reached, result["steps"]))
    return result


def set_not_needed(
    ids: List[str], not_needed: bool, user: User, via: Optional[str] = None
) -> List[str]:
    """Mark setup steps Not needed for the install, or bring them back, as
    ``user``; returns the stored ids. Adds or removes only the ids sent, so two
    admins do not undo each other. Raises :class:`NotAStep` for an unknown id."""
    unknown = sorted(set(ids) - set(SETUP_STEP_IDS))
    if unknown:
        raise NotAStep(f"Not a setup step: {', '.join(unknown)}")
    with unit_of_work() as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": SETUP_NOT_NEEDED_LOCK},
        )
        row = (
            session.query(SystemConfig)
            .filter_by(key=SETUP_NOT_NEEDED_KEY)
            .one_or_none()
        )
        raw = row.value if row is not None else None
        old = set(_not_needed_ids(raw))
        new = old | set(ids) if not_needed else old - set(ids)
        kept = [i for i in SETUP_STEP_IDS if i in new]
        if new == old:
            return kept
        payload = {"ids": kept}
        if row is None:
            session.add(
                SystemConfig(
                    key=SETUP_NOT_NEEDED_KEY,
                    value=payload,
                    description="Home setup steps this install does not need",
                    config_type="setup",
                    updated_by=str(user.user_id),
                )
            )
        else:
            row.value = payload
            row.updated_by = str(user.user_id)
        get_config_service(user_id=str(user.user_id))._create_audit_log(
            session,
            config_type="setup",
            config_key=SETUP_NOT_NEEDED_KEY,
            action="update" if row is not None else "create",
            old_value=raw if isinstance(raw, dict) else None,
            new_value=payload,
            change_reason=(
                "setup steps marked not needed"
                if not_needed
                else "setup steps brought back"
            ),
            via=via,
        )
    return kept
