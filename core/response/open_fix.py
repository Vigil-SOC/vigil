"""A drafted fix for a cloud misconfiguration (#6587, epic #6576).

An ``open_fix`` approval row on a cloud resource's Entity Key (a kind some tool
bound to ``failing_controls`` reads: ``arn:``, ``gcp_resource:``,
``azure_resource:``) carries the
draft in ``parameters.fix``: the control, the tool that reported it (``tool``,
its catalogue name; none on a row drafted before #6714 means Security Hub's),
the resource type, files (path and new contents) or a text step, what depends
on the resource, and what was not read. :func:`draft` checks it before the row
is filed: the tool is bound, reads the key's kind and is set up; no secret
shape; and at most one declared repository for the resource
(``core.site.repositories_for``).

Once a person approves it, or the ceiling releases it
(``containment.release_under_ceiling``), :func:`carry_out` opens a pull request
on that repository, branch ``vigil/fix-<action id>`` with one commit per file;
or, with no repository, no files, or a host that is not GitHub, a Jira issue in
the project of the case's ``jira`` link. With no link the text stays on the row
and the case says so. The PR URL or issue key goes in ``execution_result``.
Vigil never merges, and never writes cloud configuration directly.

:func:`confirm` later reads the PR or ticket and the control again, through
the same tool, and records cleared, reopened or rejected in
``parameters.fix_outcome`` and on the case.

A fix for a proven weakness (#7383) names it in the row's top-level
``parameters.weakness`` and is on the weakness's target, a host or an
``agent:`` key: it has no control or tool, so :func:`draft` skips the posture
checks, and :func:`confirm` records ``fixed`` once its PR merges or its ticket
resolves as Fixed or Done, with no control read; the weakness then reads
``fixed`` and is tested again (``core.detections.weakness_retests``).
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from core.response.approval_service import (
    FIX_TOOL_BEFORE,
    OPEN_FIX,
    PRACTICE,
    PRACTICE_WORDS,
    ApprovalService,
    PendingAction,
    case_ids_for,
    practice_action,
)

logger = logging.getLogger(__name__)

MAX_FILES = 20
MAX_FILE_CHARS = 200_000
MAX_TEXT_CHARS = 20_000
MAX_LINES = 50  # depends_on and not_read entries each
TICKET_CHARS = 30_000  # under Jira's 32,767-character description

SECRET_ADVICE = (
    "a draft never holds a secret: name the secret's path in the secret store "
    "(for example its Secrets Manager ARN or Vault path) and let the code read it"
)


class FixRefused(ValueError):
    """Why a draft is not filed; the message goes back to the agent."""


def secret_in(text: str) -> Optional[str]:
    """The kind of the first credential shape in ``text``, or None."""
    from core.telemetry_sanitizer import SECRET_SHAPES

    return next((name for name, p in SECRET_SHAPES.items() if p.search(text)), None)


def _lines(value: Any, field: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(v, str) and v.strip() for v in value
    ):
        raise FixRefused(f"fix.{field} must be a list of non-empty strings")
    if len(value) > MAX_LINES:
        raise FixRefused(f"fix.{field} holds more than {MAX_LINES} entries")
    return [v.strip() for v in value]


def _text(value: Any, field: str, required: bool = True) -> Optional[str]:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise FixRefused(f"fix.{field} must be non-empty text")
    return value.strip()


def _files(value: Any, subdirectory: Optional[str]) -> List[Dict[str, str]]:
    from core.detections.detection_rules_service import deploy_subdirectory_refused

    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_FILES:
        raise FixRefused(f"fix.files must be a list of at most {MAX_FILES} files")
    under = (subdirectory or "").strip("/")
    out: List[Dict[str, str]] = []
    for i, f in enumerate(value):
        if not isinstance(f, dict) or not isinstance(f.get("contents"), str):
            raise FixRefused(f"fix.files[{i}] must be {{path, contents}}")
        path = str(f.get("path") or "").strip().strip("/")
        # The same segment rule as a deploy target's subdirectory: no '..'.
        if not path or deploy_subdirectory_refused({"subdirectory": path}):
            raise FixRefused(
                f"fix.files[{i}].path {f.get('path')!r} is not a path in the "
                "repository: folder and file names of letters, digits, '.', '_' "
                "and '-' separated by '/', with no '..'"
            )
        # A workflow file would run on the branch's push, before anyone merges.
        if path.split("/")[0].lower() == ".github":
            raise FixRefused(f"fix.files[{i}].path {path!r} is under .github/")
        if under and not path.startswith(f"{under}/"):
            raise FixRefused(
                f"fix.files[{i}].path {path!r} is outside the repository's "
                f"declared subdirectory {under!r}"
            )
        if len(f["contents"]) > MAX_FILE_CHARS:
            raise FixRefused(f"fix.files[{i}] is over {MAX_FILE_CHARS} characters")
        if any(o["path"] == path for o in out):
            raise FixRefused(f"fix.files names {path!r} twice")
        out.append({"path": path, "contents": f["contents"]})
    return out


def _reporter(
    target: str, named: Any, control_id: str, loop: Optional[asyncio.AbstractEventLoop]
) -> str:
    """The catalogue name of the bound tool that reports ``control_id`` on
    ``target``: ``named`` (its catalogue name or label, as a fact row shows it),
    or the one tool reading the key's kind. Refused when none is bound and set
    up for that kind (D7)."""
    from core.integrations import entity_facts

    kind, _, value = target.partition(":")
    sources = entity_facts.control_sources()
    reading = [s for s in sources if kind in s.part["kinds"]]
    if not reading:
        raise FixRefused(
            f"no tool bound to failing_controls declares {kind}: keys, so no "
            "control on this resource can be read again once the fix lands"
        )
    if named not in (None, ""):
        said = str(named).strip()
        names = ", ".join(f"{s.tool} ({s.label})" for s in reading)

        def match(among: list) -> list:
            # The catalogue name or the label; a label is free text, not unique.
            return [s for s in among if s.tool == said] or [
                s for s in among if s.label.casefold() == said.casefold()
            ]

        found = match(reading)
        if not found:
            elsewhere = match(sources)
            raise FixRefused(
                f"{elsewhere[0].label} ({elsewhere[0].tool}) does not read {kind}: "
                f"keys; they are read by {names}"
                if elsewhere
                else f"fix.tool {said!r} is not a tool bound to failing_controls; "
                f"{kind}: keys are read by {names}"
            )
        if len(found) > 1:
            raise FixRefused(
                f"more than one tool is labelled {said!r} ({names}): name its "
                "catalogue name in fix.tool"
            )
        src = found[0]
    elif len(reading) > 1:
        names = ", ".join(f"{s.tool} ({s.label})" for s in reading)
        raise FixRefused(
            f"more than one tool reads {kind}: keys ({names}): name the one that "
            "reported the control in fix.tool"
        )
    else:
        src = reading[0]
    # Set up is what the tool says when asked; a failed read still is set up.
    try:
        read = entity_facts.read_controls_blocking(
            src, [value], 10, loop, control=control_id
        )
    except Exception as exc:  # noqa: BLE001 - not answering is not "not set up"
        logger.warning("%s not asked for the draft: %s", src.tool, type(exc).__name__)
        read = {}
    if read is None:
        labels = " and ".join(dict.fromkeys(s.label for s in reading))
        raise FixRefused(
            f"{src.label} is not set up or not switched on, so the control cannot "
            f"be read again once the fix lands. Integrations whose binding "
            f"declares {kind}: keys: {labels}"
        )
    return src.tool


def repository_key(target: str, fix: Dict[str, Any]) -> str:
    """The Entity Key the site's repositories are matched on: a cloud fix's
    target as it is; a weakness's host as ``host:``, its ``agent:`` key as is."""
    from core.reporting.kev_hunts import host_key

    if fix.get("control_id") or target.lower().startswith("agent:"):
        return target
    return host_key(target) or target


def draft(
    target: str,
    fix: Any,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    weakness: Optional[Dict[str, Any]] = None,
    **also: str,
) -> Dict[str, Any]:
    """``parameters.fix`` for an ``open_fix`` on ``target``, or :class:`FixRefused`.

    ``fix.tool`` names the bound tool that reported the control; with one tool
    reading the key's kind it may be left out. The catalogue name is recorded.
    ``loop`` is where an outside server's MCP client lives.
    The repository is fixed code's choice, never the agent's: the one declared
    repository whose selectors match ``target``. Two or more refuse the draft.
    ``also`` is the row's other text (title, description), checked for secrets
    with the draft since it reaches the PR or ticket too.
    ``weakness`` (the stored row a proposal names) makes it a weakness's fix:
    no control, resource type or tool, so no posture tool is asked.
    """
    from core import site

    if not isinstance(fix, dict):
        raise FixRefused(
            "open_fix needs fix: {control_id, tool, resource_type, files: [{path, "
            "contents}] or text, depends_on, not_read}"
        )
    found = site.repositories_for(
        target if weakness is None else repository_key(target, {})
    )
    if len(found) > 1:
        names = " and ".join(
            f"{m['name']} ({m.get('file')}:{m.get('line')})" for m in found
        )
        raise FixRefused(
            f"{target} matches more than one declared repository: {names}. "
            "Narrow their selectors in the site files so one holds it"
        )
    repo = found[0] if found else None
    out: Dict[str, Any] = {
        "control_id": (
            None if weakness else _text(fix.get("control_id"), "control_id")
        ),
        "resource_type": (
            None if weakness else _text(fix.get("resource_type"), "resource_type")
        ),
        "files": _files(fix.get("files"), repo and repo.get("subdirectory")),
        "text": _text(fix.get("text"), "text", required=False),
        "depends_on": _lines(fix.get("depends_on"), "depends_on"),
        "not_read": _lines(fix.get("not_read"), "not_read"),
        "repository": (
            {
                k: repo[k]
                for k in (
                    "name",
                    "git_url",
                    "subdirectory",
                    "github_enterprise",
                    "file",
                    "line",
                    "revision",
                )
                if k in repo
            }
            if repo
            else None
        ),
    }
    if not out["files"] and not out["text"]:
        raise FixRefused("fix needs files (path and new contents) or a text step")
    if out["text"] and len(out["text"]) > MAX_TEXT_CHARS:
        raise FixRefused(f"fix.text is over {MAX_TEXT_CHARS} characters")
    # Every file's new contents, the text step and every line that reaches the
    # PR or ticket, before the row is filed.
    checked = [(f"fix.files {f['path']}", f["contents"]) for f in out["files"]]
    checked += [(f"fix.{k}", str(out[k] or "")) for k in ("text", "control_id")]
    checked += [(f"fix.{k}", "\n".join(out[k])) for k in ("depends_on", "not_read")]
    checked += [(k, v or "") for k, v in also.items()]
    for where, text in checked:
        shape = secret_in(text)
        if shape:
            raise FixRefused(f"{where} holds {shape}; {SECRET_ADVICE}")
    if weakness:
        return out  # no control to read again: a retest tells whether it held
    # Last: it asks the tool, so only once nothing above refuses the draft.
    out["tool"] = _reporter(target, fix.get("tool"), out["control_id"], loop)
    return out


# ---- Carrying it out -----------------------------------------------------


def _weakness_name(action: PendingAction) -> str:
    """The tool's id and title of the weakness a fix answers, or its stored id."""
    from core.detections.weaknesses import get_weakness

    ref = (action.parameters or {}).get("weakness") or ""
    try:
        row = get_weakness(ref)
    except Exception:  # noqa: BLE001 — the stored id still names it
        logger.exception("weakness %s not read for its fix", ref)
        row = None
    if not row:
        return f"weakness {ref}"
    title = f" ({row['title']})" if row.get("title") else ""
    return f"weakness {row['weakness_id']}{title}"


def _subject(action: PendingAction, fix: Dict[str, Any]) -> str:
    """What the fix is for: the control, or the weakness (#7383)."""
    return fix["control_id"] if fix.get("control_id") else _weakness_name(action)


def _on(action: PendingAction, fix: Dict[str, Any]) -> str:
    # A cloud key reads by its value; a weakness's host or agent: key whole.
    return action.target.partition(":")[2] if fix.get("control_id") else action.target


def _title(action: PendingAction, fix: Dict[str, Any]) -> str:
    return f"Fix {_subject(action, fix)} on {_on(action, fix)}"


def _body(action: PendingAction, fix: Dict[str, Any], markdown: bool = True) -> str:
    """The PR body or ticket description: the dependents and the not-read lines."""
    h = (lambda t: f"### {t}") if markdown else (lambda t: f"h3. {t}")
    cases = ", ".join(case_ids_for(action)) or "none"
    drafted = (
        f"Vigil drafted this fix for control {fix['control_id']} on "
        f"{_on(action, fix)} ({fix['resource_type']})."
        if fix.get("control_id")
        else f"Vigil drafted this fix for {_subject(action, fix)}, proven by a "
        f"weakness test on {action.target}. Once it merges, Vigil tests it again."
    )
    lines = [
        drafted,
        "",
        f"Approval {action.action_id}, approved by {action.approved_by}. "
        f"Case: {cases}.",
        "",
        action.description or "",
        "",
        h("What depends on this resource"),
        *(
            [f"- {d}" for d in fix["depends_on"]]
            or ["- Nothing declared or recorded depends on it."]
        ),
        "",
        h("What Vigil did not read"),
        *([f"- {n}" for n in fix["not_read"]] or ["- Nothing was left unread."]),
    ]
    if fix.get("text"):
        lines += ["", h("Remediation step"), fix["text"]]
    lines += [
        "",
        "Merging stays with your change process; closing this without merging "
        "undoes it.",
    ]
    return "\n".join(lines)


def _open_pr(action: PendingAction, fix: Dict[str, Any], token: str) -> Dict[str, Any]:
    """{state, pr_url, branch, commits} of the fix's PR; reuses the branch and PR
    a failed attempt left, so approving again opens no duplicate. Every file
    already on the default branch as drafted: {state: in_repo}, no PR."""
    from urllib.parse import quote

    from core.detections import github_rest

    repo = fix["repository"]
    branch = f"vigil/fix-{action.action_id}"
    http, r, owner = github_rest.connect(repo, token)
    with http:
        standing = [
            p
            for p in github_rest.pulls(http, r, owner, branch)
            if p.get("state") == "open" or p.get("merged_at")
        ]
        if standing:
            url = standing[0]["html_url"]
            return {"state": "pr_opened", "pr_url": url, "branch": branch, "commits": 0}
        base = github_rest.default_branch(http, r)
        # A PR would have no commits: the fix already landed outside Vigil.
        if all(
            github_rest.same(
                http, f"{r}/contents/{quote(f['path'])}", base, f["contents"].encode()
            )[1]
            for f in fix["files"]
        ):
            return {"state": "in_repo", "branch": base}
        github_rest.ensure_branch(http, r, branch, base)
        commits = sum(
            github_rest.commit_file(
                http,
                r,
                f["path"],
                f["contents"].encode(),
                branch,
                f"{fix.get('control_id') or 'weakness fix'}: update {f['path']} "
                f"({action.action_id})",
            )
            for f in fix["files"]
        )
        pr = github_rest.open_pull(
            http, r, branch, base, _title(action, fix), _body(action, fix)
        )
    return {
        "state": "pr_opened",
        "pr_url": pr["html_url"],
        "branch": branch,
        "commits": commits,
    }


def _jira_project(case_ids: List[str]) -> Optional[tuple]:
    """(case id, project key) of the first case with a ``jira`` link."""
    from core.cases.jira_readback import SYSTEM
    from core.storage.models import CaseExternalLink
    from core.storage.unit_of_work import unit_of_work

    if not case_ids:
        return None
    with unit_of_work() as session:
        link = (
            session.query(CaseExternalLink)
            .filter(
                CaseExternalLink.case_id.in_(case_ids),
                CaseExternalLink.system == SYSTEM,
            )
            .order_by(CaseExternalLink.link_id.asc())
            .first()
        )
        if link is None:
            return None
        return link.case_id, link.external_ref.rpartition("-")[0]


def _ticket(action: PendingAction, fix: Dict[str, Any], why: str) -> Dict[str, Any]:
    """A new Jira issue in the case's linked project, or the text kept on the row.

    The new key is never added as the case's ``jira`` link: the read-back would
    close the case when the ticket is resolved.
    """
    from core.integrations._base.config import resolve
    from core.integrations.jira.descriptor import JIRA
    from core.integrations.jira.issues import create_issue

    found = _jira_project(case_ids_for(action))
    if found is None:
        return {
            "state": "kept_on_row",
            "why": f"{why}, and no case of this fix has a Jira link",
        }
    case_id, project = found
    jira = resolve(JIRA)
    if not all(jira.get(k) for k in ("url", "username", "api_token")):
        raise RuntimeError(
            "Jira is not configured: set its url, username and api_token"
        )
    body = _body(action, fix, markdown=False)
    for f in fix["files"]:
        body += f"\n\nh3. {f['path']}\n{{code}}\n{f['contents']}\n{{code}}"
    if len(body) > TICKET_CHARS:
        body = body[:TICKET_CHARS] + "\n... (cut: the full draft is on the approval)"
    key = create_issue(
        jira,
        {
            "project": {"key": project},
            "summary": _title(action, fix),
            "description": body,
            "issuetype": {"name": "Task"},
            "labels": ["security", "ai-soc", "vigil-fix", f"case-{case_id}"],
        },
    )
    return {
        "state": "ticket_opened",
        "issue_key": key,
        "url": f"{jira['url']}/browse/{key}",
        "why": why,
    }


def _deliver(action: PendingAction) -> Dict[str, Any]:
    from core import site
    from core.detections import github_auth, github_rest
    from core.response.ceiling import read_ceiling

    if read_ceiling().stopped:
        raise RuntimeError("Vigil is stopped: approve it again once it resumes")
    fix = (action.parameters or {}).get("fix") or {}
    repo = fix.get("repository")
    if not repo:
        return _ticket(action, fix, "no declared repository holds this resource")
    if not fix.get("files"):
        return _ticket(action, fix, "the draft is a text step, not files")
    # The site may have changed since the draft: the token goes only where the
    # repository is declared now.
    now = site.repositories_for(repository_key(action.target, fix))
    keys = ("name", "git_url", "github_enterprise", "subdirectory")
    if len(now) != 1 or any(now[0].get(k) != repo.get(k) for k in keys):
        raise RuntimeError(
            f"the declared repository for {action.target} changed since the fix "
            "was drafted: propose it again"
        )
    refused = github_rest.refused(repo)
    if refused:
        return _ticket(action, fix, f"{repo['name']} ({repo['git_url']}): {refused}")
    return {
        "repository": repo["name"],
        **_open_pr(action, fix, github_auth.require()),
    }


_SAID = {
    "pr_opened": lambda r: f"opened {r['pr_url']}",
    "in_repo": lambda r: f"already on {r['branch']} of {r['repository']}: no PR opened",
    "ticket_opened": lambda r: f"opened Jira issue {r['issue_key']} ({r['why']})",
    "kept_on_row": lambda r: f"kept on the approval for a person to carry: {r['why']}",
    PRACTICE: lambda r: f"{PRACTICE_WORDS}; Vigil would have {r['would']}",
}


def _note(action: PendingAction, result: Dict[str, Any]) -> None:
    """Say on each case what the fix did. Never raises."""
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    state = result.get("state") or "failed"
    said = (
        _SAID[state](result)
        if state in _SAID
        else f"failed: {str(result.get('error'))[:300]}"
    )
    try:
        for case_id in case_ids_for(action):
            _add_activity(
                case_id,
                f"fix_{state}",
                f"{action.title}: {said}",
                {"action_id": action.action_id, **result},
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
    except Exception:  # noqa: BLE001 — the row records it either way
        logger.exception("fix %s not noted on its case", action.action_id)


def carry_out(action: PendingAction, by: str) -> PendingAction:
    """Open the approved fix's PR or ticket once and record it on the row.
    Anything but an approved ``open_fix`` is returned as it is. Blocking."""
    if action.action_type != OPEN_FIX:
        return action
    service = ApprovalService()
    claimed = service.claim_run(action.action_id, by)
    if claimed is None:
        return action
    if practice_action(claimed):
        # Practice data is never acted on (#7216): nothing is opened.
        fix = (claimed.parameters or {}).get("fix") or {}
        repo = (fix.get("repository") or {}).get("name")
        would = (
            f"opened a pull request on {repo}"
            if repo and fix.get("files")
            else "opened a ticket"
        )
        result = {"run_by": by, "would": would, "outcome": PRACTICE_WORDS}
        done = service.mark_practice(action.action_id, result)
        _note(claimed, {**result, "state": PRACTICE})
        return done or claimed
    try:
        result = _deliver(claimed)
    except Exception as exc:  # noqa: BLE001 — a person may approve it again
        logger.exception("fix %s not opened", action.action_id)
        result = {"state": "failed", "error": (str(exc) or type(exc).__name__)[:500]}
        done = service.mark_failed(action.action_id, result["error"], result)
    else:
        done = service.mark_executed(action.action_id, result)
    _note(claimed, result)
    return done or claimed


def on_decided(action: PendingAction, who: str) -> PendingAction:
    """A person's approval carries the fix out; a rejection needs nothing more."""
    if action.action_type != OPEN_FIX or action.status != "approved":
        return action
    return carry_out(action, who)


# ---- Confirming it (#6589) -----------------------------------------------
#
# The daemon calls :func:`confirm` hourly. Each executed fix with a PR or ticket
# and no final outcome is read: the PR's merge or close, or the ticket's
# resolution, then the one control on the resource through the tool that
# reported it (``fix.tool``; Security Hub's on an older row). The result
# goes in ``parameters.fix_outcome`` and, when it changes, on each case:
#   rejected  closed unmerged, or resolved other than Fixed/Done; final.
#   cleared   the control no longer fails; read until REOPEN_DAYS after merge.
#   reopened  the control fails again after it cleared; final.
# A merged fix whose control still fails at REOPEN_DAYS stops being read with
# ``last_read: failing``. A read that fails leaves the row pending with why.

REOPEN_DAYS = 14
DELIVERED = ("pr_opened", "in_repo", "ticket_opened")
FIXED_RESOLUTIONS = ("fixed", "done")
NO_COMMENT = "closed without merging, and no comment says why"


def _when(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        # Jira's 2026-12-20T10:00:00.000+0000
        at = datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%S.%f%z")
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def _to_confirm() -> List[str]:
    """Ids of delivered fixes with no final outcome, oldest first. In SQL: the
    list tool's 500-row cap would hide the oldest."""
    from sqlalchemy import func, select

    from core.storage.models import ApprovalAction as Row
    from core.storage.unit_of_work import unit_of_work

    final = func.coalesce(Row.parameters["fix_outcome"]["final"].astext, "false")
    with unit_of_work() as session:
        return list(
            session.execute(
                select(Row.action_id)
                .where(
                    Row.action_type == OPEN_FIX,
                    Row.status == "executed",
                    Row.execution_result["state"].astext.in_(DELIVERED),
                    final != "true",
                )
                .order_by(Row.executed_at.asc())
            ).scalars()
        )


def _pr_state(action: PendingAction) -> Dict[str, Any]:
    """{merged_at} or {outcome: rejected, reason} or {pending: why} of the PR."""
    from core import site
    from core.detections import github_auth, github_rest

    fix = (action.parameters or {}).get("fix") or {}
    result = action.execution_result or {}
    repo = fix.get("repository") or {}
    # As in _deliver: the token goes only where the repository is declared now.
    now = site.repositories_for(repository_key(action.target, fix))
    keys = ("name", "git_url", "github_enterprise", "subdirectory")
    if len(now) != 1 or any(now[0].get(k) != repo.get(k) for k in keys):
        return {
            "pending": f"the site no longer declares {repo.get('name')} for "
            f"{action.target}: the PR is not read"
        }
    refused = github_rest.refused(repo)
    if refused:
        return {"pending": f"{repo.get('name')}: {refused}"}
    try:
        token = github_auth.require()
    except github_auth.GitHubAuthError as exc:
        return {"pending": str(exc)}
    http, r, owner = github_rest.connect(repo, token)
    with http:
        prs = github_rest.pulls(http, r, owner, result.get("branch") or "")
        pr = next((p for p in prs if p.get("html_url") == result.get("pr_url")), None)
        if pr is None:
            return {"pending": f"{result.get('pr_url')} was not found"}
        if pr.get("merged_at"):
            return {"merged_at": pr["merged_at"]}
        if pr.get("state") == "open":
            return {"pending": "the PR is open"}
        # The PR's last comment says why; GitHub pages oldest first.
        issue = github_rest.ok(http.get(f"{r}/issues/{pr['number']}")).json()
        count = int(issue.get("comments") or 0)
        last = (
            github_rest.ok(
                http.get(
                    f"{r}/issues/{pr['number']}/comments",
                    params={"per_page": 1, "page": count},
                )
            ).json()
            if count
            else []
        )
        body = str((last[-1] if last else {}).get("body") or "").strip()
        return {"outcome": "rejected", "reason": body[:1000] or NO_COMMENT}


def _ticket_state(action: PendingAction) -> Dict[str, Any]:
    """{merged_at} or {outcome: rejected, reason} or {pending: why} of the ticket."""
    import httpx

    from core.integrations._base.config import resolve
    from core.integrations.jira.descriptor import JIRA

    jira = resolve(JIRA)
    url, username, token = jira.get("url"), jira.get("username"), jira.get("api_token")
    if not all([url, username, token]):
        return {"pending": "Jira is not configured: the ticket is not read"}
    key = (action.execution_result or {}).get("issue_key")
    response = httpx.get(
        f"{url}/rest/api/2/issue/{key}",
        params={"fields": "resolution,resolutiondate,comment"},
        auth=(str(username), str(token)),
        timeout=10,
        follow_redirects=True,
    )
    response.raise_for_status()
    fields = response.json().get("fields") or {}
    resolution = str((fields.get("resolution") or {}).get("name") or "")
    if not resolution:
        return {"pending": f"{key} is not resolved"}
    if resolution.casefold() in FIXED_RESOLUTIONS:
        return {"merged_at": fields.get("resolutiondate") or _iso_now()}
    return {"outcome": "rejected", "reason": resolution}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _source(fix: Dict[str, Any]) -> Any:
    """The bound controls source of the fix's tool, or None when unbound."""
    from core.integrations.entity_facts import control_sources

    tool = fix.get("tool") or FIX_TOOL_BEFORE
    return next((s for s in control_sources() if s.tool == tool), None)


def _control_fails(
    action: PendingAction, loop: Optional[asyncio.AbstractEventLoop] = None
) -> Any:
    """True or False for the fix's one control on the resource, read through the
    tool that reported it, or a NotRead: silence is never a fix (D5)."""
    from core.integrations import entity_facts
    from core.integrations.kev_rows import NotRead

    fix = (action.parameters or {}).get("fix") or {}
    tool = fix.get("tool") or FIX_TOOL_BEFORE
    kind, _, value = action.target.partition(":")
    try:
        src = _source(fix)
        if src is None:
            return NotRead(f"{tool} is no longer bound to failing_controls")
        if kind not in src.part["kinds"]:
            return NotRead(f"{src.label} no longer reads {kind}: keys")
        reads = entity_facts.read_controls_blocking(
            src, [value], 10, loop, control=fix["control_id"]
        )
    except Exception as exc:  # noqa: BLE001 - read again next tick
        logger.warning("%s failing controls not read: %s", tool, type(exc).__name__)
        return NotRead(f"{tool} could not be read: {type(exc).__name__}")
    if reads is None:
        return NotRead(entity_facts.controls_words(src.label)["off"])
    read = reads.get(value) or NotRead("not read")
    if not isinstance(read, entity_facts.ControlsRead):
        return read
    # Read for the one control: any row back means it still fails.
    return bool(read.rows or read.more or read.paged)


def _read(
    action: PendingAction,
    was: Dict[str, Any],
    loop: Optional[asyncio.AbstractEventLoop] = None,
) -> Dict[str, Any]:
    """The row's next ``fix_outcome`` from one read of the PR or ticket and control."""
    from core.integrations.kev_rows import NotRead

    now = _iso_now()
    out = {k: v for k, v in was.items() if k != "pending"}
    out["read_at"] = now
    state = (action.execution_result or {}).get("state")
    if not out.get("merged_at"):
        try:
            if state == "in_repo":
                delivered: Dict[str, Any] = {"merged_at": action.executed_at}
            elif state == "pr_opened":
                delivered = _pr_state(action)
            else:
                delivered = _ticket_state(action)
        except Exception as exc:  # noqa: BLE001 — read again next tick
            what = "PR" if state == "pr_opened" else "ticket"
            why = (str(exc) or type(exc).__name__)[:300]
            delivered = {"pending": f"the {what} could not be read: {why}"}
        if "pending" in delivered:
            return {**out, "pending": delivered["pending"]}
        if delivered.get("outcome") == "rejected":
            return {**out, **delivered, "at": now, "final": True}
        out["merged_at"] = delivered["merged_at"]
    if not ((action.parameters or {}).get("fix") or {}).get("control_id"):
        # A weakness's fix (#7383): merged or resolved is fixed; the retest,
        # not a posture read, tells whether it held.
        how = "resolved" if state == "ticket_opened" else "merged"
        return {
            **out,
            "outcome": "fixed",
            "reason": f"the fix {how}",
            "at": now,
            "final": True,
        }
    fails = _control_fails(action, loop)
    if isinstance(fails, NotRead):
        return {**out, "pending": fails.reason}
    out["last_read"] = "failing" if fails else "passing"
    if not fails and out.get("outcome") != "cleared":
        out.update(outcome="cleared", reason="the control no longer fails", at=now)
    elif fails and out.get("outcome") == "cleared":
        out.update(
            outcome="reopened",
            reason="the control fails again after it cleared",
            at=now,
            final=True,
        )
    merged = _when(out["merged_at"])
    if merged and _when(now) >= merged + timedelta(days=REOPEN_DAYS):
        out["final"] = True  # cleared stays cleared; failing is left as last read
    return out


def _record(action_id: str, was: Dict[str, Any], new: Dict[str, Any]) -> bool:
    """Write ``new`` if the row still holds ``was``; another replica that read it
    in the meantime wins. True when written."""
    from core.storage.models import ApprovalAction as Row
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        row = (
            session.query(Row)
            .filter(Row.action_id == action_id)
            .with_for_update(skip_locked=True)
            .one_or_none()
        )
        if row is None or row.status != "executed":
            return False
        params = dict(row.parameters or {})
        if (params.get("fix_outcome") or {}) != was:
            return False
        params["fix_outcome"] = new
        row.parameters = params
    return True


_OUTCOME_SAID = {
    "cleared": "cleared: {tool} no longer reports {control} failing",
    "reopened": "reopened: {control} fails again after it cleared",
    "rejected": "rejected: {reason}",
    "fixed": "fixed: {reason}; Vigil tests the weakness again",
}


def _confirm_one(
    action_id: str, loop: Optional[asyncio.AbstractEventLoop] = None
) -> Optional[str]:
    """Read one fix and record it; its new outcome when that changed."""
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    action = ApprovalService().get_action(action_id)
    if action is None:
        return None
    was = dict((action.parameters or {}).get("fix_outcome") or {})
    new = _read(action, was, loop)
    if not _record(action_id, was, new) or new.get("outcome") == was.get("outcome"):
        return None
    outcome = new["outcome"]
    fix = (action.parameters or {}).get("fix") or {}
    result = action.execution_result or {}
    src = _source(fix) if outcome == "cleared" else None
    said = _OUTCOME_SAID[outcome].format(
        control=fix.get("control_id"),
        reason=new.get("reason"),
        tool=src.label if src else fix.get("tool") or FIX_TOOL_BEFORE,
    )
    where = result.get("pr_url") or result.get("issue_key") or result.get("branch")
    for case_id in case_ids_for(action):
        try:
            _add_activity(
                case_id,
                f"fix_{outcome}",
                f"{action.title} ({where}): {said}",
                {"action_id": action_id, "control_id": fix.get("control_id"), **new},
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
        except Exception:  # noqa: BLE001 — the row records it either way
            logger.exception("fix %s outcome not noted on case %s", action_id, case_id)
    weakness = (action.parameters or {}).get("weakness")
    if outcome == "fixed" and weakness:
        from core.detections.weakness_retests import mark_fixed

        mark_fixed(weakness, action_id, where)
    return outcome


def confirm(loop: Optional[asyncio.AbstractEventLoop] = None) -> int:
    """Read every delivered fix with no final outcome once; how many changed
    outcome. A failed read waits for the next tick. Blocking: ``loop`` is the
    caller's, where an outside server's MCP client lives."""
    from core.auth.permissions import builtin_reader

    changed = 0
    # Vigil's own unattended work: it notes on restricted cases too.
    with builtin_reader():
        for action_id in _to_confirm():
            try:
                changed += bool(_confirm_one(action_id, loop))
            except (
                Exception
            ) as exc:  # noqa: BLE001 — one fix's failure is not the tick's
                logger.warning(
                    "fix %s not confirmed; read next tick: %s", action_id, exc
                )
    return changed
