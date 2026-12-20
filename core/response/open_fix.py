"""A drafted fix for a cloud misconfiguration (#6587, epic #6576).

An ``open_fix`` approval row on a resource's ``arn:`` key carries the draft in
``parameters.fix``: the control, the resource type, files (path and new
contents) or a text step, what depends on the resource, and what was not read.
:func:`draft` checks it before the row is filed: no secret shape, and at most
one declared repository for the resource (``core.site.repositories_for``).

Once a person approves it, or the ceiling releases it
(``containment.release_under_ceiling``), :func:`carry_out` opens a pull request
on that repository, branch ``vigil/fix-<action id>`` with one commit per file;
or, with no repository, no files, or a host that is not GitHub, a Jira issue in
the project of the case's ``jira`` link. With no link the text stays on the row
and the case says so. The PR URL or issue key goes in ``execution_result``.
Vigil never merges, and never writes cloud configuration directly.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from core.response.approval_service import (
    OPEN_FIX,
    ApprovalService,
    PendingAction,
    case_ids_for,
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


def draft(target: str, fix: Any, **also: str) -> Dict[str, Any]:
    """``parameters.fix`` for an ``open_fix`` on ``target``, or :class:`FixRefused`.

    The repository is fixed code's choice, never the agent's: the one declared
    repository whose selectors match ``target``. Two or more refuse the draft.
    ``also`` is the row's other text (title, description), checked for secrets
    with the draft since it reaches the PR or ticket too.
    """
    from core import site

    if not isinstance(fix, dict):
        raise FixRefused(
            "open_fix needs fix: {control_id, resource_type, files: [{path, "
            "contents}] or text, depends_on, not_read}"
        )
    found = site.repositories_for(target)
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
        "control_id": _text(fix.get("control_id"), "control_id"),
        "resource_type": _text(fix.get("resource_type"), "resource_type"),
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
    return out


# ---- Carrying it out -----------------------------------------------------


def _title(action: PendingAction, fix: Dict[str, Any]) -> str:
    return f"Fix {fix['control_id']} on {action.target.partition(':')[2]}"


def _body(action: PendingAction, fix: Dict[str, Any], markdown: bool = True) -> str:
    """The PR body or ticket description: the dependents and the not-read lines."""
    h = (lambda t: f"### {t}") if markdown else (lambda t: f"h3. {t}")
    cases = ", ".join(case_ids_for(action)) or "none"
    lines = [
        f"Vigil drafted this fix for control {fix['control_id']} on "
        f"{action.target.partition(':')[2]} ({fix['resource_type']}).",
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
                f"{fix['control_id']}: update {f['path']} ({action.action_id})",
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
    from core.detections import github_rest
    from core.response.ceiling import read_ceiling
    from core.secrets import get_secret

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
    now = site.repositories_for(action.target)
    keys = ("name", "git_url", "github_enterprise", "subdirectory")
    if len(now) != 1 or any(now[0].get(k) != repo.get(k) for k in keys):
        raise RuntimeError(
            f"the declared repository for {action.target} changed since the fix "
            "was drafted: propose it again"
        )
    refused = github_rest.refused(repo)
    if refused:
        return _ticket(action, fix, f"{repo['name']} ({repo['git_url']}): {refused}")
    token = get_secret("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("no GitHub token: set the github integration's token")
    return {
        "repository": repo["name"],
        **_open_pr(action, fix, token),
    }


_SAID = {
    "pr_opened": lambda r: f"opened {r['pr_url']}",
    "in_repo": lambda r: f"already on {r['branch']} of {r['repository']}: no PR opened",
    "ticket_opened": lambda r: f"opened Jira issue {r['issue_key']} ({r['why']})",
    "kept_on_row": lambda r: f"kept on the approval for a person to carry: {r['why']}",
}


def _note(action: PendingAction, result: Dict[str, Any]) -> None:
    """Say on each case what the fix did. Never raises."""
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
