"""The GitHub REST calls Vigil opens pull requests with (#4068, #6587).

Shared by a rule's deploy PR (``core/detections/inventory/rollout.py``) and a
drafted cloud fix (``core/response/open_fix.py``). Plumbing only: each caller
keeps its own branch names, bodies and bookkeeping. :func:`connect` runs the
host and subdirectory guard before any request, so the token never leaves for
a host that is not github.com or marked GitHub Enterprise.
"""

from __future__ import annotations

import base64
from typing import Any, Mapping, Optional, Tuple
from urllib.parse import quote, urlsplit

import httpx

TIMEOUT = 20.0


def api_of(git_url: str) -> Tuple[str, str]:
    """(REST API base, "owner/repo") of a github.com or GitHub Enterprise Server URL."""
    from core.detections.detection_rules_service import _repo_key

    host, _, repo = _repo_key(git_url).partition("/")
    if host == "github.com":
        return "https://api.github.com", repo
    parts = urlsplit(git_url.strip())
    # An http(s) URL keeps its scheme and port; ssh and scp forms reach https.
    if parts.scheme in ("http", "https"):
        origin = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"
    else:
        origin = f"https://{host}"
    return f"{origin}/api/v3", repo


def ok(resp: Any) -> Any:
    if resp.is_error:
        if resp.status_code == 401:
            # A rejected installation token is minted again by the next caller;
            # this request is not replayed.
            from core.detections import github_auth

            github_auth.invalidate()
        try:
            why = resp.json().get("message")
        except ValueError:
            why = resp.text[:200]
        if why == "Resource not accessible by integration":
            why += (
                " (the GitHub App lacks a permission or is not installed on this "
                "repository: see docs/github-app.md)"
            )
        raise RuntimeError(
            f"{resp.request.method} {resp.request.url.path}: {resp.status_code} {why}"
        )
    return resp


def refused(target: Mapping[str, Any]) -> str:
    """Why the token may not go to ``target``'s host or path; '' when it may."""
    from core.detections.detection_rules_service import (
        deploy_host_refused,
        deploy_subdirectory_refused,
    )

    return deploy_host_refused(dict(target)) or deploy_subdirectory_refused(
        dict(target)
    )


def client(api: str, token: str) -> httpx.Client:
    return httpx.Client(
        base_url=api,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        timeout=TIMEOUT,
        follow_redirects=True,
    )


def connect(target: Mapping[str, Any], token: str) -> Tuple[httpx.Client, str, str]:
    """(client, "/repos/<owner>/<repo>", owner) for ``target``, after the guard.

    Last guard before the token leaves: whoever calls this, an unmarked
    non-github.com host, or a subdirectory that climbs out of the repo, gets no
    request at all.
    """
    why = refused(target)
    if why:
        raise RuntimeError(f"{target.get('git_url')}: {why}")
    api, repo = api_of(str(target.get("git_url") or ""))
    return client(api, token), f"/repos/{repo}", repo.partition("/")[0]


def default_branch(http: Any, r: str) -> str:
    return ok(http.get(r)).json()["default_branch"]


def ensure_branch(http: Any, r: str, branch: str, base: str) -> None:
    """Make ``branch`` from ``base`` unless it is already there."""
    ref = http.get(f"{r}/git/ref/heads/{quote(branch)}")
    if ref.status_code == 404:
        sha = ok(http.get(f"{r}/git/ref/heads/{quote(base)}")).json()["object"]
        made = http.post(
            f"{r}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha["sha"]}
        )
        # 422: another click or sweep made the branch first; carry on with it.
        if made.status_code != 422:
            ok(made)
    else:
        ok(ref)


def same(http: Any, url: str, ref: str, data: bytes) -> Tuple[Optional[str], bool]:
    """(blob sha or None, whether it is ``data``) of the file at ``url`` on ``ref``."""
    have = http.get(url, params={"ref": ref})
    meta = ok(have).json() if have.status_code != 404 else {}
    if not isinstance(meta, dict) or not meta.get("sha"):
        return None, False
    return meta["sha"], base64.b64decode(meta.get("content") or "") == data


def commit_file(
    http: Any, r: str, path: str, data: bytes, branch: str, message: str
) -> bool:
    """Commit ``data`` at ``path`` on ``branch``, one commit; False when it is
    already there byte for byte, so a retry adds no empty commit."""
    url = f"{r}/contents/{quote(path)}"
    sha, already = same(http, url, branch, data)
    if already:
        return False
    put: dict = {
        "message": message,
        "content": base64.b64encode(data).decode(),
        "branch": branch,
    }
    if sha:
        put["sha"] = sha  # the file is there: update it in place
    ok(http.put(url, json=put))
    return True


def pulls(http: Any, r: str, owner: str, branch: str, state: str = "all") -> list:
    return ok(
        http.get(f"{r}/pulls", params={"head": f"{owner}:{branch}", "state": state})
    ).json()


def open_pull(http: Any, r: str, branch: str, base: str, title: str, body: str) -> dict:
    return ok(
        http.post(
            f"{r}/pulls",
            json={"title": title, "head": branch, "base": base, "body": body},
        )
    ).json()
