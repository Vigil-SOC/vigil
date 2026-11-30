#!/usr/bin/env python3
"""Rewrite release-please release notes to credit factory PR requesters and epics.

Runs after googleapis/release-please-action (changelog-type: github) so factory
PR bullets read:

    * <title> — requested by @<requester> (epic #<epic>) in <pr-url>

instead of attributing every factory PR to the automation account. Human PRs
without factory labels or Requested-by trailers stay untouched (`by @<author>`).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

DEFAULT_FACTORY_BOTS = frozenset({"vigil-factory[bot]"})
TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$")
NOREPLY_EMAIL_RE = re.compile(
    r"<(?:\d+\+)?([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)@users\.noreply\.github\.com>",
    re.IGNORECASE,
)
REQUESTED_BY_RE = re.compile(r"(?im)^\s*Requested-by:\s*(.+?)\s*$")
EPIC_TRAILER_RE = re.compile(r"(?im)^\s*Epic:\s*#?(\d+)\b")
PART_OF_EPIC_INLINE_RE = re.compile(r"(?i)\bpart of epic\s+#(\d+)\b")
PART_OF_ISSUE_RE = re.compile(r"(?im)^\s*Part of\s+#(\d+)\b")
LINKED_ISSUE_RE = re.compile(
    r"(?im)(?:^|[\s(])(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+#(\d+)\b"
)
TITLE_ISSUE_RE = re.compile(r"\(#(\d+)\)")

BULLET_RE = re.compile(
    r"^(?P<prefix>\*\s+.+?)\s+by\s+@(?P<author>[A-Za-z0-9_.\-/]+(?:\[bot\])?)"
    r"\s+in\s+(?P<url>https://github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)/pull/(?P<pr>\d+))\s*$"
)
ALREADY_ATTRIBUTED_RE = re.compile(r"\s+—\s+requested\s+by\s+@")
VERSION_HEADING_RE = re.compile(
    r"^##\s+\[?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\]?(?:\([^)]*\))?\s+\("
)
RELEASE_TITLE_RE = re.compile(
    r"\brelease\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b", re.IGNORECASE
)


@dataclass(frozen=True)
class PrAttribution:
    pr_number: int
    requester: str
    epic: Optional[int] = None


def normalize_login(login: str) -> str:
    cleaned = login.strip().lstrip("@")
    if cleaned.lower().startswith("app/"):
        cleaned = f"{cleaned[4:]}[bot]"
    return cleaned


def is_bot_login(login: str) -> bool:
    return normalize_login(login).lower().endswith("[bot]")


def parse_requested_by(text: str) -> Optional[str]:
    if not text:
        return None
    for match in REQUESTED_BY_RE.finditer(text):
        value = match.group(1).strip()
        if not value:
            continue
        noreply = NOREPLY_EMAIL_RE.search(value)
        if noreply:
            candidate = normalize_login(noreply.group(1))
            if LOGIN_RE.match(candidate):
                return candidate
        token = value.split("<", 1)[0].strip()
        first = token.split()[0] if token.split() else ""
        candidate = normalize_login(first.rstrip(",.;:"))
        if candidate and LOGIN_RE.match(candidate):
            return candidate
    return None


def parse_epic_trailer(text: str) -> Optional[int]:
    if not text:
        return None
    match = EPIC_TRAILER_RE.search(text)
    return int(match.group(1)) if match else None


def parse_part_of_issue(text: str) -> Optional[int]:
    if not text:
        return None
    match = PART_OF_ISSUE_RE.search(text)
    if match:
        return int(match.group(1))
    inline = PART_OF_EPIC_INLINE_RE.search(text)
    return int(inline.group(1)) if inline else None


def parse_linked_issue(pr_body: str, pr_title: str = "") -> Optional[int]:
    if pr_body:
        match = LINKED_ISSUE_RE.search(pr_body)
        if match:
            return int(match.group(1))
        part_of = PART_OF_ISSUE_RE.search(pr_body)
        if part_of:
            return int(part_of.group(1))
    if pr_title:
        title_match = TITLE_ISSUE_RE.search(pr_title)
        if title_match:
            return int(title_match.group(1))
    return None


def has_factory_label(labels: list[dict[str, Any]]) -> bool:
    for label in labels:
        name = str(label.get("name", "")).strip().lower()
        if name == "factory" or name.startswith("factory:"):
            return True
    return False


def is_trusted_issue_author(
    issue: dict[str, Any], factory_bots: frozenset[str]
) -> bool:
    assoc = str(issue.get("author_association", "")).upper()
    if assoc in TRUSTED_ASSOCIATIONS:
        return True
    user = issue.get("user") or {}
    login = normalize_login(str(user.get("login", ""))).lower()
    if login in {b.lower() for b in factory_bots}:
        return True
    if has_factory_label(issue.get("labels") or []):
        return True
    return False


def format_attributed_bullet(prefix: str, attr: PrAttribution, url: str) -> str:
    if attr.epic is not None:
        return f"{prefix} — requested by @{attr.requester} (epic #{attr.epic}) in {url}"
    return f"{prefix} — requested by @{attr.requester} in {url}"


def find_pr_numbers(markdown: str, repo: str) -> list[int]:
    target_repo = repo.lower()
    seen: set[int] = set()
    ordered: list[int] = []
    for line in markdown.splitlines():
        stripped = line.rstrip("\r\n")
        if ALREADY_ATTRIBUTED_RE.search(stripped):
            continue
        match = BULLET_RE.match(stripped)
        if (
            match
            and f"{match.group('owner')}/{match.group('repo')}".lower() == target_repo
        ):
            pr_num = int(match.group("pr"))
            if pr_num not in seen:
                seen.add(pr_num)
                ordered.append(pr_num)
    return ordered


def rewrite_release_notes(
    markdown: str,
    repo: str,
    resolve: Callable[[int], Optional[PrAttribution]],
) -> tuple[str, int]:
    target_repo = repo.lower()
    rewritten = 0
    out_lines: list[str] = []
    for line in markdown.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        ending = line[len(stripped) :]
        if ALREADY_ATTRIBUTED_RE.search(stripped):
            out_lines.append(line)
            continue
        match = BULLET_RE.match(stripped)
        if (
            match
            and f"{match.group('owner')}/{match.group('repo')}".lower() == target_repo
        ):
            pr_num = int(match.group("pr"))
            attr = resolve(pr_num)
            if attr is not None:
                new_line = format_attributed_bullet(
                    match.group("prefix"), attr, match.group("url")
                )
                if new_line != stripped:
                    rewritten += 1
                out_lines.append(new_line + ending)
                continue
        out_lines.append(line)
    return "".join(out_lines), rewritten


def extract_release_version(pr_title: str, pr_body: str) -> Optional[str]:
    for line in (pr_body or "").splitlines():
        match = VERSION_HEADING_RE.match(line.strip())
        if match:
            return match.group(1)
    title_match = RELEASE_TITLE_RE.search(pr_title or "")
    if title_match:
        return title_match.group(1)
    return None


def rewrite_changelog_section(
    changelog: str,
    version: str,
    repo: str,
    resolve: Callable[[int], Optional[PrAttribution]],
) -> tuple[str, int]:
    lines = changelog.splitlines(keepends=True)
    start_idx: Optional[int] = None
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        match = VERSION_HEADING_RE.match(line.strip())
        if not match:
            continue
        if start_idx is None:
            if match.group(1) == version:
                start_idx = idx
        else:
            end_idx = idx
            break
    if start_idx is None:
        return changelog, 0
    section = "".join(lines[start_idx:end_idx])
    updated_section, count = rewrite_release_notes(section, repo, resolve)
    if count == 0:
        return changelog, 0
    updated = "".join(lines[:start_idx]) + updated_section + "".join(lines[end_idx:])
    return updated, count


class GitHubClient:
    def __init__(self, token: str, api_base: str = "https://api.github.com") -> None:
        base = api_base.rstrip("/")
        if not base.startswith("https://"):
            raise ValueError(f"api_base must use https://, got {api_base!r}")
        self.token = token
        self.api_base = base

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> Any:
        url = f"{self.api_base}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "vigil-release-notes-attribution",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"GitHub API {method} {path} failed with HTTP {exc.code}: {body[:300]}"
            ) from exc

    def get_pr(self, repo: str, pr_number: int) -> dict[str, Any]:
        return self.request("GET", f"repos/{repo}/pulls/{pr_number}")

    def get_issue(self, repo: str, issue_number: int) -> dict[str, Any]:
        return self.request("GET", f"repos/{repo}/issues/{issue_number}")

    def get_commit(self, repo: str, sha: str) -> dict[str, Any]:
        return self.request("GET", f"repos/{repo}/commits/{sha}")

    def list_open_release_prs(self, repo: str, base_branch: str) -> list[dict[str, Any]]:
        query = urllib.parse.urlencode(
            {"state": "open", "base": base_branch, "per_page": 30}
        )
        prs = self.request("GET", f"repos/{repo}/pulls?{query}")
        return [
            pr
            for pr in prs
            if any(
                str(lbl.get("name", "")).lower() == "autorelease: pending"
                for lbl in (pr.get("labels") or [])
            )
        ]

    def update_pr_body(self, repo: str, pr_number: int, body: str) -> None:
        self.request("PATCH", f"repos/{repo}/pulls/{pr_number}", {"body": body})

    def get_file(self, repo: str, path: str, ref: str) -> Optional[tuple[str, str]]:
        query = urllib.parse.urlencode({"ref": ref})
        try:
            data = self.request("GET", f"repos/{repo}/contents/{path}?{query}")
        except RuntimeError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise
        content = base64.b64decode(data["content"]).decode("utf-8")
        return content, str(data["sha"])

    def update_file(
        self,
        repo: str,
        path: str,
        branch: str,
        content: str,
        sha: str,
        message: str,
    ) -> None:
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        self.request(
            "PUT",
            f"repos/{repo}/contents/{path}",
            {
                "message": message,
                "content": encoded,
                "sha": sha,
                "branch": branch,
            },
        )


class AttributionResolver:
    def __init__(
        self,
        client: GitHubClient,
        repo: str,
        factory_bots: frozenset[str] = DEFAULT_FACTORY_BOTS,
        max_workers: int = 6,
    ) -> None:
        self.client = client
        self.repo = repo
        self.factory_bots = frozenset(normalize_login(b).lower() for b in factory_bots)
        self.max_workers = max(1, max_workers)
        self._pr_cache: dict[int, Optional[dict[str, Any]]] = {}
        self._issue_cache: dict[int, Optional[dict[str, Any]]] = {}
        self._commit_msg_cache: dict[str, str] = {}
        self._result_cache: dict[int, Optional[PrAttribution]] = {}

    def _safe_get_pr(self, pr_number: int) -> Optional[dict[str, Any]]:
        try:
            return self.client.get_pr(self.repo, pr_number)
        except RuntimeError:
            return None

    def _safe_get_issue(self, issue_number: int) -> Optional[dict[str, Any]]:
        try:
            return self.client.get_issue(self.repo, issue_number)
        except RuntimeError:
            return None

    def _safe_get_commit_message(self, sha: str) -> str:
        try:
            commit = self.client.get_commit(self.repo, sha)
            return str((commit.get("commit") or {}).get("message") or "")
        except RuntimeError:
            return ""

    def _fetch_pr(self, pr_number: int) -> Optional[dict[str, Any]]:
        if pr_number not in self._pr_cache:
            self._pr_cache[pr_number] = self._safe_get_pr(pr_number)
        return self._pr_cache[pr_number]

    def _fetch_issue(self, issue_number: int) -> Optional[dict[str, Any]]:
        if issue_number not in self._issue_cache:
            self._issue_cache[issue_number] = self._safe_get_issue(issue_number)
        return self._issue_cache[issue_number]

    def _fetch_commit_message(self, sha: str) -> str:
        if sha not in self._commit_msg_cache:
            self._commit_msg_cache[sha] = self._safe_get_commit_message(sha)
        return self._commit_msg_cache[sha]

    def _is_factory_bot(self, login: str) -> bool:
        return normalize_login(login).lower() in self.factory_bots

    def _is_factory_pr_record(
        self, pr: dict[str, Any], has_body_trailer: bool
    ) -> bool:
        author = normalize_login(str((pr.get("user") or {}).get("login") or ""))
        return (
            has_body_trailer
            or has_factory_label(pr.get("labels") or [])
            or self._is_factory_bot(author)
        )

    def prefetch(self, pr_numbers: Iterable[int]) -> None:
        pending_prs = [n for n in dict.fromkeys(pr_numbers) if n not in self._pr_cache]
        if not pending_prs:
            return

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers
        ) as pool:
            for pr_num, data in zip(
                pending_prs, pool.map(self._safe_get_pr, pending_prs)
            ):
                self._pr_cache[pr_num] = data

            commit_shas: list[str] = []
            issue_nums: list[int] = []
            for pr_num in pending_prs:
                pr = self._pr_cache.get(pr_num)
                if not pr:
                    continue
                body = str(pr.get("body") or "")
                title = str(pr.get("title") or "")
                req = parse_requested_by(body)
                epic = parse_epic_trailer(body)
                if not self._is_factory_pr_record(pr, req is not None):
                    continue
                if req is None or epic is None:
                    sha = str(pr.get("merge_commit_sha") or "")
                    if sha and sha not in self._commit_msg_cache:
                        commit_shas.append(sha)
                    linked = parse_linked_issue(body, title)
                    if linked is not None and linked not in self._issue_cache:
                        issue_nums.append(linked)
                    inline_epic = PART_OF_EPIC_INLINE_RE.search(body)
                    if inline_epic:
                        epic_num = int(inline_epic.group(1))
                        if epic_num not in self._issue_cache:
                            issue_nums.append(epic_num)

            unique_shas = list(dict.fromkeys(commit_shas))
            if unique_shas:
                for sha, msg in zip(
                    unique_shas, pool.map(self._safe_get_commit_message, unique_shas)
                ):
                    self._commit_msg_cache[sha] = msg

            unique_issues = list(dict.fromkeys(issue_nums))
            if unique_issues:
                for issue_num, data in zip(
                    unique_issues, pool.map(self._safe_get_issue, unique_issues)
                ):
                    self._issue_cache[issue_num] = data

            epic_nums: list[int] = []
            for issue_num in unique_issues:
                issue = self._issue_cache.get(issue_num)
                if not issue:
                    continue
                parent = parse_part_of_issue(str(issue.get("body") or ""))
                if parent is not None and parent not in self._issue_cache:
                    epic_nums.append(parent)

            unique_epics = list(dict.fromkeys(epic_nums))
            if unique_epics:
                for epic_num, data in zip(
                    unique_epics, pool.map(self._safe_get_issue, unique_epics)
                ):
                    self._issue_cache[epic_num] = data

    def _requester_from_issue(self, issue: dict[str, Any]) -> Optional[str]:
        body = str(issue.get("body") or "")
        if is_trusted_issue_author(issue, self.factory_bots):
            stamped = parse_requested_by(body)
            if stamped and not self._is_factory_bot(stamped):
                return stamped
        author = normalize_login(str((issue.get("user") or {}).get("login") or ""))
        if author and not self._is_factory_bot(author):
            return author
        return None

    def resolve(self, pr_number: int) -> Optional[PrAttribution]:
        if pr_number in self._result_cache:
            return self._result_cache[pr_number]
        attr = self._resolve_uncached(pr_number)
        self._result_cache[pr_number] = attr
        return attr

    def _resolve_uncached(self, pr_number: int) -> Optional[PrAttribution]:
        pr = self._fetch_pr(pr_number)
        if not pr:
            return None

        pr_body = str(pr.get("body") or "")
        pr_title = str(pr.get("title") or "")

        requester = parse_requested_by(pr_body)
        epic = parse_epic_trailer(pr_body)
        is_factory = self._is_factory_pr_record(pr, requester is not None)
        if not is_factory:
            return None

        if requester is None or epic is None:
            merge_sha = str(pr.get("merge_commit_sha") or "")
            if merge_sha:
                commit_msg = self._fetch_commit_message(merge_sha)
                if requester is None:
                    requester = parse_requested_by(commit_msg)
                if epic is None:
                    epic = parse_epic_trailer(commit_msg)

        if epic is None:
            inline_epic = PART_OF_EPIC_INLINE_RE.search(pr_body)
            if inline_epic:
                epic = int(inline_epic.group(1))

        if requester is None or epic is None:
            linked = parse_linked_issue(pr_body, pr_title)
            if linked is not None:
                issue = self._fetch_issue(linked)
                if issue is not None:
                    issue_body = str(issue.get("body") or "")
                    parent_epic = parse_part_of_issue(issue_body)
                    if epic is None and parent_epic is not None:
                        epic = parent_epic
                    if requester is None:
                        if is_trusted_issue_author(issue, self.factory_bots):
                            stamped = parse_requested_by(issue_body)
                            if stamped and not self._is_factory_bot(stamped):
                                requester = stamped
                    if requester is None and epic is not None and epic != linked:
                        epic_issue = self._fetch_issue(epic)
                        if epic_issue is not None:
                            requester = self._requester_from_issue(epic_issue)
                    if requester is None:
                        requester = self._requester_from_issue(issue)
            elif requester is None and epic is not None:
                epic_issue = self._fetch_issue(epic)
                if epic_issue is not None:
                    requester = self._requester_from_issue(epic_issue)

        if not requester or self._is_factory_bot(requester) or is_bot_login(requester):
            return None
        return PrAttribution(pr_number=pr_number, requester=requester, epic=epic)


def resolve_token() -> str:
    for env_key in ("GH_TOKEN", "GITHUB_TOKEN"):
        value = os.environ.get(env_key, "").strip()
        if value:
            return value
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except FileNotFoundError:
        pass
    return ""


def process_release_pr(
    client: GitHubClient,
    resolver: AttributionResolver,
    repo: str,
    pr: dict[str, Any],
    dry_run: bool = False,
) -> tuple[int, int]:
    pr_number = int(pr["number"])
    pr_title = str(pr.get("title") or "")
    pr_body = str(pr.get("body") or "")
    head_ref = str((pr.get("head") or {}).get("ref") or "")

    resolver.prefetch(find_pr_numbers(pr_body, repo))
    new_body, body_count = rewrite_release_notes(pr_body, repo, resolver.resolve)
    if body_count > 0 and new_body != pr_body:
        if dry_run:
            print(f"[dry-run] Would rewrite {body_count} line(s) in PR #{pr_number} body")
        else:
            client.update_pr_body(repo, pr_number, new_body)
            print(f"Updated PR #{pr_number} body ({body_count} line(s) attributed)")

    changelog_count = 0
    version = extract_release_version(pr_title, pr_body)
    if version and head_ref:
        fetched = client.get_file(repo, "CHANGELOG.md", head_ref)
        if fetched is not None:
            changelog_text, sha = fetched
            new_changelog, changelog_count = rewrite_changelog_section(
                changelog_text, version, repo, resolver.resolve
            )
            if changelog_count > 0 and new_changelog != changelog_text:
                if dry_run:
                    print(
                        f"[dry-run] Would rewrite {changelog_count} line(s) in "
                        f"CHANGELOG.md ({version}) on {head_ref}"
                    )
                else:
                    client.update_file(
                        repo,
                        "CHANGELOG.md",
                        head_ref,
                        new_changelog,
                        sha,
                        f"chore: attribute release notes for {version}",
                    )
                    print(
                        f"Updated CHANGELOG.md ({version}) on {head_ref} "
                        f"({changelog_count} line(s) attributed)"
                    )

    if dry_run and body_count > 0:
        print("\n--- Preview of attributed PR body ---")
        print(new_body)

    return body_count, changelog_count


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Attribute factory PRs in release-please release notes."
    )
    parser.add_argument("--repo", default=os.environ.get("REPO", "Vigil-SOC/vigil"))
    parser.add_argument("--base-branch", default=os.environ.get("BRANCH", "main"))
    parser.add_argument(
        "--pr",
        type=int,
        default=None,
        help="Explicit release PR number (default: open autorelease: pending PR on --base-branch).",
    )
    parser.add_argument(
        "--factory-bot",
        action="append",
        default=[],
        help="Additional GitHub App bot login(s) treated as factory runners.",
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    token = resolve_token()
    if not token:
        print("GH_TOKEN / GITHUB_TOKEN is not set.", file=sys.stderr)
        return 1

    bots = set(DEFAULT_FACTORY_BOTS)
    bots.update(args.factory_bot)
    env_bot = os.environ.get("FACTORY_GH_APP_SLUG", "").strip()
    if env_bot:
        bots.add(f"{env_bot}[bot]")

    client = GitHubClient(token)
    resolver = AttributionResolver(client, args.repo, frozenset(bots))

    if args.pr is not None:
        prs = [client.get_pr(args.repo, args.pr)]
    else:
        prs = client.list_open_release_prs(args.repo, args.base_branch)

    if not prs:
        print(
            f"No open release PR found on {args.repo} (base: {args.base_branch}); nothing to attribute."
        )
        return 0

    for pr in prs:
        process_release_pr(client, resolver, args.repo, pr, dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
