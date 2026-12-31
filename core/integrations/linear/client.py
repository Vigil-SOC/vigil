"""Fixed-host Linear GraphQL transport. Never retry mutations or expose response text."""

import asyncio
import json
import re
import time
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from core.exceptions import SOCError

ENDPOINT = "https://api.linear.app/graphql"
ISSUE = "id identifier url team { id archivedAt } project { id archivedAt }"
CREATE = (
    "mutation Create($input: IssueCreateInput!) { issueCreate(input:$input) { success issue { "
    + ISSUE
    + " } } }"
)
LOOKUP = "query Lookup($id:String!) { issue(id:$id) { title " + ISSUE + " } }"
IDENTIFIER = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*-\d+")


class LinearError(SOCError):
    status_code = 409

    def __init__(self, message="Cannot verify Linear response. Check the connection."):
        super().__init__(message, "LINEAR_ERROR")


class Rejected(LinearError):
    """Proven unsent or refused before execution."""


class Missing(LinearError):
    """Lookup could not distinguish a missing issue from an inaccessible one."""


def parse_ref(value: str) -> str:
    value = value.strip()
    if value.startswith("https://linear.app/"):
        path = urlsplit(value).path
        found = re.fullmatch(r"/[^/]+/issue/([^/]+)(?:/.*)?", path)
        value = found[1] if found else ""
    if IDENTIFIER.fullmatch(value):
        return value.upper()
    try:
        return str(UUID(value))
    except ValueError:
        raise LinearError(
            "Enter a Linear issue identifier, UUID or Linear issue URL."
        ) from None


def verify_url(url: str, identifier: str):
    if not IDENTIFIER.fullmatch(identifier) or not re.fullmatch(
        r"https://linear\.app/[A-Za-z0-9_-]+/issue/"
        + re.escape(identifier)
        + r"(?:/[^\s\\?#]*)?",
        url,
    ):
        raise LinearError()
    return url


def decode(status, body, lookup):
    if status == 429:
        raise LinearError("Linear rate limit reached. Try again later.")
    if status >= 500 or not isinstance(body, dict):
        raise LinearError()
    errors = body.get("errors")
    if errors:
        if not isinstance(errors, list) or not all(isinstance(e, dict) for e in errors):
            raise LinearError()
        # Classify only a single unambiguous error. Never treat a partial
        # response, credentials failure or generic input error as absence.
        if len(errors) != 1 or body.get("data") is not None:
            raise LinearError()
        error = errors[0]
        ext = error.get("extensions")
        if not isinstance(ext, dict):
            raise LinearError()
        code = ext.get("code")
        path = error.get("path")
        if path is None and (
            (status == 401 and code == "AUTHENTICATION_ERROR")
            or (
                status in (200, 400, 401, 403)
                and code
                in (
                    "UNAUTHENTICATED",
                    "FORBIDDEN",
                    "GRAPHQL_VALIDATION_FAILED",
                    "GRAPHQL_PARSE_FAILED",
                )
            )
        ):
            raise Rejected(
                "Linear rejected the request. Check the API key, permissions and input."
            )
        if lookup and status in (200, 400):
            message = error.get("message")
            if (
                code == "INPUT_ERROR"
                and ext.get("type") == "invalid input"
                and path in (None, ["issue"])
                and isinstance(message, str)
                and re.match(r"^Entity not found: Issue\b", message)
            ) or (code in ("ENTITY_NOT_FOUND", "NOT_FOUND") and path == ["issue"]):
                raise Missing("Linear issue missing or inaccessible.")
        raise LinearError()
    if status != 200 or not isinstance(body.get("data"), dict):
        raise LinearError()
    return body["data"]


class Client:
    def __init__(self, key: str):
        self._key = key

    async def _request(self, query, variables, deadline):
        async with asyncio.timeout(max(0, deadline - time.monotonic())):
            async with httpx.AsyncClient(
                follow_redirects=False, timeout=15, trust_env=False
            ) as http:
                async with http.stream(
                    "POST",
                    ENDPOINT,
                    headers={"Authorization": self._key},
                    json={"query": query, "variables": variables},
                ) as response:
                    raw = bytearray()
                    async for part in response.aiter_bytes(chunk_size=65536):
                        raw.extend(part)
                        if len(raw) > 1_048_576:
                            raise LinearError()
                    return response.status_code, json.loads(raw)

    def call(self, query, variables=None, *, deadline=None):
        deadline = deadline if deadline is not None else time.monotonic() + 20
        try:
            status, body = asyncio.run(self._request(query, variables or {}, deadline))
            result = decode(status, body, query == LOOKUP)
            if time.monotonic() >= deadline:
                raise LinearError()
            return result
        except (
            httpx.HTTPError,
            TimeoutError,
            ValueError,
            TypeError,
            AttributeError,
            RecursionError,
        ):
            raise LinearError() from None

    def issue(self, ref):
        requested = parse_ref(ref)
        issue = self.call(LOOKUP, {"id": requested}).get("issue")
        field = "identifier" if IDENTIFIER.fullmatch(requested) else "id"
        if not isinstance(issue, dict) or issue.get(field) != requested:
            raise LinearError(
                "Linear returned an unexpected issue. Check the issue ID."
            )
        return issue

    def create(self, payload, deadline):
        if time.monotonic() >= deadline:
            raise Rejected("Create deadline passed before sending.")
        result = self.call(CREATE, {"input": payload}, deadline=deadline).get(
            "issueCreate"
        )
        if not isinstance(result, dict) or result.get("success") is not True:
            raise LinearError()
        return result.get("issue")

    def connection(self, team_id=None):
        # Page through the selected team's projects, not unrelated workspace projects.
        cursor = None
        items = []
        deadline = time.monotonic() + 20
        for _ in range(100):
            if team_id:
                data = self.call(
                    """query Projects($id:String!, $after:String) {
                team(id:$id) { id archivedAt projects(first:50, after:$after, includeSubTeams: false) {
                nodes { id name archivedAt } pageInfo { hasNextPage endCursor } } } }""",
                    {"id": team_id, "after": cursor},
                    deadline=deadline,
                )
                team = data["team"]
                if team["id"] != team_id or team["archivedAt"]:
                    raise LinearError("Team unavailable.")
                page = team["projects"]
            else:
                page = self.call(
                    """query Teams($after:String) { teams(first:50,after:$after) {
                nodes { id name archivedAt } pageInfo { hasNextPage endCursor } } }""",
                    {"after": cursor},
                    deadline=deadline,
                )["teams"]
            items.extend(
                {"id": n["id"], "name": n["name"]}
                for n in page["nodes"]
                if not n["archivedAt"]
            )
            info = page["pageInfo"]
            if info["hasNextPage"] is False:
                return items
            cursor = info["endCursor"]
            if not cursor:
                break
        raise LinearError()
