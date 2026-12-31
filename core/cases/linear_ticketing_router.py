"""Unversioned console actions for Linear."""

import asyncio
import re
import time
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field

from core.auth.current_user import get_current_user
from core.auth.permissions import permission_gate
from core.cases import linear_ticketing as tickets
from core.config import is_demo_mode, is_integration_enabled
from core.integrations.linear.client import Client, LinearError, parse_ref
from core.integrations.linear.destinations import (
    checked_client,
    destination,
    destination_names,
    discover,
    settings,
)
from core.routing import Auth, RouterMeta
from core.storage.models import User

ROUTER_META = RouterMeta(prefix="/api", tags=["linear"], auth=Auth.REQUIRED)


class LinearRoute(APIRoute):
    """Do not echo invalid draft fields or secret-bearing extra input in a 422."""

    def get_route_handler(self):
        handle = super().get_route_handler()

        async def validated(request):
            try:
                return await handle(request)
            except RequestValidationError:
                raise LinearError(
                    "Check the Linear request fields and lengths."
                ) from None

        return validated


router = APIRouter(route_class=LinearRoute)
Actor = Annotated[User, Depends(get_current_user)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Target(Input):
    workspace_id: str
    team_id: str
    project_id: str | None = None


class Draft(Input):
    destination: Target
    subject: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=4000)
    case_url: str


class AgentCheck(Input):
    issue: str = Field(min_length=1, max_length=512)


class Reference(Input):
    destination: Target
    ref: str = Field(min_length=1, max_length=512)


class Association(Input):
    destination: Target
    uuid: str = Field(min_length=1, max_length=36)


class Link(Input):
    link_id: int


class Release(Link):
    reason: str = Field(min_length=1, max_length=250)
    acknowledge: Literal[True]


def active():
    if is_demo_mode():
        raise LinearError("Linear actions are unavailable in demo mode.")


@router.get(
    "/config/integrations/linear/destinations",
    dependencies=[permission_gate("integrations.write")],
)
def linear_destinations(team_id: str | None = None):
    active()
    cfg = settings()
    if not cfg.get("api_key") or not is_integration_enabled("linear"):
        raise LinearError("Save the API key and enable the integration first.")
    return discover(Client(cfg["api_key"]), team_id)


@router.post(
    "/config/integrations/linear/ticketing-check",
    dependencies=[permission_gate("integrations.write")],
)
def linear_check():
    active()
    target = destination(settings())
    checked_client(target, test=True)
    scope = (
        "Workspace, team and project" if target["project_id"] else "Workspace and team"
    )
    return {
        "message": f"{scope} read access verified. Issue creation is still untested."
    }


# RetrieveEntities renders a single issue as an indented summary. Titles
# are unquoted (including ": "), so the full result need not be valid YAML.
# Only trust the fixed header, never an identifier inside free-form content.
_ISSUE_HEADER = re.compile(
    r"entities:\n -\n  id: ([0-9a-fA-F-]{36})\n  type: Issue\n"
    r"  updatedAt: [^\n]+\n  title: [^\n]*\n"
    r"  identifier: ([A-Za-z][A-Za-z0-9_]*-\d+)(?:\n|$)"
)


def _matches_issue(row, ref):
    """A successful MCP transport can still return an empty entity list."""
    if not isinstance(row, dict):
        return False
    if isinstance(row.get("text"), str):
        header = _ISSUE_HEADER.match(row["text"])
        if header:
            return ref in header.groups()
        # Other server versions return structured YAML or JSON.
        import yaml

        try:
            row = yaml.safe_load(row["text"])
        except (yaml.YAMLError, RecursionError, ValueError):
            return False
        if not isinstance(row, dict):
            return False
    records = row.get("entities", [row])
    return isinstance(records, list) and any(
        isinstance(item, dict)
        and item.get("entityName", item.get("type", "Issue")) == "Issue"
        and ref in (item.get("id"), item.get("identifier"))
        for item in records
    )


@router.post(
    "/config/integrations/linear/agent-check",
    dependencies=[permission_gate("integrations.write")],
)
async def linear_agent_check(body: AgentCheck):
    """Probe only the pinned read tool, never a fallback credential or mutation."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations.entity_facts import _connect

    active()
    ref = parse_ref(body.issue)
    deadline = time.monotonic() + 15
    registry, reason = await _connect("linear", deadline)
    if registry is None:
        if reason[0] in ("not_enabled", "not_configured"):
            raise LinearError("Enable Linear and connect with OAuth first.")
        raise LinearError("Check Linear OAuth consent and server availability.")
    # tool_servers only includes active, non-withheld definitions. Pick
    # one known read shape before dispatch. Never try another after a failure.
    available = registry.tool_servers()
    args: dict[str, str | list[dict[str, str]]]
    if available.get("linear_RetrieveEntities") == "linear":
        tool = "linear_RetrieveEntities"
        args = {"entities": [{"type": "Issue", "id": ref}]}
    elif available.get("linear_get_issue") == "linear":
        tool = "linear_get_issue"
        args = {"id": ref}
    else:
        raise LinearError(
            "Linear issue lookup is missing or held. Review discovered tools."
        )
    try:
        rows, handled = await execute_mcp_tool(
            tool, args, max(0.1, deadline - time.monotonic()), registry
        )
    except MCPFailure:
        raise LinearError(
            "Linear OAuth read failed. Check consent and issue access."
        ) from None
    if (
        not handled
        or not rows
        or row_error(rows)
        or not any(_matches_issue(row, ref) for row in rows)
    ):
        raise LinearError(
            "Could not verify the returned issue. Check its identifier and OAuth team access."
        )
    # The integration health row tracks the MCP server. A GraphQL destination
    # read cannot verify that server. Only stamp a confirmed agent read here.
    from core.storage import source_health

    await asyncio.to_thread(
        source_health.record_test, "linear", success=True, error=None, check=(True, "")
    )
    return {"message": "Agent connection and issue read succeeded."}


cases = APIRouter(
    prefix="/cases/{case_id}/linear", dependencies=[permission_gate("cases.read")]
)
writes = APIRouter(
    route_class=LinearRoute,
    dependencies=[permission_gate("cases.export"), Depends(active)],
)


@cases.get("")
def linear_links(case_id: str, user: Actor, include_names: bool = False):
    view = tickets.view(case_id, user)
    if include_names and view.get("destination"):
        view["destination_names"] = destination_names(view["destination"])
    return view


@writes.post("/create")
def linear_create(case_id: str, body: Draft, user: Actor, response: Response):
    response.status_code = tickets.create(
        case_id,
        user,
        body.destination.model_dump(),
        body.subject,
        body.summary,
        body.case_url,
    )
    return tickets.view(case_id, user)


@writes.post("/resolve")
def linear_resolve(case_id: str, body: Reference, user: Actor):
    return tickets.resolve_issue(case_id, user, body.destination.model_dump(), body.ref)


@writes.post("/link")
def linear_link(case_id: str, body: Association, user: Actor, response: Response):
    if (
        tickets.link_existing(case_id, user, body.destination.model_dump(), body.uuid)
        == 202
    ):
        response.status_code = 202
    return tickets.view(case_id, user)


@writes.post("/unlink")
def linear_unlink(case_id: str, body: Link, user: Actor):
    tickets.unlink(case_id, user, body.link_id)
    return tickets.view(case_id, user)


@writes.post("/release")
def linear_release(case_id: str, body: Release, user: Actor):
    tickets.recover(case_id, user, body.link_id, body.reason)
    return tickets.view(case_id, user)


@writes.post("/reconcile")
def linear_reconcile(case_id: str, body: Link, user: Actor):
    tickets.recover(case_id, user, body.link_id)
    return tickets.view(case_id, user)


cases.include_router(writes)
router.include_router(cases)
