"""The console command bar's command names (#5775): the built-ins, and each
custom agent's command from its route. Any signed-in person may read it."""

from typing import Any, Dict

from fastapi import APIRouter

from core.routing import Auth, RouterMeta
from core.workflows import agent_routes

router = APIRouter()

ROUTER_META = RouterMeta(prefix="/api", tags=["custom-agents"], auth=Auth.REQUIRED)


@router.get("/commands")
def list_commands() -> Dict[str, Any]:
    """``{builtin, agents}``: the built-in names, and ``{name, agent_id,
    agent_name}`` for each agent's command that can run."""
    return agent_routes.list_commands()
