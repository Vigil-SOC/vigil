"""Atomic Red Team MCP server (stdio).

Thin invoke of one Atomic technique on a ``hostname``. Vigil marks this tool
as an emulator and refuses a call on a host not listed under Settings → Limits
& autonomy before it reaches this server (``core.response.emulation``). The
operator installs the runner, which must accept ``--technique`` and
``--hostname``, and ``--target <host>`` (the host a step acts toward), which is
passed only when a call names a target; a runner that does not take it should
exit non-zero, and the step reads unknown. This slice does not vendor the
atomics repo. The execute tool's JSON is the interface — an action-trace step in the
spelling ``core.detections.reconstruction`` joins on, not fabricated sensor
events and not a ledger write.

Config comes from the descriptor: ``runner_path`` and ``atomics_path`` from the
stored integration config under the ``atomic-red-team`` id.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging
import re
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional

import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.config import resolve
from core.integrations._base.tool_result import run_tool
from core.integrations.atomic_red_team.descriptor import ATOMIC_RED_TEAM
from core.threat_intel.mitre_lookup import ATTACK_ID

logger = logging.getLogger(__name__)

RUNNER_TIMEOUT = 180

# argv the operator-installed runner must accept. Technique and hostname are
# required; ``--target`` only when a call names one; ``--atomics-path`` is
# omitted when the field is empty (runner default).
_TECHNIQUE_FLAG = "--technique"
_HOSTNAME_FLAG = "--hostname"
_TARGET_FLAG = "--target"
_ATOMICS_FLAG = "--atomics-path"


def result(data: Any) -> List[types.TextContent]:
    return [
        types.TextContent(type="text", text=json.dumps(data, indent=2, default=str))
    ]


def _load_config() -> Dict[str, Any]:
    # Read on every call so a Settings edit applies without a restart.
    config = resolve(ATOMIC_RED_TEAM)
    return {
        "runner_path": (config.get("runner_path") or "").strip(),
        "atomics_path": (config.get("atomics_path") or "").strip(),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _runner_argv(
    runner_path: str, technique: str, hostname: str, target: str, atomics_path: str
) -> List[str]:
    argv = [runner_path, _TECHNIQUE_FLAG, technique, _HOSTNAME_FLAG, hostname]
    if target:
        argv.extend([_TARGET_FLAG, target])
    if atomics_path:
        argv.extend([_ATOMICS_FLAG, atomics_path])
    return argv


def _one_host(name: str) -> bool:
    # Never something the runner could read as a flag, or two names.
    return bool(name) and not name.startswith("-") and not re.search(r"\s", name)


def execute_atomic(
    arguments: Optional[dict],
    config: Mapping[str, Any],
    *,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Dict[str, Any]:
    """Invoke one Atomic technique. A missing hostname or a technique that is
    not an ATT&CK id refuses before the runner; the host list is Vigil's check.

    The returned trace uses the reconstruction spelling (``technique_id``,
    ``started_at`` / ``ended_at``, ``hostname``) so a journaled result joins to
    Findings in ``core.detections.reconstruction`` without translation.
    """
    args = arguments or {}
    hostname = str(args.get("hostname") or "").strip()
    if not _one_host(hostname):
        return {"error": f"hostname {hostname!r} is not one hostname"}
    target = str(args.get("target") or "").strip()
    if target and not _one_host(target):
        return {"error": f"target {target!r} is not one hostname"}

    technique = str(args.get("technique") or "").strip()
    if not ATTACK_ID.match(technique):
        return {
            "error": f"technique {technique!r} is not an ATT&CK technique id "
            "(e.g. T1003 or T1003.001)"
        }
    # Upper-case so technique_id matches reconstruction's and gaps' spelling.
    technique = technique.upper()

    runner_path = (config.get("runner_path") or "").strip()
    if not runner_path:
        return {"error": "Atomic Red Team not configured (missing runner_path)"}

    argv = _runner_argv(
        runner_path, technique, hostname, target, config.get("atomics_path") or ""
    )
    # Echoed as evidence only; the join is on hostname.
    toward = {"target": target} if target else {}
    started_at = _now()
    try:
        completed = run(
            argv,
            capture_output=True,
            text=True,
            timeout=RUNNER_TIMEOUT,
            check=False,
        )
    except FileNotFoundError:
        return {"error": f"runner not found: {runner_path}"}
    except subprocess.TimeoutExpired as exc:
        return {
            "technique_id": technique,
            "hostname": hostname,
            **toward,
            "command": argv,
            "exit": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "started_at": started_at,
            "ended_at": _now(),
            "error": "runner timed out",
        }

    return {
        "technique_id": technique,
        "hostname": hostname,
        **toward,
        "command": argv,
        "exit": completed.returncode,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
        "started_at": started_at,
        "ended_at": _now(),
    }


async def handle_list_tools() -> List[types.Tool]:
    return [
        types.Tool(
            name="atomic_red_team_execute",
            description=(
                "Execute one Atomic Red Team technique on a named hostname, "
                "optionally toward a second listed host (target). "
                "Hosts are limited to the ones the operator lists in Settings → "
                "Limits & autonomy; any other hostname is refused and the "
                "refusal names the listed hosts. Returns an action trace step "
                "(technique_id, hostname, command, exit, stdout/stderr, "
                "started_at/ended_at) that reconstruct_run and "
                "analyze_coverage join to Findings. Does not capture or invent "
                "sensor telemetry."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "technique": {
                        "type": "string",
                        "description": "ATT&CK technique id, e.g. T1003.001",
                    },
                    "hostname": {
                        "type": "string",
                        "description": (
                            "Host the technique runs on, as sensors report it. "
                            "Must be one of the hosts listed for emulation; "
                            "echoed on the trace so Findings on that host can "
                            "be correlated."
                        ),
                    },
                    "target": {
                        "type": "string",
                        "description": (
                            "Optional host the technique acts toward, for a step "
                            "that reaches from hostname to another host. Must be "
                            "one of the hosts listed for emulation; echoed on the "
                            "trace as evidence."
                        ),
                    },
                },
                "required": ["technique", "hostname"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: Optional[dict]):
    if name != "atomic_red_team_execute":
        return result({"error": f"Unknown tool: {name}"})
    return result(execute_atomic(arguments, _load_config()))


async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())


async def _on_call_tool(_ctx, params):
    return await run_tool(handle_call_tool, params)


server = Server(
    "atomic-red-team",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)


async def main() -> None:
    async with mcp.server.stdio.stdio_server() as (read, write):
        await server.run(
            read,
            write,
            InitializationOptions(
                server_name="atomic-red-team",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
