"""MITRE Caldera MCP server (stdio).

Runs one Caldera ability for one ATT&CK technique on one agent of a ``hostname``
Vigil lists. Vigil marks ``caldera_execute`` as an emulator and refuses a call
on an unlisted host before it reaches this server (``core.response.emulation``);
the tool checks ``allowed_hosts`` again before calling Caldera.

A run is a Caldera operation with no adversary profile and manual approval
(``autonomous`` 0), so its planner adds nothing and nothing runs unless added
here: one potential link, for the chosen agent's paw, set to execute. The
operation id is the ``handle``; a call with only a handle reads its links back
as steps in the shape ``docs/emulators.md`` publishes, and closes the operation
once every link has finished. Never an adversary profile, never an agent
Caldera picks.

``caldera_list_abilities`` lists the abilities Caldera holds for one technique
and runs nothing; it is bound to ``emulation_tests``, never as an emulator.

Config comes from the descriptor: ``url`` and ``api_key`` under the ``caldera``
id, read on every call so a Settings edit applies without a restart.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import base64
import binascii
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx
import mcp.types as types

from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.caldera.descriptor import CALDERA
from core.platform.url_safety import guard_request_async
from core.threat_intel.mitre_lookup import ATTACK_ID

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT = 30.0
# A read waits this long for a pending link before answering done: false, so a
# sandcat beacon (30-60 s by default) usually lands in one call. Inside the
# emulation capability's 240 s call bound.
READ_WAIT_S = 60.0
_POLL_S = 5.0

# Caldera's link states (c_link.Link.states). Below zero a link has not
# finished: no exit yet. DISCARD (-2) is finished, and not a success.
_PENDING = {-5, -4, -3, -1}
_EXECUTE = -3

# Caldera's UI calls an agent alive when seen in the last minute or within its
# longest sleep (magma's agentUtil.getAgentStatus).
_ALIVE_GRACE_S = 60

# Placeholders the agent itself fills when a link is built; any other #{...}
# is a fact an operation's planner would supply, and a lone link never has it.
_FACT = re.compile(
    r"#\{(?!(?:server|group|paw|location|exe_name|upstream_dest|origin_link_id)\}"
    r"|payload:)[^}]*\}"
)

# An operation Vigil starts is named with this prefix; a handle read refuses others.
_PREFIX = "vigil"

# Caldera's answers are untrusted text, capped as Atomic caps a runner's.
MAX_NAME_CHARS = 300
MAX_COMMAND_CHARS = 4000
MAX_OUTPUT_CHARS = 20000


class CalderaError(Exception):
    """A failed call to Caldera; its text never carries the key."""


def _text(value: Any, limit: int = MAX_NAME_CHARS) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def result(data: Any) -> List[types.TextContent]:
    return [
        types.TextContent(type="text", text=json.dumps(data, indent=2, default=str))
    ]


def _load_config() -> Dict[str, str]:
    config = resolve(CALDERA)
    return {
        "url": (config.get("url") or "").strip().rstrip("/"),
        "api_key": (config.get("api_key") or "").strip(),
    }


def _technique(value: Any) -> Optional[str]:
    technique = str(value or "").strip()
    return technique.upper() if ATTACK_ID.match(technique) else None


def _client(config: Mapping[str, str]) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=f"{config['url']}/api/v2",
        headers={"KEY": config["api_key"], "Accept": "application/json"},
        timeout=REQUEST_TIMEOUT,
        # Every hop is held to the integration destination rule (no metadata address).
        event_hooks={"request": [guard_request_async]},
    )


async def _call(
    client: httpx.AsyncClient, method: str, path: str, body: Any = None
) -> Any:
    try:
        resp = await client.request(method, path, json=body)
    except httpx.HTTPError as exc:
        raise CalderaError(f"Caldera could not be reached ({type(exc).__name__})")
    if resp.status_code in (401, 403):
        raise CalderaError(f"Caldera rejected the API key ({resp.status_code})")
    if resp.is_error:
        raise CalderaError(f"Caldera answered {resp.status_code} to {method} {path}")
    try:
        return resp.json()
    except ValueError:
        raise CalderaError(f"Caldera's answer to {method} {path} is not JSON")


def _time(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _alive(agent: Mapping[str, Any], now: datetime) -> bool:
    seen = _time(agent.get("last_seen"))
    if seen is None:
        return False
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    elapsed = (now - seen).total_seconds()
    sleep_max = agent.get("sleep_max") if isinstance(agent.get("sleep_max"), int) else 0
    return elapsed <= _ALIVE_GRACE_S or elapsed < sleep_max


def _agent_for(hostname: str, agents: Any) -> Optional[Dict[str, Any]]:
    """The most recently seen alive, trusted agent on ``hostname``, or None."""
    now = datetime.now(timezone.utc)
    held = [
        a
        for a in (agents if isinstance(agents, list) else [])
        if isinstance(a, dict)
        and str(a.get("host") or "").strip().lower() == hostname.lower()
        and a.get("trusted", True)
        and a.get("paw")
        and _alive(a, now)
    ]
    held.sort(key=lambda a: str(a.get("last_seen") or ""), reverse=True)
    return held[0] if held else None


def _executor(
    ability: Mapping[str, Any], agent: Mapping[str, Any]
) -> Optional[Dict[str, Any]]:
    """The ability's executor for the agent's platform and an executor the agent
    has, whose command and cleanup need no fact a lone link cannot supply."""
    names = agent.get("executors") if isinstance(agent.get("executors"), list) else []
    for executor in ability.get("executors") or []:
        if not isinstance(executor, dict):
            continue
        command = executor.get("command")
        cleanup = (
            executor.get("cleanup") if isinstance(executor.get("cleanup"), list) else []
        )
        if (
            executor.get("platform") == agent.get("platform")
            and executor.get("name") in names
            and isinstance(command, str)
            and command.strip()
            and not _FACT.search(command)
            and not any(_FACT.search(str(c)) for c in cleanup)
        ):
            return executor
    return None


def _ability_row(ability: Mapping[str, Any]) -> Dict[str, Any]:
    executors = [e for e in ability.get("executors") or [] if isinstance(e, dict)]
    return {
        "ability_id": _text(ability.get("ability_id")),
        "name": _text(ability.get("name")),
        "tactic": _text(ability.get("tactic")),
        "platforms": sorted({_text(e.get("platform")) for e in executors} - {""}),
        "executors": sorted({_text(e.get("name")) for e in executors} - {""}),
    }


def _of_technique(abilities: Any, technique: str) -> List[Dict[str, Any]]:
    rows = [
        a
        for a in (abilities if isinstance(abilities, list) else [])
        if isinstance(a, dict)
        and str(a.get("technique_id") or "").strip().upper() == technique
        and a.get("ability_id")
    ]
    return sorted(rows, key=lambda a: (str(a.get("name")), str(a.get("ability_id"))))


async def list_abilities(
    arguments: Optional[dict], config: Mapping[str, str]
) -> Dict[str, Any]:
    """The abilities Caldera holds for one technique. Runs nothing."""
    technique = _technique((arguments or {}).get("technique"))
    if technique is None:
        return {
            "error": "technique is not an ATT&CK technique id (e.g. T1082 or T1003.001)"
        }
    if not config.get("url") or not config.get("api_key"):
        return {"error": "Caldera not configured (missing url or api_key)"}
    async with _client(config) as client:
        try:
            abilities = await _call(client, "GET", "/abilities")
        except CalderaError as exc:
            return {"error": str(exc)}
    return {
        "technique_id": technique,
        "abilities": [_ability_row(a) for a in _of_technique(abilities, technique)],
    }


def _choose(
    abilities: List[Dict[str, Any]],
    agent: Mapping[str, Any],
    technique: str,
    named: str,
    hostname: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[str]]:
    """(ability, executor) to run, or why none can."""
    if named:
        ability = next((a for a in abilities if a.get("ability_id") == named), None)
        if ability is None:
            return (
                None,
                None,
                f"ability {named!r} is not one of Caldera's for {technique}",
            )
        executor = _executor(ability, agent)
        if executor is None:
            return (
                None,
                None,
                (
                    f"ability {named!r} has no executor the agent on {hostname} "
                    f"({agent.get('platform')}) can run without facts"
                ),
            )
        return ability, executor, None
    for ability in abilities:
        executor = _executor(ability, agent)
        if executor is not None:
            return ability, executor, None
    return (
        None,
        None,
        (
            f"Caldera holds no ability for {technique} that the agent on {hostname} "
            f"({agent.get('platform')}) can run"
        ),
    )


def _output(raw: Any) -> Dict[str, Any]:
    """stdout, stderr and exit_code from a link result (base64 JSON), capped."""
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        decoded = base64.b64decode(raw).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return {"stdout": raw[:MAX_OUTPUT_CHARS]}
    try:
        parsed = json.loads(decoded)
    except ValueError:
        return {"stdout": decoded[:MAX_OUTPUT_CHARS]}
    if not isinstance(parsed, dict):
        return {"stdout": decoded[:MAX_OUTPUT_CHARS]}
    return {
        "stdout": _text(parsed.get("stdout"), MAX_OUTPUT_CHARS),
        "stderr": _text(parsed.get("stderr"), MAX_OUTPUT_CHARS),
    }


def _running(link: Mapping[str, Any]) -> bool:
    status = link.get("status")
    return not isinstance(status, int) or status in _PENDING


async def read_operation(
    client: httpx.AsyncClient, handle: str, listed: Mapping[str, str]
) -> Dict[str, Any]:
    """An operation's links as steps; closes it once every link has finished.
    Each step's hostname is its agent's host, in the listed spelling when listed."""
    operation = await _call(client, "GET", f"/operations/{handle}")
    if not isinstance(operation, dict):
        raise CalderaError(f"Caldera's answer for operation {handle} is not an object")
    name = str(operation.get("name") or "")
    if not name.startswith(f"{_PREFIX} "):
        return {"error": f"operation {handle} was not started by Vigil"}
    deadline = time.monotonic() + READ_WAIT_S
    while True:
        links = await _call(client, "GET", f"/operations/{handle}/links")
        # Cleanup links Caldera adds on close are not the ability's run.
        links = [
            link
            for link in (links if isinstance(links, list) else [])
            if isinstance(link, dict) and not link.get("cleanup")
        ]
        if not any(map(_running, links)) or time.monotonic() >= deadline:
            break
        await asyncio.sleep(_POLL_S)
    steps, done = [], True
    for link in links:
        status = link.get("status")
        running = _running(link)
        done = done and not running
        ability = link.get("ability") if isinstance(link.get("ability"), dict) else {}
        ability_id = _text(ability.get("ability_id"))
        host = _text(link.get("host"))
        step = {
            "id": _text(link.get("id")),
            "technique_id": _technique(ability.get("technique_id")),
            "hostname": listed.get(host.lower(), host),
            "started_at": link.get("agent_reported_time")
            or link.get("collect")
            or link.get("decide")
            or None,
            "ended_at": link.get("finish") or None,
            "exit": None if running else status,
            "status": status,
            "ability_id": ability_id,
            "ability_name": _text(ability.get("name")),
            "paw": _text(link.get("paw")),
            "command": _text(
                link.get("plaintext_command") or link.get("command"), MAX_COMMAND_CHARS
            ),
        }
        # The operation's name records that the call named this ability.
        if ability_id and name.endswith(f" ability {ability_id}"):
            step["variation"] = ability_id
        # Caldera sends output as "True" or "False".
        if not running and str(link.get("output")).lower() == "true":
            try:
                read = await _call(
                    client, "GET", f"/operations/{handle}/links/{step['id']}/result"
                )
                step.update(
                    _output(read.get("result") if isinstance(read, dict) else None)
                )
            except CalderaError as exc:
                step["output_error"] = str(exc)
        steps.append(step)
    if done and operation.get("state") != "finished":
        await _close(client, handle)
    return {"handle": handle, "done": done, "steps": steps}


async def _close(client: httpx.AsyncClient, handle: str) -> None:
    """Finish the operation. Autonomous now, so the cleanup links Caldera adds on
    close run rather than wait paused; the planner, done, adds nothing."""
    try:
        await _call(
            client,
            "PATCH",
            f"/operations/{handle}",
            {"state": "finished", "autonomous": 1},
        )
    except CalderaError as exc:
        logger.warning("Caldera operation %s not closed: %s", handle, exc)


def _listed(allowed_hosts: Any) -> Dict[str, str]:
    """The hosts Vigil sent, keyed by lower case, in their listed spelling."""
    if isinstance(allowed_hosts, str):
        allowed_hosts = allowed_hosts.split(",")
    if not isinstance(allowed_hosts, list):
        return {}
    return {
        str(h).strip().lower(): str(h).strip() for h in allowed_hosts if str(h).strip()
    }


async def execute(
    arguments: Optional[dict], config: Mapping[str, str]
) -> Dict[str, Any]:
    """Start one ability on one listed host's agent, or read a run by handle."""
    args = arguments or {}
    hostname = str(args.get("hostname") or "").strip()
    handle = str(args.get("handle") or "").strip()
    # A handle is always a read, even beside a hostname: never a second run.
    if handle:
        try:
            handle = str(uuid.UUID(handle))
        except ValueError:
            return {"error": f"handle {handle!r} is not a Caldera operation id"}
        if not config.get("url") or not config.get("api_key"):
            return {"error": "Caldera not configured (missing url or api_key)"}
        async with _client(config) as client:
            try:
                return await read_operation(
                    client, handle, _listed(args.get("allowed_hosts"))
                )
            except CalderaError as exc:
                return {"error": str(exc), "handle": handle}

    if not hostname or re.search(r"\s", hostname):
        return {"error": f"hostname {hostname!r} is not one hostname"}
    listed = _listed(args.get("allowed_hosts"))
    if hostname.lower() not in listed:
        return {"error": f"hostname {hostname!r} is not in allowed_hosts"}
    technique = _technique(args.get("technique"))
    if technique is None:
        return {
            "error": f"technique {str(args.get('technique') or '')!r} is not an "
            "ATT&CK technique id (e.g. T1082 or T1003.001)"
        }
    named = str(args.get("ability") or "").strip()
    if not config.get("url") or not config.get("api_key"):
        return {"error": "Caldera not configured (missing url or api_key)"}

    async with _client(config) as client:
        try:
            agent = _agent_for(hostname, await _call(client, "GET", "/agents"))
            if agent is None:
                return {"error": f"Caldera has no alive agent on {hostname}"}
            everything = await _call(client, "GET", "/abilities")
            if named:
                held = (
                    next(
                        (
                            a
                            for a in everything
                            if isinstance(a, dict) and a.get("ability_id") == named
                        ),
                        None,
                    )
                    if isinstance(everything, list)
                    else None
                )
                if (
                    held is not None
                    and _technique(held.get("technique_id")) != technique
                ):
                    return {
                        "error": f"ability {named!r} is for "
                        f"{_text(held.get('technique_id')) or 'no technique'}, "
                        f"not {technique}"
                    }
            ability, executor, why = _choose(
                _of_technique(everything, technique), agent, technique, named, hostname
            )
            if ability is None:
                return {"error": why}

            # Every refusal is above: the writes start here.
            label = f"{_PREFIX} {technique} on {hostname}"
            operation = await _call(
                client,
                "POST",
                "/operations",
                {
                    "name": (
                        f"{label} ability {ability['ability_id']}" if named else label
                    ),
                    "adversary": {"adversary_id": ""},
                    "autonomous": 0,
                    "auto_close": False,
                    "state": "running",
                    "group": str(agent.get("group") or ""),
                },
            )
            handle = (
                str(operation.get("id") or "") if isinstance(operation, dict) else ""
            )
            if not handle:
                return {"error": "Caldera's answer to the new operation has no id"}
        except CalderaError as exc:
            return {"error": str(exc)}
        approved = False
        try:
            link = await _call(
                client,
                "POST",
                f"/operations/{handle}/potential-links",
                {
                    "paw": agent["paw"],
                    "executor": {
                        k: executor[k]
                        # Caldera's request schema needs platform to load the link.
                        for k in (
                            "name",
                            "platform",
                            "command",
                            "payloads",
                            "uploads",
                            "timeout",
                            "cleanup",
                            "parsers",
                        )
                        if k in executor
                    },
                    "ability": {
                        k: ability.get(k)
                        for k in (
                            "ability_id",
                            "name",
                            "description",
                            "tactic",
                            "technique_id",
                            "technique_name",
                        )
                    },
                },
            )
            link_id = str(link.get("id") or "") if isinstance(link, dict) else ""
            if not link_id:
                raise CalderaError("Caldera's answer to the new link has no id")
            # Manual approval holds the link paused (-1); approve this one link.
            await _call(
                client,
                "PATCH",
                f"/operations/{handle}/links/{link_id}",
                {"status": _EXECUTE},
            )
            approved = True
            return await read_operation(client, handle, listed)
        except CalderaError as exc:
            # Never leave a run open and unnamed: one whose link never ran is
            # closed; either way the handle is given back to read.
            if not approved:
                await _close(client, handle)
            return {"error": str(exc), "handle": handle}


_TECHNIQUE_PROP = {"type": "string", "description": "ATT&CK technique id, e.g. T1082"}


async def handle_list_tools() -> List[types.Tool]:
    return [
        types.Tool(
            name="caldera_execute",
            description=(
                "Run one MITRE Caldera ability for an ATT&CK technique on the "
                "alive Caldera agent of one named hostname. Hosts are limited to "
                "the ones the operator lists in Settings → Limits & autonomy; any "
                "other is refused. Answers with a handle (the Caldera operation) "
                "and done: false while the ability runs: call again with only "
                "handle until done is true. Steps carry technique_id, hostname, "
                "started_at/ended_at, exit (0 = success, null while running), "
                "command and output, which reconstruct_run and analyze_coverage "
                "join to Findings. With ability (an id from "
                "caldera_list_abilities) it runs that one, echoed as variation."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "technique": _TECHNIQUE_PROP,
                    "hostname": {
                        "type": "string",
                        "description": (
                            "Host to run on, as sensors report it and as its "
                            "Caldera agent names it. Must be a listed host."
                        ),
                    },
                    "ability": {
                        "type": "string",
                        "description": (
                            "Optional Caldera ability_id for the technique "
                            "(caldera_list_abilities). Refused when it is for "
                            "another technique."
                        ),
                    },
                    "handle": {
                        "type": "string",
                        "description": (
                            "The handle an earlier answer gave. Pass it alone to "
                            "read that run's steps."
                        ),
                    },
                    "allowed_hosts": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Filled in by Vigil: the listed hosts.",
                    },
                },
            },
        ),
        types.Tool(
            name="caldera_list_abilities",
            description=(
                "List the abilities the operator's Caldera holds for one ATT&CK "
                "technique: each ability_id, name, tactic, platforms and "
                "executors. Runs nothing on any host. Pass an ability_id as "
                "caldera_execute's ability to run that one."
            ),
            inputSchema={
                "type": "object",
                "properties": {"technique": _TECHNIQUE_PROP},
                "required": ["technique"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: Optional[dict]):
    if name == "caldera_execute":
        return result(await execute(arguments, _load_config()))
    if name == "caldera_list_abilities":
        return result(await list_abilities(arguments, _load_config()))
    return result({"error": f"Unknown tool: {name}"})


server = tool_server("caldera", handle_list_tools, handle_call_tool)


async def main() -> None:
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
