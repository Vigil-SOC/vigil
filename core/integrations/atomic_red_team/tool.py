"""Atomic Red Team MCP server (stdio).

Thin invoke of one Atomic technique on a ``hostname``, or inside a Kubernetes
``workload`` (#7676). Vigil marks this tool as an emulator and refuses a call on
a host or workload not listed under Settings → Limits & autonomy before it
reaches this server (``core.response.emulation``). The operator installs the
runner, which must accept ``--technique``; ``--hostname <host>`` or
``--workload <ns>/<name>``, exactly one, as the call names it; ``--target
<host>`` (the host a step acts toward), passed only when a call names a target;
and ``--test-guid <guid>`` (one atomic test), passed only when a call names a
test. A runner that does not take a flag should exit non-zero, and the step
reads unknown. With ``--workload`` the runner starts the step from a process
already in the pod (as ``kubectl exec … -- env sh`` does), and exits non-zero
when the step was stopped (docs/emulators.md). A step run for one test echoes
``variation`` (the test's GUID) and ``variation_name`` (#6787).

``atomic_red_team_list_tests`` reads ``<atomics_path>/<T>/<T>.yaml`` from the
operator's own atomics folder and lists its tests; it runs nothing, and is bound
to ``emulation_tests``, never as an emulator. This slice does not vendor the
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
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import mcp.types as types
import yaml

from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.atomic_red_team.descriptor import ATOMIC_RED_TEAM
from core.threat_intel.mitre_lookup import ATTACK_ID

logger = logging.getLogger(__name__)

RUNNER_TIMEOUT = 180

# argv the operator-installed runner must accept. Technique and one of hostname
# or workload are required; ``--target`` only when a call names one; ``--atomics-path`` is
# omitted when the field is empty (runner default).
_TECHNIQUE_FLAG = "--technique"
_HOSTNAME_FLAG = "--hostname"
_WORKLOAD_FLAG = "--workload"
_TARGET_FLAG = "--target"
_ATOMICS_FLAG = "--atomics-path"
_TEST_FLAG = "--test-guid"

# A technique's YAML is the operator's file, read as untrusted: capped before parsing.
MAX_TESTS_BYTES = 2 * 1024 * 1024
MAX_NAME_CHARS = 300


def _text(value: Any, limit: int = MAX_NAME_CHARS) -> str:
    # Only a plain string: an alias-expanded list or mapping is never stringified.
    return value.strip()[:limit] if isinstance(value, str) else ""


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
    runner_path: str,
    technique: str,
    hostname: str,
    target: str,
    atomics_path: str,
    test: str = "",
    workload: str = "",
) -> List[str]:
    argv = [runner_path, _TECHNIQUE_FLAG, technique]
    if hostname:
        argv.extend([_HOSTNAME_FLAG, hostname])
    if workload:
        argv.extend([_WORKLOAD_FLAG, workload])
    if target:
        argv.extend([_TARGET_FLAG, target])
    if test:
        argv.extend([_TEST_FLAG, test])
    if atomics_path:
        argv.extend([_ATOMICS_FLAG, atomics_path])
    return argv


def _one_host(name: str) -> bool:
    # Never something the runner could read as a flag, or two names.
    return bool(name) and not name.startswith("-") and not re.search(r"\s", name)


def _workload(value: str) -> Optional[str]:
    """``<ns>/<name>`` of a bare workload or a ``workload:`` key, or None."""
    text = value[len("workload:") :] if value.lower().startswith("workload:") else value
    ns, slash, name = text.partition("/")
    ok = slash and _one_host(ns) and _one_host(name) and "/" not in name
    return text if ok else None


def _technique(value: Any) -> Optional[str]:
    """The ATT&CK id upper-cased, or None: checked before any path is built."""
    technique = str(value or "").strip()
    return technique.upper() if ATTACK_ID.match(technique) else None


def read_tests(technique: str, atomics_path: str) -> Dict[str, Any]:
    """The tests ``<atomics_path>/<T>/<T>.yaml`` holds, or ``error``. Each test is
    its 1-based position (Atomic's test number), name, GUID, platforms and
    executor; an entry that is not a mapping or has no GUID is skipped."""
    if not atomics_path:
        return {"error": "atomics_path is not set, so no atomic tests can be read"}
    root = Path(atomics_path).resolve()
    path = (root / technique / f"{technique}.yaml").resolve()
    if not path.is_relative_to(root):
        return {"error": f"technique {technique!r} is not under atomics_path"}
    if not path.is_file():
        return {"error": f"no atomic tests for {technique} under atomics_path"}
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_TESTS_BYTES + 1)
        if len(raw) > MAX_TESTS_BYTES:
            return {"error": f"{path.name} is over {MAX_TESTS_BYTES} bytes; not read"}
        doc = yaml.safe_load(raw.decode("utf-8", errors="replace"))
    except (OSError, yaml.YAMLError) as exc:
        return {"error": f"{path.name} could not be read: {exc}"}
    entries = doc.get("atomic_tests") if isinstance(doc, dict) else None
    tests = []
    for number, test in enumerate(entries if isinstance(entries, list) else [], 1):
        guid = _text(test.get("auto_generated_guid")) if isinstance(test, dict) else ""
        if not guid:
            continue
        platforms = test.get("supported_platforms")
        executor = test.get("executor")
        tests.append(
            {
                "number": number,
                "name": _text(test.get("name")),
                "auto_generated_guid": guid,
                "supported_platforms": [
                    t
                    for t in map(
                        _text, platforms if isinstance(platforms, list) else []
                    )
                    if t
                ][:20],
                "executor": (
                    _text(executor.get("name")) if isinstance(executor, dict) else ""
                ),
            }
        )
    return {"technique_id": technique, "tests": tests}


def list_tests(arguments: Optional[dict], config: Mapping[str, Any]) -> Dict[str, Any]:
    """List one technique's atomic tests. Runs nothing and calls no runner."""
    technique = _technique((arguments or {}).get("technique"))
    if technique is None:
        return {
            "error": "technique is not an ATT&CK technique id (e.g. T1003 or T1003.001)"
        }
    return read_tests(technique, (config.get("atomics_path") or "").strip())


def _chosen_test(
    value: Any, technique: str, atomics_path: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The test a call names, from the technique's own file, or why it is refused."""
    try:
        guid = str(uuid.UUID(str(value).strip()))
    except ValueError:
        return None, f"test {value!r} is not an atomic test GUID"
    held = read_tests(technique, atomics_path)
    if "error" in held:
        return None, f"test {guid} refused: {held['error']}"
    for test in held["tests"]:
        if test["auto_generated_guid"].strip().lower() == guid:
            return test, None
    return None, f"{technique}'s atomic tests hold no test {guid}"


def execute_atomic(
    arguments: Optional[dict],
    config: Mapping[str, Any],
    *,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Dict[str, Any]:
    """Invoke one Atomic technique. A call naming neither or both of hostname and
    workload, or a technique that is not an ATT&CK id, refuses before the
    runner; the host and workload lists are Vigil's check.

    The returned trace uses the reconstruction spelling (``technique_id``,
    ``started_at`` / ``ended_at``, ``hostname`` or ``workload``) so a journaled
    result joins to Findings in ``core.detections.reconstruction`` without
    translation.
    """
    args = arguments or {}
    hostname = str(args.get("hostname") or "").strip()
    asked = str(args.get("workload") or "").strip()
    if bool(hostname) == bool(asked):
        return {"error": "a call names exactly one of hostname or workload"}
    workload = _workload(asked) if asked else ""
    if workload is None:
        return {"error": f"workload {asked!r} is not one <namespace>/<name>"}
    if hostname and not _one_host(hostname):
        return {"error": f"hostname {hostname!r} is not one hostname"}
    target = str(args.get("target") or "").strip()
    if target and not _one_host(target):
        return {"error": f"target {target!r} is not one hostname"}

    # Upper-case so technique_id matches reconstruction's and gaps' spelling.
    technique = _technique(args.get("technique"))
    if technique is None:
        return {
            "error": f"technique {str(args.get('technique') or '')!r} is not an "
            "ATT&CK technique id (e.g. T1003 or T1003.001)"
        }

    runner_path = (config.get("runner_path") or "").strip()
    if not runner_path:
        return {"error": "Atomic Red Team not configured (missing runner_path)"}

    atomics_path = (config.get("atomics_path") or "").strip()
    chosen: Optional[Dict[str, Any]] = None
    if str(args.get("test") or "").strip():
        chosen, why = _chosen_test(args["test"], technique, atomics_path)
        if chosen is None:
            return {"error": why}
    test = chosen["auto_generated_guid"] if chosen else ""
    argv = _runner_argv(
        runner_path, technique, hostname, target, atomics_path, test, workload
    )
    # Where it ran: the join is on hostname or workload.
    where = {"workload": workload} if workload else {"hostname": hostname}
    # Echoed as evidence only. The variation labels the step.
    toward = {
        **({"target": target} if target else {}),
        **({"variation": test, "variation_name": chosen["name"]} if chosen else {}),
    }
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
            **where,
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
        **where,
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
                "or inside a Kubernetes workload, optionally toward a second "
                "listed host (target). Name exactly one of hostname or workload. "
                "Hosts and workloads are limited to the ones the operator lists "
                "in Settings → Limits & autonomy; any other is refused and the "
                "refusal names the listed ones. Returns an action trace step "
                "(technique_id, hostname or workload, command, exit, stdout/stderr, "
                "started_at/ended_at) that reconstruct_run and "
                "analyze_coverage join to Findings. Does not capture or invent "
                "sensor telemetry. With test (a GUID from "
                "atomic_red_team_list_tests) it runs that one atomic test and "
                "the step carries it as its variation."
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
                            "Host the technique runs on, as sensors report it; "
                            "omit when naming workload. "
                            "Must be one of the hosts listed for emulation; "
                            "echoed on the trace so Findings on that host can "
                            "be correlated."
                        ),
                    },
                    "workload": {
                        "type": "string",
                        "description": (
                            "Kubernetes workload the technique runs in, as "
                            "<namespace>/<name>, in place of hostname. Must be "
                            "one listed for emulation; echoed on the trace so "
                            "Findings naming that workload can be correlated."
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
                    "test": {
                        "type": "string",
                        "description": (
                            "Optional auto_generated_guid of one atomic test the "
                            "operator's atomics folder holds for the technique "
                            "(atomic_red_team_list_tests). Refused when it holds "
                            "no such test. Echoed on the step as its variation."
                        ),
                    },
                },
                "required": ["technique"],
            },
        ),
        types.Tool(
            name="atomic_red_team_list_tests",
            description=(
                "List the atomic tests the operator's atomics folder holds for "
                "one ATT&CK technique: each test's number, name, "
                "auto_generated_guid, supported_platforms and executor. Runs "
                "nothing on any host. Pass a GUID as atomic_red_team_execute's "
                "test to run that variation."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "technique": {
                        "type": "string",
                        "description": "ATT&CK technique id, e.g. T1003.001",
                    },
                },
                "required": ["technique"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: Optional[dict]):
    if name == "atomic_red_team_execute":
        return result(execute_atomic(arguments, _load_config()))
    if name == "atomic_red_team_list_tests":
        return result(list_tests(arguments, _load_config()))
    return result({"error": f"Unknown tool: {name}"})


server = tool_server("atomic-red-team", handle_list_tools, handle_call_tool)


async def main() -> None:
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
