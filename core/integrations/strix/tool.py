"""Strix MCP server (stdio): a weakness test (``docs/emulators.md``).

``strix_test`` with a ``target`` starts one detached ``strix -n -t <url>`` run in
its own folder ``<runs_dir>/<handle>/`` and answers ``done: false`` with the
handle; a call with only ``handle`` reads the reports Strix has filed so far
(``strix_runs/*/vulnerabilities.json``) as weaknesses. Vigil refuses a target
not listed under Test targets before the call reaches this server
(``tools_router._run``); the instruction Strix gets names the host and the
listed targets, which is the only way Strix is told its scope.

Nothing goes anywhere but Bifrost (epic decision 6): the child's environment is
built here, not inherited; Strix reads a per-run empty config and MCP list, so
the operator's ``~/.strix`` neither feeds a run nor is written by one;
telemetry and update checks are off; no search or tracing key is passed.

Config comes from the descriptor under the ``strix`` id, read on every call.
"""

import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging
import os
import re
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

import mcp.types as types

from core.config import get_settings, vigil_path
from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.strix.descriptor import STRIX

logger = logging.getLogger(__name__)

# A black-box test of a web app is Exploit Public-Facing Application.
TECHNIQUE = "T1190"
SCAN_MODES = ("quick", "standard", "deep")

# A handle is a uuid4 hex this tool picked: anything else never becomes a path.
_HANDLE = re.compile(r"^[0-9a-f]{32}$")

# Strix's reports are model-written text, capped as Atomic and Caldera cap theirs.
MAX_REPORTS_BYTES = 8 * 1024 * 1024
MAX_WEAKNESSES = 200
MAX_TITLE_CHARS = 300
MAX_CHANGE_CHARS = 4000
MAX_ID_CHARS = 200

_PID_FILE = "strix.pid"
_META_FILE = "vigil-run.json"
_LOG_FILE = "strix.log"
_REPORT = "penetration_test_report.md"


def result(data: Any) -> List[types.TextContent]:
    return [
        types.TextContent(type="text", text=json.dumps(data, indent=2, default=str))
    ]


def _load_config() -> Dict[str, str]:
    config = resolve(STRIX)
    return {k: str(config.get(k) or "").strip() for k in (f.name for f in STRIX.fields)}


def _text(value: Any, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _runs_dir(config: Mapping[str, str]) -> Path:
    raw = config.get("runs_dir") or ""
    return Path(raw).expanduser() if raw else vigil_path("strix-runs")


def _url(target: str) -> Optional[str]:
    """The URL as sent, or https://<host> for a bare host; None for anything
    Strix could read as another kind of target (a path, a repo, a flag)."""
    if not target or re.search(r"\s", target):
        return None
    url = target if "://" in target else f"https://{target}"
    parts = urlsplit(url)
    return url if parts.scheme in ("http", "https") and parts.hostname else None


def _host(value: Any) -> str:
    """The host a report's target or endpoint names, lower-cased, or ""."""
    text = _text(value, 2000)
    if not text or text.startswith("/"):
        return ""
    try:
        return (urlsplit(text if "://" in text else f"//{text}").hostname) or ""
    except ValueError:
        return ""


def _path(endpoint: Any) -> str:
    """The endpoint's path alone, however the model wrote it: a URL,
    "host:port/path", "POST /path" or a bare path."""
    words = _text(endpoint, 2000).split()
    text = words[-1] if words else ""
    if "://" in text:
        text = text.split("://", 1)[1]
    if not text.startswith("/"):
        text = text[text.find("/") :] if "/" in text else ""
    return text.split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _stable_id(report: Mapping[str, Any]) -> str:
    """Strix's vuln-NNNN restarts each run, so the id is what was found where:
    CWE (or the normalised title), method and endpoint path."""
    cwe = re.search(r"\d+", _text(report.get("cwe"), 100))
    kind = f"cwe-{cwe.group()}" if cwe else _slug(_text(report.get("title"), 300))
    method = _slug(_text(report.get("method"), 20)) or "any"
    return f"strix:{kind}:{method}:{_path(report.get('endpoint'))}"[:MAX_ID_CHARS]


def _iso(stamp: Any) -> Optional[str]:
    # Strix writes "2026-12-26 10:00:00 UTC".
    text = _text(stamp, 64)
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).isoformat()
    return text or None


def weakness(report: Mapping[str, Any], handle: str, asked: str) -> Dict[str, Any]:
    """One Strix report in the published weakness shape. A host other than the
    one asked is reported as is, so Vigil's weakness.unlisted_target fires."""
    target = _host(report.get("target")) or _host(report.get("endpoint")) or asked
    proven = bool(
        _text(report.get("poc_script_code"), 1) or _text(report.get("evidence"), 1)
    )
    return {
        "id": _stable_id(report),
        "target": target,
        "proven": proven,
        "title": _text(report.get("title"), MAX_TITLE_CHARS),
        "change": _text(report.get("remediation_steps"), MAX_CHANGE_CHARS),
        "steps": [
            {
                "id": f"{handle}/{_text(report.get('id'), 64)}",
                "technique_id": TECHNIQUE,
                "hostname": target,
                "started_at": _iso(report.get("timestamp")),
                "exit": 0 if proven else None,
            }
        ],
    }


def _reports(run: Path) -> List[Dict[str, Any]]:
    reports: List[Dict[str, Any]] = []
    for path in sorted(run.glob("strix_runs/*/vulnerabilities.json")):
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_REPORTS_BYTES + 1)
            if len(raw) > MAX_REPORTS_BYTES:
                continue
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (OSError, ValueError):
            continue  # mid-write or unreadable: the next read picks it up
        reports += (
            [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
        )
    return reports[:MAX_WEAKNESSES]


def _alive(run: Path) -> bool:
    """Whether the pid in the pid file is still this run's strix. A reused pid
    names another program, so its cmdline must carry this run's folder."""
    try:
        pid = int((run / _PID_FILE).read_text().strip())
    except (OSError, ValueError):
        return False
    try:
        os.waitpid(pid, os.WNOHANG)  # reap it if this server started it
    except (ChildProcessError, OSError):
        pass
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return str(run).encode() in cmdline


def read_run(run: Path, handle: str) -> Dict[str, Any]:
    try:
        meta = json.loads((run / _META_FILE).read_text())
    except (OSError, ValueError):
        meta = {}
    asked = str(meta.get("host") or "")
    done = not _alive(run)
    answer: Dict[str, Any] = {
        "weaknesses": [weakness(r, handle, asked) for r in _reports(run)],
        "handle": handle,
        "done": done,
    }
    if done and not list(run.glob(f"strix_runs/*/{_REPORT}")):
        answer["error"] = (
            f"Strix exited without writing its report; its log is {run / _LOG_FILE}"
        )
    return answer


def _instruction(url: str, host: str, allowed: Any) -> str:
    listed = allowed if isinstance(allowed, str) else ", ".join(map(str, allowed or []))
    return (
        f"Test only the web application at {url}. Send requests only to the host "
        f"{host}; do not scan, enumerate or contact any other host or domain, and "
        "do not search the internet. The targets the operator has listed for "
        f"testing are: {listed or host}. Report a vulnerability only with a "
        "working proof of concept."
    )


def _child_env(config: Mapping[str, str], run: Path) -> Dict[str, str]:
    """Built, not inherited: only what Strix needs, so no search, tracing or
    provider key in the backend's environment reaches it."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),  # noqa: ENV001
        "HOME": str(run),  # ~/.strix is this run's, never the operator's
        "LANG": "C.UTF-8",
        "STRIX_LLM": f"openai/{config['model']}",
        "LLM_API_BASE": get_settings().bifrost_url.rstrip("/") + "/v1",
        "LLM_API_KEY": "bifrost",  # Bifrost ignores it; its provider keys are its own
        "STRIX_TELEMETRY": "0",
        "STRIX_NO_UPDATE_CHECK": "1",
    }
    if config.get("docker_host"):
        env["DOCKER_HOST"] = config["docker_host"]
    return env


def start_run(args: Mapping[str, Any], config: Mapping[str, str]) -> Dict[str, Any]:
    target = str(args.get("target") or "").strip()
    url = _url(target)
    if url is None:
        return {"error": f"target {target!r} is not a hostname or http(s) URL"}
    if not config.get("path") or not config.get("model"):
        return {"error": "Strix not configured (missing path or model)"}
    mode = config.get("scan_mode") or ""
    if mode and mode not in SCAN_MODES:
        return {"error": f"scan_mode {mode!r} is not one of {', '.join(SCAN_MODES)}"}

    host = urlsplit(url).hostname or ""
    handle = uuid.uuid4().hex
    run = _runs_dir(config).resolve() / handle
    try:
        run.mkdir(parents=True, mode=0o700)
        (run / "cli-config.json").write_text('{"env": {}}')
        (run / "mcp-servers.json").write_text("[]")
        started_at = datetime.now(timezone.utc).isoformat()
        (run / _META_FILE).write_text(
            json.dumps({"target": url, "host": host, "started_at": started_at})
        )
    except OSError as exc:
        return {"error": f"the runs directory could not be written: {exc}"}
    argv = [
        config["path"],
        "-n",
        "-t",
        url,
        "--instruction",
        _instruction(url, host, args.get("allowed_targets")),
        "--config",
        str(run / "cli-config.json"),
        "--mcp-config",
        str(run / "mcp-servers.json"),
    ]
    if mode:
        argv += ["-m", mode]
    try:
        with (run / _LOG_FILE).open("wb") as log:
            proc = subprocess.Popen(
                argv,
                cwd=run,
                env=_child_env(config, run),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,  # outlives this call and this server
            )
    except OSError as exc:
        return {"error": f"Strix could not be started ({config['path']}): {exc}"}
    (run / _PID_FILE).write_text(str(proc.pid))
    return {"weaknesses": [], "handle": handle, "done": False}


def execute(arguments: Optional[dict], config: Mapping[str, str]) -> Dict[str, Any]:
    args = arguments or {}
    handle = str(args.get("handle") or "").strip()
    # A handle is always a read, even beside a target: never a second run.
    if handle:
        if not _HANDLE.match(handle):
            return {"error": f"handle {handle!r} is not a Strix test handle"}
        run = _runs_dir(config).resolve() / handle
        if not (run / _PID_FILE).is_file():
            return {"error": f"no Strix test has handle {handle}"}
        return read_run(run, handle)
    if not str(args.get("target") or "").strip():
        return {"error": "name a target to test, or the handle of a test to read"}
    return start_run(args, config)


async def handle_list_tools() -> List[types.Tool]:
    return [
        types.Tool(
            name="strix_test",
            description=(
                "Test one web application on a listed test target with Strix, an "
                "AI pentester that files a weakness only with a working proof of "
                "concept. A call with target starts the test and answers a handle "
                "with done: false; a test takes minutes, so call again with only "
                "handle until done is true. Each weakness carries a stable id, "
                "target, proven, title, change (the fix) and steps."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": (
                            "A listed test target, or a URL whose host is one "
                            "(e.g. http://shop.lab:3000). A bare host is tested "
                            "as https://<host>."
                        ),
                    },
                    "handle": {
                        "type": "string",
                        "description": (
                            "The handle an earlier answer gave. Pass it alone to "
                            "read that test's weaknesses."
                        ),
                    },
                    "allowed_targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Filled in by Vigil: the listed test targets.",
                    },
                },
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: Optional[dict]):
    if name == "strix_test":
        return result(await asyncio.to_thread(execute, arguments, _load_config()))
    return result({"error": f"Unknown tool: {name}"})


server = tool_server("strix", handle_list_tools, handle_call_tool)


async def main() -> None:
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
