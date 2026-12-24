#!/usr/bin/env python3
# Gates that the eval's read_case_shell (TypeScript, services/agent/eval/case-shell.ts)
# fails and answers as production's does (Python, core/agents/tool_registry.py). The eval
# keeps a copy of the tool; a copy that fails in another kind teaches the agent a failure
# the product never gives it (#6278).
#
# It RUNS both on the same calls and compares them to each other: the failure kind, or
# else the answer's keys and values. Production runs for real against a stub sidecar
# started here; only its database reads are patched. It holds calls only, never expected
# kinds, so a kind changed in both passes without editing this file. Detail text is not
# compared. The sidecar's answers are canned to what bash prints for the command; the
# stub stands in for the sidecar, not for the comparison.
#
# The timeout call runs the eval's real 10 s bash limit (all calls run together).
# Needs `pip install -r requirements.lock` and `npm ci` in services/agent. Run from anywhere.

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "services" / "agent"
DRIVER = ROOT / "scripts" / "case_shell_agreement_driver.mts"
sys.path.insert(0, str(ROOT))

# The run's own case, and an id the database has no case for.
OWN_CASE = "case-own-1"
UNKNOWN_CASE = "case-nobody"

# What the sidecar answers per command: the JSON shape of services/agent/shell.ts's /run.
SIDECAR = {
    "echo hello": {"exit_code": 0, "stdout": "hello\n", "stderr": "", "stdout_bytes": 6, "truncated": False},
    "echo oops >&2; exit 3": {"exit_code": 3, "stdout": "", "stderr": "oops\n", "stdout_bytes": 0, "truncated": False},
    "head -c 9000 /dev/zero | tr '\\0' a": {"exit_code": 0, "stdout": "a" * 8000, "stderr": "", "stdout_bytes": 9000, "truncated": True},
    "sleep 30": {"timed_out": True, "timeout_ms": 30000, "exit_code": None, "stdout": "", "stderr": "", "stdout_bytes": 0, "truncated": False},
}

# (what the call is, its args)
CALLS: list[tuple[str, dict]] = [
    ("a normal command", {"command": "echo hello", "case_id": OWN_CASE}),
    ("a normal command, case_id omitted", {"command": "echo hello"}),
    ("a non-zero exit", {"command": "echo oops >&2; exit 3", "case_id": OWN_CASE}),
    ("output past the cap", {"command": "head -c 9000 /dev/zero | tr '\\0' a", "case_id": OWN_CASE}),
    ("a command past its limit", {"command": "sleep 30", "case_id": OWN_CASE}),
    ("an empty command", {"command": "", "case_id": OWN_CASE}),
    ("a blank command", {"command": "  \n", "case_id": OWN_CASE}),
    ("no command", {"case_id": OWN_CASE}),
    ("an unknown case", {"command": "echo hello", "case_id": UNKNOWN_CASE}),
]


class Sidecar(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        data = json.dumps(SIDECAR[body["command"]]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: object) -> None:
        pass


def show(answer: dict) -> str:
    # A long stdout would drown the report: long strings are cut.
    cut = lambda v: f"{v[:40]}... ({len(v)} chars)" if isinstance(v, str) and len(v) > 40 else v
    return json.dumps({k: {n: cut(v) for n, v in x.items()} if isinstance(x, dict) else x for k, x in answer.items()})


def run_eval() -> dict:
    exe = AGENT / "node_modules" / ".bin" / "tsx"
    if not exe.exists():
        sys.exit(f"case-shell agreement: {exe} is missing; run `npm ci` in services/agent first")
    payload = {"own_case": OWN_CASE, "calls": [args for _, args in CALLS]}
    done = subprocess.run([str(exe), str(DRIVER)], cwd=AGENT, input=json.dumps(payload), capture_output=True, text=True)
    try:
        return json.loads(done.stdout)
    except ValueError:
        sys.exit(f"case-shell agreement: the eval driver failed to run\n{done.stdout}\n{done.stderr}")


async def run_production(args: dict) -> dict:
    from core.agents.mcp_tools import MCPFailure
    from core.agents.tool_registry import _read_case_shell

    async def view(case_id: str):
        return None if case_id == UNKNOWN_CASE else b"view"

    # No database: the run's case and the case view are the two reads patched.
    with mock.patch("core.memory.recall._run_case", lambda claims: OWN_CASE), mock.patch("core.cases.case_view.render_case_view", view):
        try:
            return {"row": await _read_case_shell(dict(args))}
        except MCPFailure as failure:
            return {"failure": failure.kind}


def main() -> int:
    server = HTTPServer(("127.0.0.1", 0), Sidecar)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["SHELL_URL"] = f"http://127.0.0.1:{server.server_port}"
    os.environ.pop("SHELL_SOCKET", None)
    os.environ.pop("SHELL_TOKEN", None)
    # Importing the tool loads auth, which fails closed without the key ring's secret;
    # a throwaway one keeps it from reaching the secret store or a real key.
    os.environ.setdefault("JWT_SECRET_KEY", "case-shell-agreement-check-not-a-secret")
    try:
        from core.auth.tool_principal import current_claims

        if current_claims() is not None:
            sys.exit("case-shell agreement: current_claims() is set outside a request; the run's case is patched on that")
        production = [asyncio.run(run_production(args)) for _, args in CALLS]
    except ImportError as error:
        sys.exit(f"case-shell agreement: production would not import ({error}); run `pip install -r requirements.lock`")
    finally:
        server.shutdown()

    # The text the eval lays out in comments.json is production's, word for word.
    from core.cases.case_view import COMMENTS_ABOUT, README

    shell = (AGENT / "eval" / "case-shell.ts").read_text()
    lines = README.splitlines(keepends=True)
    start = next(i for i, line in enumerate(lines) if line.startswith("  comments.json"))
    readme = "".join(lines[start : start + 3])
    for what, text in (("comments.json's about text", json.dumps(COMMENTS_ABOUT, ensure_ascii=False)), ("README's comments.json lines", readme)):
        if text not in shell:
            print(f"case-shell agreement: the eval's {what} differs from production's (core/cases/case_view.py)")
            return 1

    ts = run_eval()
    if ts["missing"]:
        print("case-shell agreement: an entry point the check reaches the eval through has moved\n")
        print("\n".join(f"  eval: {name}" for name in ts["missing"]))
        print("\nUpdate ENTRY in scripts/case_shell_agreement_driver.mts to where it lives now.")
        return 1

    failures = []
    for (what, args), eval_answer, prod in zip(CALLS, ts["answers"], production):
        if "failure" in prod or "failure" in eval_answer:
            same = prod.get("failure") == eval_answer.get("failure")
        else:
            # Same keys, same values: the row the agent reads.
            same = prod["row"] == eval_answer["row"]
        if not same:
            failures.append(f"  [{what}] {json.dumps(args)}\n      eval      : {show(eval_answer)}\n      production: {show(prod)}")

    versions = f"node {ts['node']}, python {sys.version.split()[0]}"
    if failures:
        print(f"case-shell agreement: FAIL, {len(failures)} of {len(CALLS)} calls differ between the eval and production ({versions})\n")
        print("\n".join(failures))
        print(
            "\nThe eval's read_case_shell (services/agent/eval/case-shell.ts) must fail in the kind, and answer"
            "\nwith the row, that production's (core/agents/tool_registry.py _read_case_shell) does."
            "\nMake the same change in the eval. Detail text is not compared."
        )
        return 1

    print(f"case-shell agreement: ok ({len(CALLS)} calls; {versions})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
