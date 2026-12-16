"""The nightly run-endings check: how a run ends, from state rather than timing.

    python -m tests.run_endings.run --out run-endings-out

Brings up the stack (stack.py) with the daemon's loop and stale_threshold at their
floors, then runs seven scenarios. Each writes the state it is about, in the stores a
run leaves rows in (workflow_runs, investigations, the record in agent_events, the
lease), asks the code under test to act, and polls for what it must have done. No
model is called and no run is raced: a run's terminal is written, never produced.

1. sealed: a terminal in the record while both rows stay live, then a stop and a
   supervision pass. And a live run whose worker never answers a stop.
2. dropped report: the bridge refuses the worker's report; the record's terminal is
   delivered by the supervision pass.
3. restart: the orchestrator restarts mid-run and ends nothing.
4. unreadable record: no run changes while the agent service cannot be read, however
   far past stale_threshold; its status says so.
5. no worker: with the workers stopped, an untaken run past stale_threshold waits.
6. runs with no investigation (a hunt, a shadow adjudicate run) that no worker holds
   are ended as untaken, and so are they in 4 and 5 once readable or taken again;
   an investigation's own run is ended once, and a chat is left alone.
7. wall: a held run past its record's wall budget plus stale_threshold is ended.

After every scenario, and again once all have run, the stores must agree, each run
holds one terminal, the delivered ending is whole, nothing is marked twice and no run
is live that should have ended or ended that should have waited. The run fails when
a scenario's expectation does not hold or the stack does not come up.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from tests.run_endings.stack import RunEndingStack
from tests.scale.stack import StackFailed

STALE = 120  # stale_threshold's floor
PASS_S = 5  # the daemon's supervision pass: loop_interval (10) / 2
LOST_EVERY_S = 60  # how often it delivers the record's terminals
STATUS = {"completed": "completed", "aborted": "cancelled", "failed": "failed"}
INVESTIGATION = {"completed": "completed", "aborted": "failed", "failed": "failed"}


class Check:
    def __init__(self, name: str) -> None:
        self.name = name
        self.failed: list[str] = []
        self.noted: list[str] = []

    def expect(self, ok: object, what: str) -> bool:
        if not ok:
            self.failed.append(what)
            print(f"  FAIL {what}", flush=True)
        return bool(ok)


def until(what: str, ready, timeout: float, every: float = 3.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if ready():
                return True
        except (OSError, StackFailed, ValueError, KeyError):
            pass
        time.sleep(every)
    print(f"  gave up waiting for {what} after {timeout:.0f} s", flush=True)
    return False


def status(stack: RunEndingStack) -> dict:
    code, body = stack.call("GET", "/api/orchestrator/status")
    return body if code == 200 and isinstance(body, dict) else {}


def finished(stack: RunEndingStack, inv: str) -> bool:
    look = stack.look(inv)
    return (look["run"] or {}).get("status") != "running" and (
        look["investigation"] or {}
    ).get("status") in ("completed", "failed")


# What "ended" means in every store, for a run whose terminal said ``outcome``.
def ended(
    c: Check, stack: RunEndingStack, inv: str, outcome: str, cause: str | None = None,
    summary: str = "",
) -> dict:
    until(f"{inv} to end", lambda: finished(stack, inv), 240)
    look = stack.look(inv)
    run, row, terminal = look["run"] or {}, look["investigation"] or {}, look["terminal"] or {}
    c.expect(look["terminals"] == 1, f"{inv}: {look['terminals']} terminals in the record, not 1")
    c.expect(terminal.get("outcome") == outcome,
             f"{inv}: the record ended {terminal.get('outcome')}, not {outcome}")
    c.expect(terminal.get("stop_cause") == cause,
             f"{inv}: the record's cause is {terminal.get('stop_cause')}, not {cause}")
    c.expect(run.get("status") == STATUS[outcome],
             f"{inv}: workflow_runs says {run.get('status')}, the record {outcome}")
    c.expect(row.get("status") == INVESTIGATION[outcome],
             f"{inv}: investigations says {row.get('status')}, the record {outcome}")
    # Whole: the delivery carried the record's ending into the row, and finished.
    c.expect(run.get("outcome") == outcome, f"{inv}: row outcome {run.get('outcome')}")
    c.expect(run.get("stop_cause") == cause, f"{inv}: row stop_cause {run.get('stop_cause')}")
    c.expect(run.get("reason") == terminal.get("reason"),
             f"{inv}: row reason {run.get('reason')!r} is not the record's {terminal.get('reason')!r}")
    c.expect((run.get("result_summary") or "") == summary,
             f"{inv}: row summary {run.get('result_summary')!r}, not {summary!r}")
    c.expect(run.get("delivery") == "done", f"{inv}: delivery is {run.get('delivery')}")
    c.expect(run.get("finished_at"), f"{inv}: no finished_at")
    return look


# Still the run's worker's to finish: no ending anywhere, every row live.
def waiting(c: Check, stack: RunEndingStack, inv: str, why: str) -> None:
    look = stack.look(inv)
    run, row = look["run"] or {}, look["investigation"] or {}
    c.expect(look["terminals"] == 0, f"{inv}: ended in the record ({why})")
    c.expect(run.get("status") == "running" and not run.get("finished_at"),
             f"{inv}: workflow_runs says {run.get('status')} ({why})")
    c.expect(row.get("status") == "executing",
             f"{inv}: investigations says {row.get('status')} ({why})")


# A run with no investigation, ended as ``ended`` asks of an investigation's.
def run_ended(
    c: Check, stack: RunEndingStack, rid: str, outcome: str, cause: str | None,
) -> dict:
    until(f"{rid} to end", lambda: (stack.look_run(rid)["run"] or {}).get("status") != "running", 240)
    look = stack.look_run(rid)
    run, terminal = look["run"] or {}, look["terminal"] or {}
    c.expect(look["terminals"] == 1, f"{rid}: {look['terminals']} terminals in the record, not 1")
    c.expect(terminal.get("outcome") == outcome and terminal.get("stop_cause") == cause,
             f"{rid}: the record ended {terminal.get('outcome')}/{terminal.get('stop_cause')}, "
             f"not {outcome}/{cause}")
    c.expect(run.get("status") == STATUS[outcome], f"{rid}: workflow_runs says {run.get('status')}")
    until(f"{rid} to be delivered", lambda: stack.look_run(rid)["run"]["delivery"] == "done", 150)
    look = stack.look_run(rid)
    run = look["run"] or {}
    c.expect(run.get("delivery") == "done", f"{rid}: delivery is {run.get('delivery')}")
    c.expect(run.get("reason") == terminal.get("reason"), f"{rid}: row reason {run.get('reason')!r}")
    c.expect(run.get("finished_at"), f"{rid}: no finished_at")
    return look


def run_waiting(c: Check, stack: RunEndingStack, rid: str, why: str) -> None:
    look = stack.look_run(rid)
    run = look["run"] or {}
    c.expect(look["terminals"] == 0, f"{rid}: ended in the record ({why})")
    c.expect(run.get("status") == "running" and not run.get("finished_at"),
             f"{rid}: workflow_runs says {run.get('status')} ({why})")


def sealed(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """A terminal in the record with both rows live; a stop and a supervision pass."""
    inv = "RE-SEALED"
    stack.seed(inv)
    stack.seal(inv, "completed", "sealed before any row followed", "the sealed report")
    code, body = stack.call("POST", f"/api/orchestrator/investigations/{inv}/kill")
    c.expect(code == 409, f"{inv}: a stop on a sealed run answered {code}, not 409 {str(body)[:200]}")
    settled[inv] = ended(c, stack, inv, "completed", None, "the sealed report")

    # A live run whose worker never answers: the stop asks, and the pass ends it.
    inv = "RE-STOPPED"
    stack.seed(inv, held=True)
    code, body = stack.call("POST", f"/api/orchestrator/investigations/{inv}/kill")
    c.expect(code == 200, f"{inv}: a stop answered {code} {str(body)[:200]}")
    settled[inv] = ended(c, stack, inv, "aborted", "operator_stop")
    stack.release(inv)


def dropped(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """The worker sealed its terminal and its report never arrived."""
    inv = "RE-DROPPED"
    rid = stack.seed(inv)
    stack.seal(inv, "completed", "the report was dropped", "the dropped report")
    code, _ = stack.call(
        "POST", f"/internal/runs/{rid}/terminal",
        {"outcome": "completed", "reason": "the report was dropped"}, bearer="refused",
    )
    c.expect(code in (401, 403, 503), f"{inv}: the bridge took a report with a bad token ({code})")
    settled[inv] = ended(c, stack, inv, "completed", None, "the dropped report")


def restarted(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """The orchestrator restarts mid-run: nothing ends, and the run still finishes."""
    inv = "RE-RESTART"
    stack.seed(inv, held=True)

    def activity() -> str:
        return stack.sql(
            f"SELECT coalesce(last_activity_at::text, '') FROM investigations WHERE investigation_id = '{inv}'"
        )

    until("the daemon's first read of the run", lambda: activity() != "", 90)
    before = activity()
    stack.compose("restart", "soc-daemon")
    stack.intake_port = stack.port("soc-daemon", 8081)
    until("the daemon back", lambda: _health(stack), 120)
    # Its first passes after the restart read the record again, and change nothing.
    until("the daemon's pass after the restart", lambda: activity() > before, 90)
    waiting(c, stack, inv, "the orchestrator restarted")
    stack.seal(inv, "completed", "finished after the restart", "the report after a restart")
    settled[inv] = ended(c, stack, inv, "completed", None, "the report after a restart")


def _health(stack: RunEndingStack) -> bool:
    from tests.scale.stack import _status

    return _status(stack.intake_port, "GET", "/health") == 200


def unreadable(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """The record cannot be read: no run changes, however long past stale_threshold."""
    inv = "RE-UNREADABLE"
    stack.compose("stop", "agent-serve")
    # An untaken run, older than stale_threshold, with workers running: the unheld
    # rule would end it the moment the record could be read.
    stack.seed(inv, opened=True)
    rid = stack.seed_run("RE-UNREADABLE-RUN", "compose")
    until("the status to say the record is unreadable",
          lambda: status(stack).get("record_unreadable") is True, 90)
    found = status(stack)
    c.expect(found.get("record_unreadable") is True,
             f"the status says record_unreadable={found.get('record_unreadable')}, serve is down")
    c.expect((found.get("workers_running") or 0) >= 1,
             f"workers_running={found.get('workers_running')}: the worker should be running")
    time.sleep(STALE // 2)  # many passes
    waiting(c, stack, inv, "the record is unreadable")
    run_waiting(c, stack, rid, "the record is unreadable")
    stack.compose("up", "-d", "--no-deps", "agent-serve")
    until("the record to read again",
          lambda: status(stack).get("record_unreadable") is False, 120)
    # Readable again and still nobody took it: now it is ended, as untaken.
    settled[inv] = ended(c, stack, inv, "failed", "no_worker")
    settled[f"run:{rid}"] = run_ended(c, stack, rid, "failed", "no_worker")


def no_worker(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """The workers are stopped: an untaken run waits, past stale_threshold."""
    inv = "RE-NOWORKER"
    stack.compose("stop", "agent-worker")
    until("the worker's presence to lapse",
          lambda: status(stack).get("workers_running") == 0, 150)
    c.expect(status(stack).get("workers_running") == 0,
             f"workers_running={status(stack).get('workers_running')} with the worker stopped")
    stack.seed(inv, opened=True)
    rid = stack.seed_run("RE-NOWORKER-RUN", "hunt", opened=False, age_s=200)
    end = time.monotonic() + STALE + 30
    while time.monotonic() < end:  # past stale_threshold, checked all the way
        waiting(c, stack, inv, "no worker is running")
        run_waiting(c, stack, rid, "no worker is running")
        if c.failed:
            return
        time.sleep(15)
    stack.compose("up", "-d", "--no-deps", "agent-worker")
    until("the worker back", lambda: (status(stack).get("workers_running") or 0) >= 1, 120)
    # Workers running for a full bound and still nobody took it: ended, as untaken.
    settled[inv] = ended(c, stack, inv, "failed", "no_worker")
    settled[f"run:{rid}"] = run_ended(c, stack, rid, "failed", "no_worker")


def run_unheld(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """Runs with only a workflow_runs row, which no worker holds, are ended; an
    investigation's own run is ended once, and a shadow adjudicate run is reached."""
    until("a worker running", lambda: (status(stack).get("workers_running") or 0) >= 1, 120)
    opened = stack.seed_run("RE-RUN-OPENED", "compose")  # a record, no lease
    unopened = stack.seed_run("RE-RUN-UNOPENED", "root_cause", opened=False, age_s=200)
    inv = "RE-OWN"
    stack.seed(inv, opened=False, age_s=200)
    shadow = stack.seed_run("RE-OWN-shadow", "adjudicate", opened=False, age_s=200, investigation=inv)
    chat = stack.seed_run("RE-RUN-CHAT", "chat", opened=False, age_s=200)
    for rid in (opened, unopened, shadow):
        settled[f"run:{rid}"] = run_ended(c, stack, rid, "failed", "no_worker")
    settled[inv] = ended(c, stack, inv, "failed", "no_worker")
    # A conversation has no ending to force.
    run_waiting(c, stack, chat, "chat is left alone")


def run_wall(stack: RunEndingStack, c: Check, settled: dict) -> None:
    """A held run past its record's wall budget plus stale_threshold is ended; one
    inside it, and one whose record grants no limit, are not."""
    over = stack.seed_run("RE-WALL-OVER", "investigate", held=True, age_s=900, max_wall_ms=60_000)
    inside = stack.seed_run("RE-WALL-INSIDE", "investigate", held=True, age_s=900, max_wall_ms=3_600_000)
    ungranted = stack.seed_run("RE-WALL-UNGRANTED", "compose", held=True, age_s=900)
    settled[f"run:{over}"] = run_ended(c, stack, over, "failed", "runtime_backstop")
    time.sleep(2 * PASS_S)
    run_waiting(c, stack, inside, "inside its wall budget")
    run_waiting(c, stack, ungranted, "its record grants no limit")


SCENARIOS = (sealed, dropped, restarted, unreadable, no_worker, run_unheld, run_wall)


def run_all(stack: RunEndingStack, only: list[str]) -> list[Check]:
    checks: list[Check] = []
    settled: dict[str, dict] = {}
    for scenario in SCENARIOS:
        if only and scenario.__name__ not in only:
            continue
        c = Check(scenario.__name__)
        checks.append(c)
        print(f"scenario {c.name}", flush=True)
        began = time.monotonic()
        try:
            scenario(stack, c, settled)
        except StackFailed as exc:
            c.expect(False, f"the stack failed under it: {exc}")
        c.noted.append(f"{time.monotonic() - began:.0f} s")
    # Later passes (the delivery pass runs each minute) re-mark nothing.
    c = Check("nothing re-marked")
    checks.append(c)
    time.sleep(LOST_EVERY_S + 15)
    for inv, then in settled.items():
        now = stack.look_run(inv[4:]) if inv.startswith("run:") else stack.look(inv)
        c.expect(now == then, f"{inv}: changed after it ended: {then} -> {now}")
    two = stack.sql(
        "SELECT count(*) FROM (SELECT run_id FROM agent_events WHERE kind = 'terminal' "
        "GROUP BY run_id HAVING count(*) > 1) t"
    )
    c.expect(two == "0", f"{two} runs hold more than one terminal")
    live = stack.sql(
        "SELECT count(*) FROM workflow_runs WHERE status IN ('running', 'paused') "
        "AND run_id IN (SELECT CAST(run_id AS text) FROM agent_events WHERE kind = 'terminal')"
    )
    c.expect(live == "0", f"{live} runs are live with a terminal in their record")
    return checks


def report(checks: list[Check], out: Path) -> bool:
    lines = ["# Run endings", "", "| Scenario | Result | Took |", "|---|---|---|"]
    for c in checks:
        lines.append(f"| {c.name} | {'red' if c.failed else 'green'} | {', '.join(c.noted)} |")
    for c in checks:
        if c.failed:
            lines += ["", f"## {c.name}", *[f"- {f}" for f in c.failed]]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    (out / "results.json").write_text(json.dumps(
        {c.name: {"failed": c.failed, "took": c.noted} for c in checks}, indent=2))
    print("\n".join(lines))
    return not any(c.failed for c in checks)


def dump_logs(stack: RunEndingStack, out: Path) -> None:
    for service in ("backend", "soc-daemon", "agent-worker", "agent-serve"):
        (out / f"{service}.log").write_text(stack.logs(service, tail="3000"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("run-endings-out"))
    parser.add_argument("--only", nargs="*", default=[], metavar="SCENARIO",
                        help="run just these (%s)" % ", ".join(f.__name__ for f in SCENARIOS))
    parser.add_argument("--keep", action="store_true", help="leave the stack running")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    stack = RunEndingStack()
    try:
        stack.start()
        stack.sign_in()
        stack.tune(loop_interval=2 * PASS_S, stale_threshold=STALE)
        green = report(run_all(stack, args.only), args.out)
        if not green:
            dump_logs(stack, args.out)
        return 0 if green else 1
    except Exception as exc:
        dump_logs(stack, args.out)
        if not isinstance(exc, (StackFailed, subprocess.SubprocessError)):
            raise
        print(f"run-endings check failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.keep:
            stack.stop(images=True)


if __name__ == "__main__":
    sys.exit(main())
