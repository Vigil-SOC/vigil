"""V2 + S9 on a running Compose stack: Off, Running, killed → Down, kept, back.

Opt-in (it builds the backend and Medic images and runs a stack for about 12
minutes):

    VIGIL_MEDIC_COMPOSE_LIVE=1 python -m pytest tests/medic_compose/test_last_seen_live.py

The real backend, Postgres, the upgrade one-shot, Redis, gateway and **Medic** (S9 serves
`GET /v1/status`; V2 ran this against a stub); V1's stubs for the rest
(`compose.v1.yml`). Real timings: one poll a minute, Down at 270 s (V2-2).

1. Flag off: the backend says ``off`` and writes no row.
2. `scripts/medic/enable-compose.sh`: the backend polls the real Medic through
   the gateway's inbound listener with the API key and says ``running``.
3. Medic stopped: ``down`` within 270 s of the kill, failure kind ``refused``.
4. The backend restarted: still ``down``, same ``first_failed_at``.
5. Medic started again: ``running``, the failure cleared, its restart counted.
Own project (`medic-s9`, or VIGIL_MEDIC_COMPOSE_PROJECT_S9), torn down at the
end; nothing outside it is touched.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tests.medic_compose.compose import ENABLE, HAVE_COMPOSE, REPO, compose_project
from tests.medic_compose.test_enable_live import INSTALL, OVERRIDE, Stack as EnableStack

# core.platform.medic_status.DOWN_AFTER_S, read from the source: this suite runs
# without Vigil's dependencies (medic.yml's Compose job), so it can't import it.
DOWN_AFTER_S = int(
    re.search(
        r"^DOWN_AFTER_S = (\d+)$",
        (REPO / "core" / "platform" / "medic_status.py").read_text(encoding="utf-8"),
        re.MULTILINE,
    ).group(1)
)
# One status sample = `docker exec backend python -c …` (a few seconds) + 3 s.
SAMPLE_SLACK_S = 10
PROJECT_ENV = "VIGIL_MEDIC_COMPOSE_PROJECT_S9"


class Stack(EnableStack):
    """Enable's stack on this suite's own project."""

    def __init__(self, home: Path) -> None:
        super().__init__(
            home,
            project=compose_project(PROJECT_ENV, "medic-s9"),
            files=(OVERRIDE,),
        )


pytestmark = [
    pytest.mark.integration,
    pytest.mark.slow,
    pytest.mark.skipif(
        os.environ.get("VIGIL_MEDIC_COMPOSE_LIVE") != "1",
        reason="live Compose test: set VIGIL_MEDIC_COMPOSE_LIVE=1",
    ),
    pytest.mark.skipif(not HAVE_COMPOSE, reason="needs Docker with Compose v2"),
]

STATUS = (
    "from core.storage.connection import init_database; "
    "init_database(); "
    "from core.platform.medic_last_seen import current_status; "
    "print(current_status().value)"
)
# The word GET /api/processes carries as `medic` (the same function it calls).
WORD = (
    "from core.storage.connection import init_database; "
    "init_database(); "
    "from core.platform.medic_last_seen import current_state_word; "
    "print(current_state_word())"
)
ROW = (
    "SELECT coalesce(last_seen_at::text, '-'), coalesce(first_failed_at::text, '-'), "
    "coalesce(failure_kind, '-'), coalesce(status_snapshot->>'state', '-') "
    "FROM medic_last_seen"
)
SNAPSHOT = "SELECT coalesce(status_snapshot::text, '-') FROM medic_last_seen"
# Medic's own C5 states (X2 `Status.state`); down/off/unknown are the backend's.
MEDIC_STATES = (
    "running",
    "degraded",
    "not_recording",
    "blind",
    "starting",
    "crash_looping",
)


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("medic-v2-home"))
    try:
        s.compose("build", "backend")
        s.compose("up", "-d", *INSTALL)
        s.wait(
            lambda: s.sql("SELECT count(*) FROM roles WHERE role_id = 'role-viewer'"),
            lambda out: out == "1",
        )
        yield s
    finally:
        s.compose("down", "-v", "--remove-orphans", medic=True, check=False)


def _status(stack) -> str:
    return stack.py("backend", STATUS)


def _log(stack, what: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {what}: {stack.sql(ROW)!r}", flush=True)


@pytest.fixture(scope="module")
def off(stack):
    stack.wait(lambda: _status(stack), lambda o: o == "off")
    time.sleep(70)  # past a poll interval: a poller would have written by now
    return {
        "status": _status(stack),
        "rows": stack.sql("SELECT count(*) FROM medic_last_seen"),
    }


@pytest.fixture(scope="module")
def running(stack, off):
    done = subprocess.run(
        [str(ENABLE)],
        env=stack.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=1800,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    status = stack.wait(lambda: _status(stack), lambda o: o == "running", timeout=180)
    _log(stack, "running")
    return status


@pytest.fixture(scope="module")
def killed(stack, running):
    stack.compose("stop", "medic", medic=True)
    t_kill = time.monotonic()
    # Postgres's clock, the one the status rule reads (V2-3), once Medic is gone.
    # TIMESTAMP (no zone), as the poller writes now() into last_seen_at.
    stopped_at = _ts(stack.sql("SELECT now()::timestamp::text"))
    stack.wait(lambda: _status(stack), lambda o: o == "down", timeout=420)
    elapsed = time.monotonic() - t_kill
    _log(stack, f"down after {elapsed:.0f}s")
    return {"elapsed": elapsed, "stopped_at": stopped_at, "row": stack.sql(ROW)}


def _ts(text: str) -> datetime:
    return datetime.fromisoformat(text.strip())


def test_flag_off_reads_off_and_writes_nothing(off) -> None:
    assert off == {"status": "off", "rows": "0"}


def test_enabled_reads_running_through_the_gateway(stack, running) -> None:
    _, failed, kind, state = stack.sql(ROW).split("|")
    assert (failed, kind) == ("-", "-")
    # The real Medic's own view, typed by the backend (V2-9): inside its 300 s
    # start-up grace or past it, and its agent-worker sensor reading (the stub
    # answers /readyz), so never blind, degraded or crash-looping here.
    assert state in MEDIC_STATES and state in ("starting", "running")
    # ...and it is the word the console's status line reads.
    assert stack.py("backend", WORD) == state
    # The agent sensor reads once the enable script has put the agents on
    # medic-net; the first poll can land while they are being recreated
    # (measured: can't see at +30 s, reporting from the next poll on).
    snap = stack.wait(
        lambda: json.loads(stack.sql(SNAPSHOT)),
        lambda s: s["sensors"]["cant_see"] == 0 and s["sensors"]["reporting"] >= 1,
        timeout=180,
    )
    assert re.fullmatch(r"mi_[0-9a-f]{16}", snap["instance_id"])
    assert snap["api_version"] in ("2.0", "2.1", "2.2", "2.3") and snap["cycle"] >= 0
    # S9-1: Medic listens only on medic-private, the gateway's network, never on
    # medic-net beside the agents (K1 §6 G3).
    medic_log = stack.compose("logs", "--no-color", "medic", medic=True).stdout
    assert re.search(r"listening on [0-9.]+:8470", medic_log), medic_log
    assert "listening on 0.0.0.0" not in medic_log
    probe = (
        "import socket\n"
        "try:\n"
        "    socket.create_connection(('medic', 8470), timeout=3)\n"
        "    print('open')\n"
        "except OSError as e:\n"
        "    print('closed', type(e).__name__)"
    )
    assert stack.py("agent-worker", probe, medic=True).startswith("closed")
    # The poll went backend -> gateway inbound -> Medic, with the key.
    logs = stack.compose("logs", "--no-color", "medic-gateway", medic=True).stdout
    assert '"dir": "inbound"' in logs or '"dir":"inbound"' in logs
    assert "/v1/status" in logs


def test_killed_medic_reads_down_within_270_s(killed) -> None:
    # Down begins at the last answer + DOWN_AFTER_S. Measured on Postgres's
    # clock against the moment Medic was gone, that must be within 270 s.
    last_seen = _ts(killed["row"].split("|")[0])
    down_at = last_seen + timedelta(seconds=DOWN_AFTER_S)
    assert DOWN_AFTER_S == 270
    assert down_at - killed["stopped_at"] <= timedelta(seconds=270), killed
    # And the backend really reads Down then: observed on the wall clock, late
    # by at most one sample (a `docker exec python` start-up plus the 3 s wait).
    assert killed["elapsed"] <= 270 + SAMPLE_SLACK_S, killed
    _, failed, kind, _ = killed["row"].split("|")
    assert failed != "-" and kind == "refused"


def test_a_backend_restart_keeps_the_state(stack, killed) -> None:
    before = stack.sql(ROW)
    stack.compose("restart", "backend", medic=True)
    stack.wait(lambda: _status(stack), lambda o: o in ("down", "unknown", "running"))
    assert _status(stack) == "down"
    assert stack.sql(ROW).split("|")[1] == before.split("|")[1]  # first_failed_at


def test_medic_back_reads_running_and_clears_the_failure(stack, killed) -> None:
    stack.compose("start", "medic", medic=True)
    stack.wait(lambda: _status(stack), lambda o: o == "running", timeout=180)
    _log(stack, "recovered")
    _, failed, kind, _ = stack.sql(ROW).split("|")
    assert (failed, kind) == ("-", "-")
    # Medic knows it was stopped and started again (C5 §5.4 card fields).
    snap = json.loads(stack.sql(SNAPSHOT))
    assert snap["restarts_24h"] >= 1
    assert snap["last_exit"]["reason"] == "clean"


def test_the_api_key_is_in_no_log(stack, killed) -> None:
    key = stack.secret("api_key")
    logs = stack.compose("logs", "--no-color", medic=True).stdout
    assert key not in logs
