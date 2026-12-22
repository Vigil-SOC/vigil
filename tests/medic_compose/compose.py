"""Render Vigil's Compose files the way Docker sees them, for the Medic checks.

`docker compose config` does the merging, profile filtering and interpolation,
so these tests check what Docker would run rather than a hand-rolled reading of
the YAML. It needs the Docker CLI with Compose v2, not a running daemon.

The environment is built from scratch: an operator's COMPOSE_FILE,
COMPOSE_PROFILES or a sourced .env must not change what the gate sees.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
COMPOSE_DIR = REPO / "infra" / "docker"
BASE = COMPOSE_DIR / "docker-compose.yml"
# Enabling Medic on Compose takes both this overlay and `--profile medic` (S6-1).
OVERLAY = COMPOSE_DIR / "medic" / "docker-compose.medic.yml"
ENABLE = REPO / "scripts" / "medic" / "enable-compose.sh"

MEDIC_SERVICES = ("medic", "medic-gateway", "medic-dockerproxy")
# C3 §4.4, shape C, split in two (S6-9). `backend` is on neither (R1).
# medic-net: Medic and the Vigil services whose ports it reads directly.
MEDIC_NET_MEMBERS = frozenset({"medic", "soc-daemon", "agent-worker", "agent-serve"})
# medic-private: Medic and its own gateway and Docker proxy, nothing of Vigil's.
MEDIC_PRIVATE_MEMBERS = frozenset(MEDIC_SERVICES)
MEDIC_NETWORKS = ("medic-net", "medic-private")
NOT_ON_MEDIC_NET = ("backend", "redis", "postgres", "bifrost")
# K1 §6 C6 and C3 §7 check 2: none of these in any Medic-side environment.
FORBIDDEN_ENV = (
    "AGENT_INTERNAL_TOKEN",
    "VIGIL_TOOLS_TOKEN",
    "DAEMON_WEBHOOK_TOKEN",
    "VIGIL_MEDIC_API_KEY",
    "VIGIL_MEDIC_GATEWAY_VIEWER_PASSWORD",
    "POSTGRES_PASSWORD",
)
# The three database passwords: files in the State Directory, as a documented install.
_PG_FILES = (
    ("POSTGRES_PASSWORD", "postgres_password"),
    ("POSTGRES_APP_PASSWORD", "postgres_app_password"),
    ("POSTGRES_AGENT_PASSWORD", "postgres_agent_password"),
)
_ENV_ASSIGN = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?(POSTGRES_PASSWORD|POSTGRES_APP_PASSWORD|POSTGRES_AGENT_PASSWORD)="
)

HAVE_COMPOSE = shutil.which("docker") is not None and (
    subprocess.run(
        ["docker", "compose", "version"], capture_output=True, check=False
    ).returncode
    == 0
)


class ComposeProjectRefused(RuntimeError):
    """A live suite was pointed at a Compose project it does not own."""


def compose_project(env_var: str, default: str) -> str:
    """Project name for one live suite, from its own variable or `default`.

    `docker compose` with no `-p` and no COMPOSE_PROJECT_NAME uses the directory
    of `infra/docker` (`docker`): docker-compose.yml has no top-level `name:`.
    That, and any name outside `medic-`, is a developer's stack.
    """
    return require_compose_project(os.environ.get(env_var, default))


def require_compose_project(name: str) -> str:
    if not name.startswith("medic-") or name == COMPOSE_DIR.name:
        raise ComposeProjectRefused(
            f"refusing Compose project {name!r}: "
            "need a medic- name other than the default project 'docker'"
        )
    return name


def refuse_checkout_db_passwords() -> None:
    """Stop a live suite that would call dc() or the full enable script.

    The wrapper always reads the checkout .env: a password there would be moved
    into the suite's throwaway home and lost with it.
    """
    path = REPO / ".env"
    if not path.is_file():
        return
    found = sorted(set(_ENV_ASSIGN.findall(path.read_text(encoding="utf-8"))))
    if found:
        raise RuntimeError(
            f"refusing to run: {path} sets {', '.join(found)}; "
            "move those values into the State Directory files and delete the .env lines"
        )


def write_postgres_password_files(home: Path, env: dict[str, str]) -> None:
    """The three owner-only files a documented install has, with this stack's values."""
    state = Path(env.get("VIGIL_DIR") or home / ".vigil")
    state.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state, 0o700)
    for key, name in _PG_FILES:
        path = state / name
        path.write_text(env[key], encoding="utf-8")
        os.chmod(path, 0o600)


def clean_env(home: Path, **extra: str) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home)}
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        if name in os.environ:
            env[name] = os.environ[name]
    # The CLI finds the Compose plugin (and its context) under the real config
    # dir, not the throwaway HOME.
    env["DOCKER_CONFIG"] = os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker"))
    # The compose file requires one (`${REDIS_PASSWORD:?}`); this environment is
    # built from scratch, so it never inherits an operator's.
    env["REDIS_PASSWORD"] = "medic-test-redis-password"
    # Same for the three database passwords (`${POSTGRES_*PASSWORD:?}`).
    env["POSTGRES_PASSWORD"] = "medic-test-postgres-owner-password"
    env["POSTGRES_APP_PASSWORD"] = "medic-test-postgres-app-password"
    env["POSTGRES_AGENT_PASSWORD"] = "medic-test-postgres-agent-password"
    env.update(extra)
    write_postgres_password_files(home, env)
    return env


def compose_cmd(
    *profiles: str, overlay: bool = True, files: tuple[Path, ...] = ()
) -> list[str]:
    cmd = ["docker", "compose", "--env-file", os.devnull, "-f", str(BASE)]
    if overlay:
        cmd += ["-f", str(OVERLAY)]
    for extra in files:
        cmd += ["-f", str(extra)]
    for profile in profiles:
        cmd += ["--profile", profile]
    return cmd


def render_raw(
    *profiles: str,
    home: Path,
    overlay: bool = True,
    base: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    cmd = compose_cmd(*profiles, overlay=overlay)
    if base is not None:
        # Same project directory, so relative paths and the project name resolve
        # exactly as they do for the real file.
        cmd[cmd.index(str(BASE))] = str(base)
        cmd[2:2] = ["--project-directory", str(COMPOSE_DIR)]
    return subprocess.run(
        [*cmd, "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=clean_env(home, **(env or {})),
        check=False,
    )


def render(*profiles: str, home: Path, overlay: bool = True, **kw) -> dict:
    done = render_raw(*profiles, home=home, overlay=overlay, **kw)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def networks_of(spec: dict) -> set[str]:
    return set(spec.get("networks") or {})


def env_of(spec: dict) -> dict[str, str]:
    return dict(spec.get("environment") or {})
