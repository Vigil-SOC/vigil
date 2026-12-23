"""Launch resolution and per-server identities for the runner's catalog.

``command``/``args``/``cwd``/``env`` come from the runner's own
``mcp-config.json``, read raw: ``MCPService.servers`` has already substituted
``${VAR}`` against this process's environment, which here holds the runner's
token and none of the server's credentials. MCPService supplies only the
interpreter, the substitution and the baked-launch rewrite.

Run as ``python -m services.mcp_runner.catalog <state-dir>`` at image build to
create the per-server ``HOME`` dirs and the name→uid map beside them, so the
supervisor needs no ``CHOWN`` capability at runtime.
"""

from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List

import core.integrations.mcp.service as _service
from core.integrations._base.aws_profile import PYTHON
from core.integrations.mcp.child_env import (
    PROXY_ENV_NAMES,
    aws_pointer_env,
    ca_bundle_env,
    proxy_env,
)
from core.integrations.mcp.packaged import installed_launch
from core.integrations.mcp.service import MCPService

UID_BASE = 10001
UID_MAP = "uids.json"
# An instance (#5353) runs as a uid of its own, reserved on first start and
# kept in INSTANCE_UID_MAP, with its HOME under INSTANCE_DIR. That dir is
# root:INSTANCE_GID 1731: only the mkdir that makes an instance's HOME holds
# the group, so may create there; any uid may pass through to its own HOME
# (0700), none may list, and the sticky bit keeps each HOME its owner's.
INSTANCE_DIR = ".instances"
INSTANCE_UID_MAP = "instance-uids.json"
INSTANCE_GID = 19999
INSTANCE_UID_BASE = 20000
INSTANCE_UID_SLOTS = 40000
# Each server's TMPDIR, inside its HOME: a shared /tmp lets servers plant
# files for each other.
TMP_DIR = "tmp"


@contextmanager
def _no_secret_fallback():
    """Keep ``_substitute_env_vars`` to the env it is given.

    Its fallback, ``get_secret``, would read this process's own environment
    (the runner's token) and probe a secret store the runner must not have.
    """
    saved = _service.get_secret, _service.owned_values
    _service.get_secret = lambda key, default=None: None
    # Nor the integrations' settings: those reach the runner in request_env.
    _service.owned_values = lambda name, instance_of=None: {}
    try:
        yield
    finally:
        _service.get_secret, _service.owned_values = saved


@dataclass(frozen=True)
class Launch:
    command: str
    args: List[str]
    cwd: str
    env: Dict[str, str]


def read_entries(root: Path) -> Dict[str, dict]:
    raw = json.loads((Path(root) / "mcp-config.json").read_text())["mcpServers"]
    # String values are the file's _comment_* section headers. A url entry is
    # reached by the backend itself: nothing to launch, no uid.
    return {k: v for k, v in raw.items() if isinstance(v, dict) and "url" not in v}


class Catalog:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.entries = read_entries(self.root)
        stub = SimpleNamespace(get_mcp_env_vars=lambda: {})
        with _no_secret_fallback():
            self._service = MCPService(
                project_root=self.root,
                integration_bridge=stub,
                detection_rules=stub,
                declared_sources=lambda: {},
            )

    def __contains__(self, name: str) -> bool:
        return name in self.entries

    def names(self) -> List[str]:
        return sorted(self.entries)

    def launch(self, name: str, request_env: Dict[str, str], home: str) -> Launch:
        entry = self.entries[name]
        root = str(self.root)
        # The declared env may build on ${HOME}; that is the server's own HOME.
        source = {**request_env, "HOME": home}

        def sub(value: str) -> str:
            with _no_secret_fallback():
                return self._service._substitute_env_vars(value, source)

        command = entry.get("command", "python")
        if command in ("python", "python3"):
            command = str(self._service.python_exe)
        cwd = entry.get("cwd", root).replace("${workspaceFolder}", root)
        command, args = installed_launch(
            command, [sub(str(a)) for a in entry.get("args") or []]
        )
        own = {
            k: sub(str(v))
            for k, v in (entry.get("env") or {}).items()
            if not k.startswith("_")
        }
        # What the backend sent wins over the catalog's defaults.
        own.update(request_env)
        # The runner's proxy is the floor: a proxy name the entry or request
        # sets drops both forwarded spellings, so NO_PROXY and no_proxy agree.
        overridden = {k.upper() for k in own if k in PROXY_ENV_NAMES}
        env = {k: v for k, v in proxy_env().items() if k.upper() not in overridden}
        # The Security Lake, aws-security, aws-mcp and OpenSearch servers sign in with the runner's own
        # AWS chain (instance role, IRSA, Pod Identity, a mounted config):
        # pointers only, never keys.
        env.update(aws_pointer_env(name))
        env.update(own)
        if PYTHON in env:
            # The bridge profile (aws-security, aws-mcp) runs under this image's interpreter.
            env[PYTHON] = str(self._service.python_exe)
        env.update(ca_bundle_env())
        env.update(HOME=home, PYTHONPATH=root, TMPDIR=str(Path(home) / TMP_DIR))
        return Launch(command, args, cwd, env)


def assign_uids(names: List[str]) -> Dict[str, int]:
    # By sorted position, so a new entry shifts every uid after it. Safe while
    # the HOMEs are baked into the image; not if they move to a volume.
    return {name: UID_BASE + i for i, name in enumerate(sorted(names))}


def load_uids(state_dir: Path) -> Dict[str, int]:
    path = Path(state_dir) / UID_MAP
    return json.loads(path.read_text()) if path.exists() else {}


def provision(state_dir: Path, names: List[str]) -> Dict[str, int]:
    """One 0700 HOME per server, owned by its uid, the map beside them, and
    the dir instances' HOMEs are made in."""
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir.chmod(0o755)
    uids = assign_uids(names)
    for name, uid in uids.items():
        home = state_dir / name
        for path in (home, home / TMP_DIR):
            path.mkdir(exist_ok=True)
            os.chown(path, uid, uid)
            path.chmod(0o700)
    instances = state_dir / INSTANCE_DIR
    instances.mkdir(exist_ok=True)
    os.chown(instances, 0, INSTANCE_GID)
    instances.chmod(0o1731)
    (state_dir / UID_MAP).write_text(json.dumps(uids, indent=2, sort_keys=True))
    return uids


if __name__ == "__main__":
    names = sorted(read_entries(Path(__file__).resolve().parents[2]))
    print(json.dumps(provision(Path(sys.argv[1]), names), sort_keys=True))
