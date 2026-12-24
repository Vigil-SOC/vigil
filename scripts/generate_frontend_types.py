#!/usr/bin/env python3
"""Dump the FastAPI OpenAPI spec and generate frontend TypeScript types.

Does not start a server: uses ``app.openapi()``. Output is committed under
``clients/web/src/services/generated/`` — do not edit it by hand.

Also writes ``permissions.generated.ts``: for each route, the permissions its
declared gates (``require_permission``, ``require_person_permission``, router-
or route-level) require, so the console can ask the server's own table; and
which routes a hidden-identity caller (no ``entities.clear``) reaches: those not
behind the hidden-identity gate, and those marked covered (#6993).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "clients" / "web"
OUT_DIR = WEB / "src" / "services" / "generated"
OUT_FILE = OUT_DIR / "schema.d.ts"
PERMISSIONS_FILE = OUT_DIR / "permissions.generated.ts"
OPENAPI_TS = WEB / "node_modules" / ".bin" / "openapi-typescript"

# The spec must be a pure function of the source tree: regenerating on a
# developer's machine and in CI has to produce byte-identical output, or the
# CI diff check fails for reasons that have nothing to do with the API.
#
# Every one of these is assignment, not setdefault — an exported value in the
# caller's shell is exactly what we are defending against.
#
#   DEV_MODE / VIGIL_DISABLE_DOTENV — importing the app must not demand
#     JWT_SECRET_KEY or read a developer's .env. Neither changes the spec.
#   VIGIL_CONTEXT_PATH — prefixes *every* route (services/api/main.py), so a
#     non-empty value rewrites all of them and the diff is 100%.
#   DARKTRACE_ENABLED / CLOUDY_INGESTION_ENABLED — RouterMeta.enabled gates,
#     evaluated at mount time. When on, their webhook routes join the spec.
#   VIGIL_DIR — the State Directory holding the encrypted secrets store, and so
#     the POSTGRESQL_CONNECTION_STRING that DatabaseConfig prefers. Pointed at an
#     empty temp dir together with an unusable POSTGRES_* target because
#     cloudy_ingestion_enabled() consults system_config in the database before
#     falling back to its setting: without this the spec depends on the contents
#     of whatever instance the developer happens to have running.
_STATE_DIR = tempfile.mkdtemp(prefix="vigil-openapi-")
os.environ.update(
    {
        "DEV_MODE": "true",
        "VIGIL_DISABLE_DOTENV": "1",
        "VIGIL_CONTEXT_PATH": "",
        "DARKTRACE_ENABLED": "false",
        "CLOUDY_INGESTION_ENABLED": "false",
        "VIGIL_DIR": _STATE_DIR,
        # Refused, not filtered: a closed port fails immediately, where an
        # unroutable host would stall the dump on a connect timeout.
        "POSTGRES_HOST": "127.0.0.1",
        "POSTGRES_PORT": "1",
    }
)


def _stable_operation_ids(spec: dict) -> None:
    """Rewrite operationIds from path+method.

    FastAPI derives the id from the Python function. A catch-all that handles
    several verbs therefore collides, and *which* verb FastAPI stamps on the
    shared id is not stable across ``app.openapi()`` calls — CI regen would
    flake. Path+method is unique and deterministic.
    """
    for path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        slug = path.strip("/").replace("/", "_").replace("{", "").replace("}", "")
        for method, op in methods.items():
            if not isinstance(op, dict) or "operationId" not in op:
                continue
            op["operationId"] = f"{method}_{slug}"


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _gates(dependant, method: str):
    """Each gate under a dependant, as the alternatives that satisfy it."""
    for sub in dependant.dependencies:
        permission = getattr(sub.call, "permission", None)
        # An unsafe_only gate lets the safe methods through.
        if permission and not (
            getattr(sub.call, "unsafe_only", False) and method in _SAFE_METHODS
        ):
            yield sorted({permission, *getattr(sub.call, "either", ())})
        yield from _gates(sub, method)


def _behind_hidden_gate(dependant) -> bool:
    return any(
        getattr(sub.call, "hidden_identity_gate", False) or _behind_hidden_gate(sub)
        for sub in dependant.dependencies
    )


def hidden_open(ctx) -> bool:
    """Whether a caller without entities.clear reaches this route."""
    return getattr(
        ctx.original_route.endpoint, "hidden_identity_covered", False
    ) or not _behind_hidden_gate(ctx.dependant)


def route_gates(app):
    """Each API route and method with the gates it declares: (context, METHOD, gates).

    ``app.routes`` holds lazy included routers, not flat routes: FastAPI's own
    ``iter_route_contexts`` flattens them with their router-level dependencies.
    A route is held only if every gate is; a gate is met by any of its alternatives.
    """
    from fastapi.routing import APIRoute, iter_route_contexts

    for ctx in iter_route_contexts(app.routes):
        if isinstance(ctx.original_route, APIRoute):
            for method in sorted(ctx.methods or ()):
                gates = sorted({tuple(g) for g in _gates(ctx.dependant, method)})
                yield ctx, method, [list(g) for g in gates]


def _route_permissions(app, spec: dict) -> tuple[dict[str, list[list[str]]], list[str]]:
    """``"<method> <path>"`` to the gates the route declares, for the routes in the
    spec, and the routes a hidden-identity caller reaches."""
    table: dict[str, list[list[str]]] = {}
    hidden: set[str] = set()
    seen = 0
    for ctx, method, gates in route_gates(app):
        if method.lower() not in (spec["paths"].get(ctx.path_format) or {}):
            continue
        seen += 1
        key = f"{method.lower()} {ctx.path_format}"
        if gates:
            table[key] = gates
        if hidden_open(ctx):
            hidden.add(key)
    total = sum(len(ops) for ops in spec["paths"].values())
    if seen != total:  # a missed route would read as "no gate"
        raise SystemExit(f"walked {seen} routes, the spec has {total}")
    return dict(sorted(table.items())), sorted(hidden)


def _write_permissions(table: dict[str, list[list[str]]], hidden: list[str]) -> None:
    lines = [
        "// Generated by scripts/generate_frontend_types.py. Do not edit.",
        "//",
        "// What each route's declared gates require, keyed like `paths` in schema.d.ts:",
        "// `<method> <path>`. A route holds when every gate is met; a gate is met by",
        "// any one of its permissions. A route absent here declares no gate.",
        "export const ROUTE_PERMISSIONS: Record<string, readonly (readonly string[])[]> = {",
    ]
    for key, gates in table.items():
        lines.append(f"  {json.dumps(key)}: {json.dumps(gates)},")
    lines.append("}")
    lines += [
        "",
        "// The routes a caller without `entities.clear` reaches: those the hidden-identity",
        "// gate is not on, and those marked covered. Every other route refuses them.",
        "export const HIDDEN_IDENTITY_ROUTES: ReadonlySet<string> = new Set([",
        *(f"  {json.dumps(key)}," for key in hidden),
        "])",
    ]
    PERMISSIONS_FILE.write_text("\n".join(lines) + "\n")


def _dump_spec(path: Path) -> None:
    from services.api.main import app

    spec = app.openapi()
    _stable_operation_ids(spec)
    path.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n")
    _write_permissions(*_route_permissions(app, spec))


def main() -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    if not OPENAPI_TS.is_file():
        print(
            f"missing {OPENAPI_TS}; run `npm ci` in clients/web first",
            file=sys.stderr,
        )
        return 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
        spec_path = Path(tmp.name)

    try:
        _dump_spec(spec_path)
        subprocess.run(
            [str(OPENAPI_TS), str(spec_path), "-o", str(OUT_FILE)],
            check=True,
        )
    finally:
        spec_path.unlink(missing_ok=True)
        shutil.rmtree(_STATE_DIR, ignore_errors=True)

    print(f"wrote {OUT_FILE.relative_to(ROOT)}, {PERMISSIONS_FILE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
