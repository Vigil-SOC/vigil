#!/usr/bin/env python3
# Gates the class "a route checks a permission where nothing can read it". The console
# asks the server's own table of what each route requires (clients/web/src/services/
# generated/permissions.generated.ts), which scripts/generate_frontend_types.py builds
# from the gates a route declares: require_permission / permission_gate, on the route,
# on its parameters or on its router. A check inside the function body is invisible to it.
#
# Fails when a route function calls deny_unless(<user>, "<literal>") unconditionally and
# the route does not declare that permission through a gate the generator reads. Move
# the check to `dependencies=[permission_gate("<permission>")]`.
#
# Out of scope: a check under an if/try/loop, a permission that is computed or held in a
# variable, and a check in a helper the route calls. Only a statement of the function's
# own body (or of a `with` in it) counts. It makes no promise to trace buttons to routes.
#
# Imports the app, as the type generator does, so it needs the installed requirements.

from __future__ import annotations

import ast
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
SCANNED = (ROOT / "core", ROOT / "services")

# Deliberate exceptions: "path" (every route in the file) or "path::function".
EXCEPTIONS = {
    "services/api/routers/users.py": "each denial is put on the audit trail by _denials, which a gate cannot do",
    "services/api/routers/config.py::put_source": "refuses a machine with its own message before the permission",
}


def inline_checks(tree: ast.Module):
    """(first line, function, permission) for each unconditional literal check in a route."""
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not fn.decorator_list:
            continue
        first = min(d.lineno for d in fn.decorator_list)
        pending = list(fn.body)
        while pending:
            stmt = pending.pop(0)
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                pending[:0] = stmt.body
                continue
            call = stmt.value if isinstance(stmt, ast.Expr) else None
            call = call.value if isinstance(call, ast.Await) else call
            if not (isinstance(call, ast.Call) and _name(call.func) == "deny_unless"):
                continue
            perm = call.args[1] if len(call.args) > 1 else None
            if isinstance(perm, ast.Constant) and isinstance(perm.value, str):
                yield first, fn.name, perm.value, stmt.lineno


def _name(node: ast.AST) -> str | None:
    return node.id if isinstance(node, ast.Name) else getattr(node, "attr", None)


def main() -> int:
    import generate_frontend_types as generator  # pins the environment before the import

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from services.api.main import app

    # (file, first line) of each route function -> the permissions each method declares.
    declared: dict[tuple[str, int], list[set[str]]] = {}
    for ctx, _method, gates in generator.route_gates(app):
        code = getattr(inspect.unwrap(ctx.endpoint), "__code__", None)
        if code is not None:
            declared.setdefault((code.co_filename, code.co_firstlineno), []).append(
                {perm for gate in gates for perm in gate}
            )

    bad = []
    for root in SCANNED:
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts or "versions" in path.parts:
                continue
            rel = str(path.relative_to(ROOT))
            if rel in EXCEPTIONS:
                continue
            for first, name, perm, line in inline_checks(ast.parse(path.read_text())):
                methods = declared.get((str(path), first))
                if methods is None or f"{rel}::{name}" in EXCEPTIONS:
                    continue  # not a mounted route, or a listed exception
                if not all(perm in held for held in methods):
                    bad.append(f"{rel}:{line}: {name} checks {perm!r} inline")

    if bad:
        print("inline-permission gate: a route checks a permission nothing can read\n")
        for violation in bad:
            print(f"  {violation}")
        print(
            "\nDeclare it where the console's table is built from: add"
            '\n`dependencies=[permission_gate("<permission>")]` to the route (or gate its'
            "\nrouter) and drop the deny_unless call. If it cannot move without changing"
            "\nan answer, list the route in EXCEPTIONS in this script with the reason."
        )
        return 1

    print(
        "inline-permission gate: every unconditional inline permission check is declared"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
