#!/usr/bin/env python3
# Gates the class "an investigation status write that doesn't say what it
# replaces": a daemon write decided on a stale read must not land on a row that
# has moved on, so every write names the statuses it may move the row from and
# the check runs under the row lock, in the one helper.
#
# Fails when a call to the status helper or the completion claim names no
# from-statuses (or a statically empty set), and when services/daemon assigns an
# Investigation row's status anywhere but those two functions.

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DAEMON = ROOT / "services" / "daemon"

# The writers, and the position of their from-statuses argument.
WRITERS = {"_update_investigation_status": 2, "_claim_completion": 2}
KEYWORD = "replaces"


def _empty(node: ast.AST, tree: ast.Module) -> bool:
    """True when the expression is a set that statically holds nothing."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return not node.elts
    if isinstance(node, ast.Constant):
        return not node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in ("tuple", "set", "frozenset", "list") and not (
            node.args or node.keywords
        )
    if isinstance(node, ast.Name):  # a module-level name bound to an empty set
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.Assign)
                and any(
                    isinstance(t, ast.Name) and t.id == node.id for t in stmt.targets
                )
                and _empty(stmt.value, tree)
            ):
                return True
    return False


def _name_of(func: ast.AST) -> str | None:
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else None


def violations_in(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text())
    found: list[tuple[int, str]] = []

    # Line spans of the writers, the only places a status may be assigned.
    spans = [
        (n.lineno, n.end_lineno or n.lineno)
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in WRITERS
    ]

    def in_writer(line: int) -> bool:
        return any(start <= line <= end for start, end in spans)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _name_of(node.func)
            if name in WRITERS:
                given = [k.value for k in node.keywords if k.arg == KEYWORD]
                if len(node.args) > WRITERS[name]:
                    given.append(node.args[WRITERS[name]])
                if not given:
                    found.append((node.lineno, f"{name} names no from-statuses"))
                elif any(_empty(g, tree) for g in given):
                    found.append((node.lineno, f"{name} names an empty from-set"))
            # setattr(row, "status", ...) and query.update(status=...) write too.
            elif not in_writer(node.lineno) and (
                (
                    name == "setattr"
                    and len(node.args) > 1
                    and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value == "status"
                )
                or (
                    name == "update"
                    and (
                        any(k.arg == "status" for k in node.keywords)
                        or any(
                            isinstance(d, ast.Dict)
                            and any(
                                isinstance(k, ast.Constant) and k.value == "status"
                                for k in d.keys
                            )
                            for d in node.args
                        )
                    )
                )
            ):
                found.append(
                    (node.lineno, "assigns a row's status outside the writers")
                )
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "status"
                    # self.status is an object's own state, not a row's.
                    and not (
                        isinstance(target.value, ast.Name) and target.value.id == "self"
                    )
                    and not in_writer(node.lineno)
                ):
                    found.append(
                        (node.lineno, "assigns a row's status outside the writers")
                    )
    return found


def main() -> int:
    bad: list[str] = []
    for path in sorted(DAEMON.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        for line, why in violations_in(path):
            bad.append(f"{path.relative_to(ROOT)}:{line}: {why}")

    if bad:
        print(
            "status-write gate: an investigation status write doesn't say what it replaces\n"
        )
        for violation in bad:
            print(f"  {violation}")
        print(
            "\nPass the statuses the row may move from (`replaces`), so the helper can"
            "\nrefuse a write whose row has moved on since it was read. Assign a status"
            "\nonly inside _update_investigation_status or _claim_completion."
        )
        return 1

    print("status-write gate: every investigation status write names what it replaces")
    return 0


if __name__ == "__main__":
    sys.exit(main())
