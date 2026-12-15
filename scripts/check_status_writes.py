#!/usr/bin/env python3
# Gates the class "an investigation status write that doesn't say what it
# replaces": a daemon write decided on a stale read must not land on a row that
# has moved on, so every write names the statuses it may move the row from and
# the check runs under the row lock, in the one helper.
#
# Fails when a call to the status helper or the completion claim names no
# from-statuses (or a statically empty set), and when services/daemon assigns an
# Investigation row's status anywhere but those two functions.
#
# The same class for workflow_runs: its status is written only by the owner
# (core/workflows/run_status.py), which checks the declared moves under the row
# lock. Fails when anything else in core/ assigns a WorkflowRun's status (an
# assignment, setattr, update(...) or a raw UPDATE workflow_runs), and when it
# keeps its own copy of the declared run statuses or outcomes (facts.json) instead
# of reading them. A WorkflowRunPhase row's status is its own and is not checked.

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DAEMON = ROOT / "services" / "daemon"
CORE = ROOT / "core"
FACTS = ROOT / "services" / "agent" / "contracts" / "facts.json"
# The owner, the generated readers, and the frozen upgrade steps (0065 writes the
# table as it was then).
OWNER_EXEMPT = (
    CORE / "workflows" / "run_status.py",
    CORE / "shared_facts.py",
    CORE / "upgrade" / "versions",
)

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


def _declared_sets() -> dict[str, frozenset[str]]:
    """The workflow_runs sets a literal must not copy: its statuses and outcomes."""
    facts = json.loads(FACTS.read_text())
    statuses = facts["run_statuses"]["values"]
    return {
        "the live run statuses": frozenset(s for s, p in statuses.items() if p["live"]),
        "the finished run statuses": frozenset(
            s for s, p in statuses.items() if not p["live"]
        ),
        "the run statuses": frozenset(statuses),
        "the run outcomes": frozenset(facts["run_outcomes"]["values"]),
    }


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_status_key(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "status"


def core_violations_in(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text())
    found: list[tuple[int, str]] = []
    declared = _declared_sets()

    # Names bound to a WorkflowRun row, per function: a query, a get or a
    # constructor that names the class. WorkflowRunPhase is another name.
    def run_rows(scope: ast.AST) -> set[str]:
        rows: set[str] = set()
        for n in ast.walk(scope):
            targets: list[ast.AST] = []
            if isinstance(n, ast.Assign):
                targets, value = n.targets, n.value
            elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                targets, value = [n.target], n.value
            elif isinstance(n, (ast.For, ast.comprehension)):
                targets, value = [n.target], n.iter
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                targets, value = [n.optional_vars], n.context_expr
            else:
                continue
            if "WorkflowRun" in _names(value):
                rows |= {
                    t.id
                    for tg in targets
                    for t in ast.walk(tg)
                    if isinstance(t, ast.Name)
                }
        return rows

    scopes = [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    for scope in scopes or [tree]:
        rows = run_rows(scope)
        for n in ast.walk(scope):
            if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if (
                        isinstance(t, ast.Attribute)
                        and t.attr == "status"
                        and isinstance(t.value, ast.Name)
                        and t.value.id in rows
                    ):
                        found.append((n.lineno, "assigns a WorkflowRun's status"))
            elif isinstance(n, ast.Call):
                name = _name_of(n.func)
                if (
                    name == "setattr"
                    and len(n.args) > 1
                    and _is_status_key(n.args[1])
                    and isinstance(n.args[0], ast.Name)
                    and n.args[0].id in rows
                ):
                    found.append((n.lineno, "sets a WorkflowRun's status"))
                elif (
                    name in ("update", "values")
                    and "WorkflowRun" in _names(n.func)
                    and (
                        any(k.arg == "status" for k in n.keywords)
                        or any(
                            isinstance(d, ast.Dict)
                            and any(_is_status_key(k) for k in d.keys if k)
                            for d in n.args
                        )
                    )
                ):
                    found.append((n.lineno, "updates a WorkflowRun's status"))
    seen = {line for line, _ in found}
    for n in ast.walk(tree):
        line = getattr(n, "lineno", 0)
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if (
                re.search(r"UPDATE\s+workflow_runs\b", n.value, re.I)
                and line not in seen
            ):
                found.append((line, "writes workflow_runs with a raw UPDATE"))
                seen.add(line)
        elif isinstance(n, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
            items = n.keys if isinstance(n, ast.Dict) else n.elts
            words = {
                i.value
                for i in items
                if isinstance(i, ast.Constant) and isinstance(i.value, str)
            }
            for what, members in declared.items():
                # Outcomes are copied by a set that names nearly all of them.
                need = len(members) - 1 if what == "the run outcomes" else len(members)
                if len(words & members) >= need and line not in seen:
                    found.append((line, f"keeps its own copy of {what}"))
                    seen.add(line)
    return found


def main() -> int:
    bad: list[str] = []
    for path in sorted(DAEMON.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        for line, why in violations_in(path):
            bad.append(f"{path.relative_to(ROOT)}:{line}: {why}")

    runs: list[str] = []
    for path in sorted(CORE.rglob("*.py")):
        if "__pycache__" in path.parts or any(
            path == x or x in path.parents for x in OWNER_EXEMPT
        ):
            continue
        for line, why in core_violations_in(path):
            runs.append(f"{path.relative_to(ROOT)}:{line}: {why}")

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
    if runs:
        print("status-write gate: a workflow_runs status written outside its owner\n")
        for violation in runs:
            print(f"  {violation}")
        print(
            "\nWrite a run's status through core/workflows/run_status.py (write_run_status,"
            "\nor finalize_run and set_status, which call it), and read the declared"
            "\nstatuses and outcomes from core.shared_facts rather than keeping a copy."
        )
    if bad or runs:
        return 1

    print(
        "status-write gate: every investigation status write names what it replaces,"
        "\nand every workflow_runs status write goes through its owner"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
