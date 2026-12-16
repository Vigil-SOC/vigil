#!/usr/bin/env python3
# Gates the class "a status written outside its owner". The statuses of a
# workflow_runs row and of an investigations row are declared in
# services/agent/contracts/facts.json and written only by core/workflows/run_status.py
# (write_run_status, write_investigation_status), which check the declared moves
# under the row lock, so a finished row is never overwritten by a second writer.
#
# Fails when anything else assigns a WorkflowRun's or an Investigation's status (an
# assignment, setattr, update(...)/values(...) or a raw UPDATE), in core/, services/
# or tools/; when a call to the owner (or the daemon's wrapper) names no from-statuses
# or a statically empty set; when core/ keeps its own copy of the declared run
# outcomes; and when core/, services/ or clients/web/src (Python, TypeScript) keeps a
# literal list of run or investigation statuses instead of reading them: a tuple, list,
# set or array that holds two or more of them and no word that is not one. A list that
# also holds another word ("other", "unknown") is a view, not a copy. Another model's
# status (WorkflowRunPhase, InvestigationReplay, HistoryImport) is its own and is not
# checked.

from __future__ import annotations

import ast
import functools
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
SCANNED = (CORE, ROOT / "services", ROOT / "tools")
WEB = ROOT / "clients" / "web" / "src"
FACTS = ROOT / "services" / "agent" / "contracts" / "facts.json"
# Where a literal copy of the statuses is looked for, and what is not scanned there.
COPY_SCANNED = (CORE, ROOT / "services", WEB)
COPY_EXEMPT = (
    CORE / "shared_facts.py",
    CORE / "upgrade" / "versions",
    ROOT / "services" / "agent" / "contracts" / "sharedFacts.generated.ts",
    WEB / "shared" / "sharedFacts.generated.ts",
)
SKIPPED_DIRS = {"__pycache__", "node_modules", "dist", "build"}
# Spellings the case brief once kept that no status has (a run is never "canceled" or
# "pending"): its copy counts them as status words, so the gate still sees it.
MARK = "status-gate:"
COPY = "keeps its own list of run or investigation statuses"
RETIRED_WORDS = {"core/cases/case_brief.py": {"canceled", "pending"}}
# The owner, the generated readers, and the frozen upgrade steps (0065 writes the
# table as it was then).
OWNER_EXEMPT = (
    CORE / "workflows" / "run_status.py",
    CORE / "shared_facts.py",
    CORE / "upgrade" / "versions",
)

# The callers of the owner that take from-statuses, and the position of the argument.
WRITERS = {"write_investigation_status": 2, "_update_investigation_status": 2}
# The row classes whose status the owner writes.
ROW_CLASSES = {"WorkflowRun": "run", "Investigation": "investigation"}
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


def replaces_violations_in(path: Path) -> list[tuple[int, str]]:
    """Calls to the owner that name no from-statuses, or a statically empty set."""
    tree = ast.parse(path.read_text())
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name_of(node.func)
        if name not in WRITERS:
            continue
        given = [k.value for k in node.keywords if k.arg == KEYWORD]
        if len(node.args) > WRITERS[name]:
            given.append(node.args[WRITERS[name]])
        if not given:
            found.append((node.lineno, f"{name} names no from-statuses"))
        elif any(_empty(g, tree) for g in given):
            found.append((node.lineno, f"{name} names an empty from-set"))
    return found


@functools.cache
def _declared() -> tuple[frozenset[str], frozenset[str]]:
    """The run and investigation statuses, and the run outcomes, as facts.json declares them."""
    facts = json.loads(FACTS.read_text())
    statuses = frozenset(facts["run_statuses"]["values"]) | frozenset(
        facts["investigation_statuses"]["values"]
    )
    return statuses, frozenset(facts["run_outcomes"]["values"])


def _is_copy(words: set[str], extra: set[str] = frozenset()) -> bool:
    """Two or more declared statuses and no word that is not one."""
    statuses = _declared()[0] | extra
    return len(words & statuses) >= 2 and words <= statuses


def _py_words(node: ast.AST) -> set[str]:
    return {
        i.value
        for i in getattr(node, "elts", [])
        if isinstance(i, ast.Constant) and isinstance(i.value, str)
    }


def _exempt(lines: list[str], line: int) -> bool:
    """A literal marked `status-gate: <why>` on its line or the one above is another vocabulary."""
    return any(MARK in lines[i] for i in (line - 1, line - 2) if 0 <= i < len(lines))


def copy_violations_in_py(path: Path) -> list[tuple[int, str]]:
    text = path.read_text()
    lines = text.splitlines()
    extra = RETIRED_WORDS.get(path.relative_to(ROOT).as_posix(), set())
    return [
        (n.lineno, COPY)
        for n in ast.walk(ast.parse(text))
        if isinstance(n, (ast.Tuple, ast.List, ast.Set))
        and _is_copy(_py_words(n), extra)
        and not _exempt(lines, n.lineno)
    ]


# An array literal of nothing but strings: a Set is built from one.
TS_ARRAY = re.compile(r"\[\s*((?:(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`\n$]*`)\s*,?\s*){2,})\]")
TS_WORD = re.compile(r"'([^'\n]*)'|\"([^\"\n]*)\"|`([^`\n$]*)`")
TS_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def copy_violations_in_ts(path: Path) -> list[tuple[int, str]]:
    # Comments are blanked, not cut, so a line number still points at the literal.
    source = path.read_text()
    lines = source.splitlines()
    text = TS_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), source)
    found = []
    for m in TS_ARRAY.finditer(text):
        words = {
            next(g for g in w.groups() if g is not None)
            for w in TS_WORD.finditer(m.group(1))
        }
        line = text.count("\n", 0, m.start()) + 1
        if _is_copy(words) and not _exempt(lines, line):
            found.append((line, COPY))
    return found


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_status_key(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "status"


def status_violations_in(path: Path, in_core: bool) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text())
    found: list[tuple[int, str]] = []
    outcomes = _declared()[1] if in_core else frozenset()

    # Names bound to a row of the class, per function: a query, a get or a
    # constructor that names it exactly (WorkflowRunPhase and InvestigationReplay
    # are other names), and what is bound from those in turn (`rows = q.all()`).
    def rows_of(scope: ast.AST, cls: str) -> set[str]:
        rows: set[str] = set()
        while True:
            more = bound_by(scope, cls, rows) - rows
            if not more:
                return rows
            rows |= more

    def bound_by(scope: ast.AST, cls: str, known: set[str]) -> set[str]:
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
            if cls in _names(value) or known & _names(value):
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
    # A statement in a nested function is walked by each scope around it.
    seen_nodes: set[tuple[int, str]] = set()
    for scope in scopes or [tree]:
        for cls, label in ROW_CLASSES.items():
            if cls == "WorkflowRun" and not in_core:
                continue
            rows = rows_of(scope, cls)
            for n in ast.walk(scope):
                if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                        if (
                            isinstance(t, ast.Attribute)
                            and t.attr == "status"
                            and isinstance(t.value, ast.Name)
                            and t.value.id in rows
                        ):
                            seen_nodes.add((n.lineno, f"assigns {cls}.status"))
                elif isinstance(n, ast.Call):
                    name = _name_of(n.func)
                    if (
                        name == "setattr"
                        and len(n.args) > 1
                        and _is_status_key(n.args[1])
                        and isinstance(n.args[0], ast.Name)
                        and n.args[0].id in rows
                    ):
                        seen_nodes.add((n.lineno, f"sets {cls}.status"))
                    elif (
                        name in ("update", "values")
                        and cls in _names(n.func)
                        and (
                            any(k.arg == "status" for k in n.keywords)
                            or any(
                                isinstance(d, ast.Dict)
                                and any(_is_status_key(k) for k in d.keys if k)
                                for d in n.args
                            )
                        )
                    ):
                        seen_nodes.add((n.lineno, f"updates {cls}.status"))
    found = sorted(seen_nodes)
    seen = {line for line, _ in found}
    tables = "workflow_runs|investigations" if in_core else "investigations"
    for n in ast.walk(tree):
        line = getattr(n, "lineno", 0)
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            hit = re.search(rf"UPDATE\s+({tables})\b", n.value, re.I)
            if hit and line not in seen:
                found.append((line, f"writes {hit.group(1)} with a raw UPDATE"))
                seen.add(line)
        elif isinstance(n, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
            items = n.keys if isinstance(n, ast.Dict) else n.elts
            words = {
                i.value
                for i in items
                if isinstance(i, ast.Constant) and isinstance(i.value, str)
            }
            # Outcomes are copied by a set that names nearly all of them.
            if (
                outcomes
                and len(words & outcomes) >= len(outcomes) - 1
                and line not in seen
            ):
                found.append((line, "keeps its own copy of the run outcomes"))
                seen.add(line)
    return found


def main() -> int:
    bad: list[str] = []
    for root in SCANNED:
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts or any(
                path == x or x in path.parents for x in OWNER_EXEMPT
            ):
                continue
            rel = path.relative_to(ROOT)
            for line, why in status_violations_in(path, root == CORE):
                bad.append(f"{rel}:{line}: {why}")
            for line, why in replaces_violations_in(path):
                bad.append(f"{rel}:{line}: {why}")
    for root in COPY_SCANNED:
        for path in sorted(
            p for e in ("py", "ts", "tsx") for p in root.rglob(f"*.{e}")
        ):
            if SKIPPED_DIRS & set(path.parts) or any(
                path == x or x in path.parents for x in COPY_EXEMPT
            ):
                continue
            check = (
                copy_violations_in_py if path.suffix == ".py" else copy_violations_in_ts
            )
            bad.extend(
                f"{path.relative_to(ROOT)}:{line}: {why}" for line, why in check(path)
            )

    if bad:
        print("status-write gate: a status written outside its owner\n")
        for violation in bad:
            print(f"  {violation}")
        print(
            "\nWrite a run's status through core/workflows/run_status.py (write_run_status,"
            "\nor finalize_run and set_status, which call it) and an investigation's through"
            "\nwrite_investigation_status, naming the statuses it may move from (`replaces`)."
            "\nRead the declared statuses and outcomes (core.shared_facts, the generated"
            "\nsharedFacts.generated.ts) rather than keeping a copy."
        )
        return 1

    print(
        "status-write gate: every workflow_runs and investigations status write goes"
        "\nthrough its owner, every investigation write names what it replaces, and no"
        "\nliteral list of the statuses is kept"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
