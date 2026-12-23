#!/usr/bin/env python3
# Gates the class "a case written around its gate" (#6964, epic #6955). A case row
# is written only once it is taken through case_for_write (core/storage/service.py),
# which locks it, so two writes at the same moment queue rather than one writing the
# other away. A list on the case (activities, timeline, steps, notes) is added to
# through append_to_case, which reads and writes it under that lock.
#
# Fails when code in core/, services/ or tools/ writes a Case column (an assignment,
# setattr, an in-place list change, flag_modified, update(Case)/.values(...), a
# query's .update(...) or a raw UPDATE of cases) on a row it did not take through
# case_for_write. A row is a name bound from an expression naming Case, or a
# parameter annotated Case; it is taken when bound from a call to case_for_write
# (or from a name that was), or when it is a parameter of a helper every caller in
# the same file passes a taken row. The gate's own module is not scanned.
#
# Writers that stay outside the gate for now are named in OUTSIDE, each with why.
# Later children of #6955 (#6965, #6967) shrink it; a new entry needs a reason.

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNED = (ROOT / "core", ROOT / "services", ROOT / "tools")
MODEL = ROOT / "core" / "storage" / "models" / "case.py"
GATE_MODULE = ROOT / "core" / "storage" / "service.py"
GATE = "case_for_write"
# What returns the row case_for_write took.
TAKERS = {GATE}
SKIPPED = (GATE_MODULE, ROOT / "core" / "upgrade" / "versions")
LIST_CHANGES = {"append", "extend", "insert", "remove", "pop", "clear", "sort"}

# Files that write a case outside the gate today, and why each may.
OUTSIDE = {
    "core/storage/models/case.py": (
        "the Case ORM listeners clear `handoff` inside the write that set the owner "
        "or status, on whatever row that write holds"
    ),
    "core/cases/case_handoff.py": (
        "keeps its own row lock; the expiry sweep relies on skip_locked, which the "
        "gate does not offer"
    ),
    "core/auth/recover_admin.py": (
        "must still reach a restricted case nobody may read, which the gate refuses"
    ),
    "core/cases/case_readers.py": (
        "writes the readers of a case its caller already holds (merge, restrict); "
        "moved with the record tables in #6965"
    ),
    "core/storage/shared_ioc_repository.py": (
        "bulk updates of the indicator-sync timestamps only, which no person edits"
    ),
    "core/storage/indicator_catchup.py": (
        "bulk updates of the indicator-sync timestamps only, which no person edits"
    ),
}

RAW_UPDATE = re.compile(r"\bUPDATE\s+cases\b", re.I)


def columns() -> set[str]:
    """The columns the Case model maps. Relationships are not: a finding link is
    its own row, written by the link methods."""
    tree = ast.parse(MODEL.read_text())
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Case":
            return {
                s.target.id
                for s in node.body
                if isinstance(s, ast.AnnAssign)
                and isinstance(s.target, ast.Name)
                and isinstance(s.value, ast.Call)
                and _callee(s.value.func) == "mapped_column"
            }
    raise SystemExit(f"no Case class in {MODEL.relative_to(ROOT)}")


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _callee(func: ast.AST) -> str | None:
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else None


def _calls(node: ast.AST) -> set[str]:
    return {
        name
        for n in ast.walk(node)
        if isinstance(n, ast.Call) and (name := _callee(n.func))
    }


_BOUND: dict[int, list[tuple[set[str], ast.AST, set[str]]]] = {}


def _bindings(scope: ast.AST) -> list[tuple[set[str], ast.AST, set[str]]]:
    """(target names, value, names in value) for each binding in ``scope``."""
    if id(scope) in _BOUND:
        return _BOUND[id(scope)]
    found = []
    for n in ast.walk(scope):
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
        names = {
            t.id for tg in targets for t in ast.walk(tg) if isinstance(t, ast.Name)
        }
        found.append((names, value, _names(value)))
    _BOUND[id(scope)] = found
    return found


def _closure(scope: ast.AST, seed: set[str], hit, fresh: bool = False) -> set[str]:
    """Names bound from a value ``hit`` accepts, or from a name already found.

    ``fresh``: a value that names Case passes nothing on, being a new load (a
    case loaded by a taken case's field is not itself taken)."""
    bound = [(names, used) for names, value, used in _bindings(scope) if hit(value)]
    found = set(seed).union(*(names for names, _ in bound))
    while True:
        more = {
            name
            for names, _, used in _bindings(scope)
            if found & used and not (fresh and "Case" in used)
            for name in names
        } - found
        if not more:
            return found
        found |= more


def _params(fn: ast.AST) -> list[ast.arg]:
    return [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]


def _annotated_case(arg: ast.arg) -> bool:
    ann = arg.annotation
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        return re.search(r"\bCase\b", ann.value) is not None
    return ann is not None and "Case" in _names(ann)


def violations_in(path: Path, cols: set[str]) -> list[tuple[int, str]]:
    text = path.read_text()
    # Nothing to find in a file that names neither the model nor the table.
    if not re.search(r"\bCase\b", text) and not RAW_UPDATE.search(text):
        return []
    tree = ast.parse(text)
    _BOUND.clear()  # keyed by id(), so only while this tree is alive
    fns = [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    case_params = {fn: {a.arg for a in _params(fn) if _annotated_case(a)} for fn in fns}

    def taken(v: ast.AST) -> bool:
        return bool(_calls(v) & TAKERS)

    # Each call by the name it calls, with the function it is made in.
    calls: dict[str, list[tuple[ast.AST, ast.Call]]] = {}
    for fn in fns:
        for call in ast.walk(fn):
            if isinstance(call, ast.Call) and (name := _callee(call.func)):
                calls.setdefault(name, []).append((fn, call))
    defined: dict[str, int] = {}
    for fn in fns:
        defined[fn.name] = defined.get(fn.name, 0) + 1

    # A helper's Case parameter is taken when every caller in this file passes
    # a taken row; repeated, so a helper's helper is too.
    held = {fn: _closure(fn, set(), taken, True) for fn in fns}
    changed = True
    while changed:
        changed = False
        for fn in fns:
            if defined[fn.name] > 1:
                continue
            names = [a.arg for a in _params(fn)]
            for param in case_params[fn] - held[fn]:
                passed = []
                for caller, call in calls.get(fn.name, ()):
                    given = names
                    if (
                        given
                        and given[0] in ("self", "cls")
                        and isinstance(call.func, ast.Attribute)
                    ):
                        given = given[1:]
                    arg = next((k.value for k in call.keywords if k.arg == param), None)
                    if arg is None and param in given:
                        i = given.index(param)
                        arg = call.args[i] if i < len(call.args) else None
                    if arg is not None:
                        passed.append(
                            isinstance(arg, ast.Name) and arg.id in held[caller]
                        )
                if passed and all(passed):
                    held[fn] = _closure(fn, held[fn] | {param}, taken, True)
                    changed = True

    found: set[tuple[int, str]] = set()
    for fn in fns:
        # A row built here by Case(...) is an insert, not a write to a case.
        built = {
            name
            for names, v, _ in _bindings(fn)
            if isinstance(v, ast.Call) and _callee(v.func) == "Case"
            for name in names
        }
        rows = _closure(fn, case_params[fn], lambda v: "Case" in _names(v))
        loose = rows - held[fn] - built
        for n in ast.walk(fn):
            targets = (
                n.targets
                if isinstance(n, ast.Assign)
                else [n.target] if isinstance(n, (ast.AugAssign, ast.AnnAssign)) else []
            )
            for t in targets:
                if (
                    isinstance(t, ast.Attribute)
                    and t.attr in cols
                    and isinstance(t.value, ast.Name)
                    and t.value.id in loose
                ):
                    found.add((n.lineno, f"assigns Case.{t.attr} outside {GATE}"))
            if not isinstance(n, ast.Call):
                continue
            name = _callee(n.func)
            first = n.args[0] if n.args else None
            if (
                name in ("setattr", "flag_modified")
                and isinstance(first, ast.Name)
                and first.id in loose
            ):
                found.add((n.lineno, f"{name} on a Case outside {GATE}"))
            elif (
                name in LIST_CHANGES
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Attribute)
                and n.func.value.attr in cols
                and isinstance(n.func.value.value, ast.Name)
                and n.func.value.value.id in loose
            ):
                found.add(
                    (n.lineno, f"changes Case.{n.func.value.attr} outside {GATE}")
                )
            elif name == "update" and (
                # update(Case), sa.update(Case.__table__)
                (first is not None and "Case" in _names(first))
                # session.query(Case)...update(...), Case.__table__.update()
                or (isinstance(n.func, ast.Attribute) and "Case" in _names(n.func))
            ):
                found.add((n.lineno, "an UPDATE of Case outside the gate"))
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and RAW_UPDATE.search(n.value)
        ):
            found.add((n.lineno, "a raw UPDATE of cases outside the gate"))
    return sorted(found)


def main() -> int:
    cols = columns()
    bad: list[str] = []
    clean_outside: list[str] = []
    for root in SCANNED:
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts or any(
                path == x or x in path.parents for x in SKIPPED
            ):
                continue
            rel = path.relative_to(ROOT).as_posix()
            hits = violations_in(path, cols)
            if rel in OUTSIDE:
                if not hits:
                    clean_outside.append(rel)
                continue
            bad.extend(f"{rel}:{line}: {why}" for line, why in hits)
    stale = [p for p in OUTSIDE if not (ROOT / p).exists()] + clean_outside

    if bad or stale:
        if bad:
            print("case-write gate: a case written around its gate\n")
            for violation in bad:
                print(f"  {violation}")
            print(
                "\nTake the case through case_for_write (core/storage/service.py) before"
                "\nwriting it, and add to a list on it with append_to_case, which reads"
                "\nand writes the list under the case's lock. Pass the taken row to a"
                "\nhelper rather than loading the case again."
            )
        if stale:
            print("\ncase-write gate: OUTSIDE names a file that no longer needs it\n")
            for path in stale:
                print(f"  {path}")
            print("\nRemove it from OUTSIDE in scripts/check_case_writes.py.")
        return 1

    print(
        "case-write gate: every write to a case goes through case_for_write, apart"
        f"\nfrom the {len(OUTSIDE)} files OUTSIDE names"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
