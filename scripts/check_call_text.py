#!/usr/bin/env python3
# Gates how a run's record is read, in two rules.
#
# Calls: a call's failure kind, exit code and row count are journaled as structure
# (failure, exit_code, count on the call), so a reader of a run recorded now reads those
# fields and never the rendered text the model saw. Detects the reading, not the names: a
# regex (a literal, new RegExp, or re.* in Python) that matches the `failed: <kind> -- `
# header, the `"exit_code"` row opening, or the `N row(s)` header. Writers build that text
# and do not match it, so they pass.
#
# Terminals (#6303): a run's ending is its first terminal, since a record written before
# migration 0166 can hold two. A TypeScript reader takes it through firstTerminal in
# services/agent/ledger/terminal.ts, so one that takes the last (findLast, .at(-1),
# reverse(), a last*-named reader, or a terminal variable overwritten in a fold) fails.
# .find(...) and .some(...) of a terminal pass.

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCAN = ("services/agent", "clients/web/src", "core", "services")
SKIP = ("__pycache__", "node_modules", "venv", ".venv", "tests", "dist")

# What a regex source must not say. Matched on the pattern's source text.
BANNED = (
    ("the failed-call header", re.compile(r"failed:")),
    ("the exit_code row opening", re.compile(r"exit_code")),
    ("the row-count header", re.compile(r"\\d[+*]?\)?(?: |\\s[+*]?)rows?\b")),
)

# The files that may read it, each with why. The frozen modules hold the readers for
# runs recorded before the structure existed; the rest read what the model saw, not
# what the call recorded.
EXEMPT = {
    "services/agent/core/call-view-frozen.ts": "the frozen reader for runs recorded before the structure existed",
    "core/call_view_frozen.py": "the Python frozen reader: the row count of a run recorded before count was journaled",
    "clients/web/src/screens/workflows/runReadFrozen.ts": "the console's frozen reader, same runs",
    "services/agent/core/record.ts": "the join check reads the records the model saw, so it strips the header it read them under",
    "services/agent/plugins/hunt/entities.ts": "mints entities from the rows a record cites, as the model read them, cut or whole",
    "services/agent/core/agent.ts": "'Not saved' note quotes why a write failed as the model read it; deniedPark has no field for a denial's reason",
    "core/reporting/proof_pairing.py": "finds the record a proof cites in the rows the model saw",
    "clients/web/src/screens/cases/RunChecks.tsx": "display of the shown text: rewrites its row-count header",
}

# The one place that names the first terminal.
TERMINAL_HELPER = "services/agent/ledger/terminal.ts"
TS_ROOTS = ("services/agent/", "clients/web/src/")
LAST_OF = re.compile(r"\.findLast(?:Index)?\(|\.at\(\s*-1\s*\)|\.reverse\(\)|\blast\w*(?:<[^>]*>)?\([^)]*[\"']terminal[\"']")
OVERWRITE = re.compile(r"(?<![\w.])(?:this\.)?terminal\s*=(?!=)")
DECLARES = re.compile(r"\b(?:const|let|var|private|readonly)\b")


def terminal_readers(text: str) -> list[tuple[int, str]]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        code = line.strip()
        if code.startswith(("//", "*", "/*")):
            continue
        if re.search(r"terminal", code, re.I) and LAST_OF.search(code):
            found.append((number, "takes the last terminal"))
        elif OVERWRITE.search(code) and not DECLARES.search(code):
            found.append((number, "overwrites a terminal on each one it meets"))
    return found


# A regex literal: after a character that cannot end an operand, up to the closing slash.
TS_LITERAL = re.compile(r"""(?<![\w)\]}"'`/<])/(?![/*])((?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)/[dgimsuy]*""")
TS_CONSTRUCT = re.compile(r"RegExp\(\s*([`\"'])(.*?)\1", re.S)
PY_RE = {"compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "subn", "split"}


def ts_patterns(text: str) -> list[tuple[int, str]]:
    found = [(text.count("\n", 0, m.start()) + 1, m.group(1)) for m in TS_LITERAL.finditer(text)]
    found += [(text.count("\n", 0, m.start()) + 1, m.group(2)) for m in TS_CONSTRUCT.finditer(text)]
    return found


def py_patterns(text: str) -> list[tuple[int, str]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in PY_RE:
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "re" and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    found.append((node.lineno, arg.value))
    return found


def files() -> list[Path]:
    out: list[Path] = []
    for top in SCAN:
        for path in (ROOT / top).rglob("*"):
            if path.is_file() and not any(part in SKIP for part in path.parts) and ".generated." not in path.name:
                # core/ and services/ are Python; services/agent and the console are TypeScript.
                if path.suffix == ".py" or (path.suffix in (".ts", ".tsx") and top in ("services/agent", "clients/web/src")):
                    out.append(path)
    return sorted(set(out))


def main() -> int:
    violations: list[str] = []
    scanned = files()
    for path in scanned:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(errors="ignore")
        # EXEMPT is for the call-text rule only; no file is exempt from the terminal rule.
        if rel.startswith(TS_ROOTS) and rel != TERMINAL_HELPER:
            for line, what in terminal_readers(text):
                violations.append(f"{rel}:{line}: {what}; use firstTerminal")
        if rel in EXEMPT:
            continue
        for line, source in py_patterns(text) if path.suffix == ".py" else ts_patterns(text):
            for what, banned in BANNED:
                if banned.search(source):
                    violations.append(f"{rel}:{line}: a regex reads {what}")

    stale = sorted(rel for rel in EXEMPT if not (ROOT / rel).is_file())
    if violations or stale:
        print("call-text gate: a reader recovers what a call recorded from the text the model saw, or takes a run's last terminal\n")
        for violation in violations:
            print(f"  {violation}")
        for rel in stale:
            print(f"  {rel}: exempt, but the file is gone")
        print(
            "\nRead the call's own field instead: failure, exit_code or count on the call (CallPayload)."
            "\nA reader of runs recorded before them belongs in core/call-view-frozen.ts. One that reads"
            "\nwhat the model saw, not what the call recorded, goes in EXEMPT here with its reason."
            "\nA run's ending is firstTerminal(events) from services/agent/ledger/terminal.ts."
        )
        return 1

    print(f"call-text gate: no call's kind, exit code or count is read from text, and no terminal is read last, in {len(scanned)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
