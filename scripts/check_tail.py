#!/usr/bin/env python3
# Gates what a model is shown at the end of each call (#6318): the tail. The run's facts (turns,
# every budget limit, the record) are worded once, in services/agent/core/brief.ts, and the
# stream passes the tail to assembled() and burn() only through this.tailed(), which calls that
# renderer. A part of the tail written anywhere else says what it likes about the run, in its
# own words, and the model is told two things that disagree.
#
# Detects the flow rather than the names: for each tail handed to this.assembled() or this.burn(),
# follow the variables it is built from and fail on a function called, a constant read or a
# sentence written that is not on a list below. Only an ask (what this call is told to do, not
# a fact about the run) may be added, and each ask is named.

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STREAM = "services/agent/core/stream.ts"
RENDERER = "services/agent/core/brief.ts"

# What the stream may put in a tail beside the brief, each with why. An entry that moves into
# the renderer is deleted here by the change that moves it.
PERMANENT = {
    "EMIT_ASK": "the emission's ask: a task, not a fact about the run",
    "corrected": "an emission's correction, quoting what was rejected",
    "LOOKUPS_SPENT": "a prose role's last round: the one thing it may not do",
}
TO_MOVE = {
    "persistAsk": "the re-ask of a model that stopped early with turns left; moves with its sibling",
    "unsettled": "the plugin's own word on what is still open; moves with its sibling",
}
# Calls that carry text without writing any.
PLUMBING = {"tailed", "mask", "join", "filter", "slice", "trim", "Boolean", "String"}
# Called with text of their own: what is inside their arguments is theirs, not read as the tail's.
OPAQUE = {"corrected", "persistAsk"}

CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\??\.?\(")
CONSTANT = re.compile(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b")
WORD = re.compile(r"\b[A-Za-z_$][\w$]*\b")
# Prose: two words in a string. A phase name or a key is one.
PROSE = re.compile(r"[A-Za-z]+\s+[A-Za-z]+")
SKIP_WORDS = {
    "this",
    "await",
    "null",
    "undefined",
    "true",
    "false",
    "const",
    "let",
    "new",
    "typeof",
}


def scan(text: str, open_at: int) -> tuple[list[str], int]:
    """The top-level arguments of the call whose '(' is at open_at, and where it closes."""
    depth, start, found, quote = 0, open_at + 1, [], ""
    for index in range(open_at, len(text)):
        char = text[index]
        if quote:
            if char == quote and text[index - 1] != "\\":
                quote = ""
            continue
        if char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                found.append(text[start:index].strip())
                return found, index
        elif char == "," and depth == 1:
            found.append(text[start:index].strip())
            start = index + 1
    return found, len(text) - 1


def arguments(text: str, open_at: int) -> list[str]:
    return scan(text, open_at)[0]


def literals(expression: str) -> tuple[str, list[str]]:
    """The expression with every string emptied, and the text of each string (a template's
    `${}` parts stay code)."""
    code, texts, index = "", [], 0
    while index < len(expression):
        char = expression[index]
        if char not in "\"'`":
            code += char
            index += 1
            continue
        text, index = "", index + 1
        while index < len(expression) and expression[index] != char:
            if expression[index] == "\\":
                text, index = text + expression[index : index + 2], index + 2
            elif char == "`" and expression.startswith("${", index):
                close = scan("(" + expression[index + 1 :], 0)[1]
                code += " " + expression[index + 2 : index + close] + " "
                index += close + 1
            else:
                text, index = text + expression[index], index + 1
        texts.append(text)
        code += char + char
        index += 1
    return code, texts


def without_opaque(expression: str) -> str:
    """The expression with the arguments of its opaque calls cut out."""
    for name in OPAQUE:
        while (match := re.search(rf"\b{name}\s*\(", expression)) is not None:
            close = scan(expression, match.end() - 1)[1]
            expression = (
                expression[: match.start()] + name + "_" + expression[close + 1 :]
            )
    return expression


def declarations(text: str, name: str) -> list[str]:
    """Every expression `name` is given in `text`, declared or assigned."""
    pattern = (
        rf"{re.escape(name)}\s*=(?!=)\s*([^;]+);"
        if name.startswith("this.")
        else rf"(?<![\w.]){re.escape(name)}(?::[^=;]+)?\s*=(?![=>])\s*([^;]+);"
    )
    return [m.group(1) for m in re.finditer(pattern, text)]


def leaves(window: str, text: str, expression: str, seen: set[str]) -> list[str]:
    """What an expression is built from that this gate does not allow, following its variables.

    A variable is looked up in the method it is used in; the one member that carries a tail
    between methods, this.nudge, in the whole file."""
    expression, texts = literals(without_opaque(expression))
    bad: list[str] = []
    for match in CALL.finditer(expression):
        name = match.group(1)
        if (
            name in PLUMBING
            or name in OPAQUE
            or name in PERMANENT
            or name in TO_MOVE
            or name in SKIP_WORDS
        ):
            continue
        if name in ("if", "for", "while", "switch", "return", "function"):
            continue
        bad.append(f"calls {name}()")
    for constant in CONSTANT.findall(expression):
        if constant not in PERMANENT and constant not in TO_MOVE:
            bad.append(f"reads {constant}")
    bad += [
        f"writes a sentence, {text.strip()[:40]}"
        for text in texts
        if PROSE.search(text)
    ]
    refs = ["this.nudge"] if "this.nudge" in expression else []
    refs += [
        m.group(1)
        for m in re.finditer(r"(?<![\w.$])([A-Za-z_$][\w$]*)\b(?!\s*:)", expression)
        if m.group(1) not in SKIP_WORDS
    ]
    for ref in refs:
        if ref in seen:
            continue
        seen.add(ref)
        # A module-level constant is followed too: a sentence kept in a const is still a sentence.
        held = declarations(text if ref.startswith("this.") else window, ref) or [
            m.group(1)
            for m in re.finditer(
                rf"(?m)^(?:export )?const {re.escape(ref)}\b[^=\n]*=\s*([^;]+);", text
            )
        ]
        for declared in held:
            bad += leaves(window, text, declared, seen)
    return bad


def method_around(text: str, at: int) -> str:
    """The method of the class that holds offset `at`."""
    starts = [
        m.start()
        for m in re.finditer(
            r"^  (?:private |public |static |async |\*)*[\w]+\([^\n]*\{$", text, re.M
        )
    ]
    before = [start for start in starts if start <= at]
    after = [start for start in starts if start > at]
    return text[before[-1] if before else 0 : after[0] if after else len(text)]


def tail_arguments(text: str) -> list[tuple[int, str]]:
    """The tail argument of every this.assembled() and this.burn() call."""
    found = []
    for match in re.finditer(r"this\.(assembled|burn)\s*\(", text):
        args = arguments(text, match.end() - 1)
        tail = (
            args[0]
            if match.group(1) == "assembled"
            else args[-1] if len(args) > 1 else ""
        )
        found.append((match.start(), tail))
    return found


def violations() -> list[str]:
    found: list[str] = []
    text = (ROOT / STREAM).read_text()
    for at, tail in tail_arguments(text):
        line = text.count("\n", 0, at) + 1
        window = method_around(text, at)
        names = [w for w in WORD.findall(tail) if w not in SKIP_WORDS]
        if not names:
            continue
        funnelled = any(
            re.search(r"this\.tailed\s*\(", d)
            for name in names
            for d in declarations(window, name)
        )
        if not funnelled:
            found.append(
                f"{STREAM}:{line}: the tail `{tail}` is not built by this.tailed(), which is where the brief is rendered"
            )
        for name in names:
            for declared in declarations(window, name):
                for bad in dict.fromkeys(leaves(window, text, declared, {name})):
                    found.append(f"{STREAM}:{line}: the tail's `{name}` {bad}")
    if (
        "renderBrief("
        not in text.split("private async tailed(", 1)[-1].split("\n  }\n", 1)[0]
    ):
        found.append(f"{STREAM}: tailed() does not call renderBrief()")
    for path in sorted((ROOT / "services/agent").rglob("*.ts")):
        rel = str(path.relative_to(ROOT))
        if rel == RENDERER or any(
            part in ("node_modules", "dist", "tests") for part in path.parts
        ):
            continue
        body = path.read_text()
        for line, source in enumerate(body.splitlines(), 1):
            if (
                "turnsLeft" in source
                or '"Turn budget' in source
                or "`Turn budget" in source
            ):
                found.append(
                    f"{rel}:{line}: turns and limits are worded in {RENDERER} alone"
                )
    return found


def main() -> int:
    found = violations()
    if found:
        print(
            "tail gate: a part of a model call's tail did not come from the renderer\n"
        )
        for one in found:
            print(f"  {one}")
        print(
            f"\nThe run's facts are worded in {RENDERER} and reach the tail through this.tailed()."
            "\nAn ask the stream still writes goes on PERMANENT (a task, not a fact) or TO_MOVE"
            "\n(until its sibling moves it) in this script, with why."
        )
        return 1
    print(
        f"tail gate: every tail in {STREAM} comes from the renderer; asks allowed: {', '.join(sorted(PERMANENT | TO_MOVE))}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
