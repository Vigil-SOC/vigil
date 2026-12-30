"""SecLang (ModSecurity, Coraza) rule files, read only as far as the inventory and
lint need (#7679): directives split, ``\\`` continuations joined, a ``chain`` kept as
one rule, and each rule's actions read. Vigil never runs SecLang; the edge does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

RULE_DIRECTIVES = ("SecRule", "SecAction")
# A file holding at least one rule directive: what ``auto`` reads a .conf as SecLang by.
HOLDS_RULES = re.compile(r"^[ \t]*Sec(?:Rule|Action)[ \t]", re.MULTILINE)
UNPARSED = ""  # the name actions() gives text it could not read
DISRUPTIVE = ("pass", "allow", "deny", "drop", "block", "redirect", "proxy")
# One argument: double- or single-quoted (backslash escapes kept), or a bare word.
_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+)', re.DOTALL)
# One action, ``name`` or ``name:value``; a value may be single-quoted.
_ACTION = re.compile(r"\s*([A-Za-z]+)\s*(?::\s*('(?:[^'\\]|\\.)*'|[^,]*))?\s*(?:,|$)")


@dataclass
class Rule:
    """One rule: a SecRule or SecAction and the links its ``chain`` pulls in."""

    text: str
    # (name, value) of the first link's actions: id, phase, msg, tag live there.
    head: List[Tuple[str, Optional[str]]] = field(default_factory=list)
    # Every link's actions, for lint.
    actions: List[Tuple[str, Optional[str]]] = field(default_factory=list)

    def value(self, name: str) -> Optional[str]:
        return next((v for n, v in self.head if n == name), None)

    def values(self, name: str) -> List[str]:
        return [v for n, v in self.head if n == name and v is not None]

    @property
    def disruptive(self) -> Optional[str]:
        """The first link's disruptive action; the last one given wins, as the engine reads it."""
        found = [n for n, _ in self.head if n in DISRUPTIVE]
        return found[-1] if found else None


def directives(text: str) -> List[str]:
    """Each directive on one line: comments and blank lines dropped, continuations joined."""
    out: List[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.strip() if buf else raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1].rstrip() + " "
            continue
        out.append((buf + line).strip())
        buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out


def _args(line: str) -> List[str]:
    return [next(g for g in m.groups() if g is not None) for m in _ARG.finditer(line)]


def actions(spec: str) -> List[Tuple[str, Optional[str]]]:
    """``id:1,phase:2,pass,msg:'a, b'`` as [(name, value)], names lower-cased. Text
    that reads as no action ends the list as (UNPARSED, the rest), for lint to fail."""
    out: List[Tuple[str, Optional[str]]] = []
    pos = 0
    while pos < len(spec):
        if spec[pos] in ", \t\r\n":  # an empty item between commas
            pos += 1
            continue
        m = _ACTION.match(spec, pos)
        if not m or m.end() == pos:
            out.append((UNPARSED, spec[pos:]))
            break
        name, value = m.group(1).lower(), m.group(2)
        if value is not None:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == "'":
                value = value[1:-1]
        out.append((name, value))
        pos = m.end()
    return out


def parse(text: str) -> Tuple[List[Rule], List[str]]:
    """(rules, the names of the other directives), in file order."""
    rules: List[Rule] = []
    others: List[str] = []
    chained = False
    for line in directives(text):
        args = _args(line)
        name = args[0] if args else ""
        if name not in RULE_DIRECTIVES:
            others.append(name)
            chained = False
            continue
        # SecRule VARIABLES OPERATOR [ACTIONS]; SecAction ACTIONS.
        spec = (
            (args[3] if len(args) > 3 else "")
            if name == "SecRule"
            else (args[1] if len(args) > 1 else "")
        )
        acts = actions(spec)
        if chained and rules and name == "SecRule":
            rules[-1].text += "\n" + line
            rules[-1].actions.extend(acts)
        else:
            rules.append(Rule(text=line, head=acts, actions=list(acts)))
        chained = any(n == "chain" for n, _ in acts)
    return rules, others
