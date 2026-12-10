#!/usr/bin/env python3
# Gates the Claude Code client's connection to Vigil. The client is its skills
# and one MCP server entry; without the entry the plugin still installs and
# still validates, and every skill then fails for want of a `vigil` server.
#
# That happened: the entry was first written as clients/claude-code/.mcp.json,
# .gitignore drops every .mcp.json, and 1.1.0 through 1.1.3 shipped without it.
# The entry now lives in plugin.json, and this checks it stays there and stays
# wired to the two values the plugin asks the operator for.
#
# It also checks the README's skill table: one row per skills/*/ directory, and
# every backticked tool in "Tools it uses" served by tools/mcp/vigil.py (read
# with ast, not imported), so a skill never names a tool the server lacks.

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "clients" / "claude-code"
MANIFEST = CLIENT / ".claude-plugin" / "plugin.json"
README = CLIENT / "README.md"
SKILLS = CLIENT / "skills"
SERVER_SOURCE = ROOT / "tools" / "mcp" / "vigil.py"

SERVER = "vigil"
SURFACE = "/mcp"
REFERENCE = re.compile(r"\$\{user_config\.([A-Za-z_][A-Za-z0-9_]*)\}")
BEARER = re.compile(r"^Bearer \$\{user_config\.([A-Za-z_][A-Za-z0-9_]*)\}$")
SKILL_CELL = re.compile(r"^`/vigil-soc:([a-z0-9-]+)[^`]*`$")
TOOLS_COLUMN = "Tools it uses"


def problems(manifest: dict[str, Any]) -> list[str]:
    found: list[str] = []
    options = manifest.get("userConfig")
    if not isinstance(options, dict):
        options = {}

    servers = manifest.get("mcpServers")
    if not isinstance(servers, dict) or SERVER not in servers:
        declared = sorted(servers) if isinstance(servers, dict) else servers
        return [
            f"plugin.json declares no `{SERVER}` MCP server inline "
            f"(mcpServers={declared!r}); the skills have nothing to call"
        ]

    server = servers[SERVER]
    if not isinstance(server, dict):
        return [f"mcpServers.{SERVER} is {type(server).__name__}, not an object"]

    if server.get("type") != "http":
        found.append(f"mcpServers.{SERVER}.type is {server.get('type')!r}, not 'http'")

    url = server.get("url")
    if not isinstance(url, str) or not url.endswith(SURFACE):
        found.append(f"mcpServers.{SERVER}.url is {url!r}; it must end in {SURFACE}")
    elif not REFERENCE.search(url):
        found.append(
            f"mcpServers.{SERVER}.url is {url!r}; the address is the operator's, "
            "so it must come from a ${user_config.*} option"
        )

    headers = server.get("headers")
    authorization = headers.get("Authorization") if isinstance(headers, dict) else None
    bearer = BEARER.match(authorization) if isinstance(authorization, str) else None
    if bearer is None:
        found.append(
            f"mcpServers.{SERVER}.headers.Authorization is {authorization!r}; "
            "it must be exactly 'Bearer ${user_config.<option>}'"
        )
    else:
        option = options.get(bearer.group(1))
        if isinstance(option, dict) and option.get("sensitive") is not True:
            found.append(
                f"userConfig.{bearer.group(1)} carries the credential and is not "
                f"marked sensitive (sensitive={option.get('sensitive')!r})"
            )

    for name in sorted(set(REFERENCE.findall(json.dumps(server)))):
        if name not in options:
            found.append(
                f"mcpServers.{SERVER} references ${{user_config.{name}}}, which "
                f"userConfig does not declare (declared: {sorted(options)})"
            )
    return found


def served_tools(source: str) -> set[str]:
    """Names of the functions in vigil.py decorated with a call to ``tool``."""
    return {
        node.name
        for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Name)
            and d.func.id == "tool"
            for d in node.decorator_list
        )
    }


def skill_problems(readme: str, skills: set[str], tools: set[str]) -> list[str]:
    found: list[str] = []
    lines = readme.splitlines()
    start = next(
        (i for i, r in enumerate(lines) if r.startswith("|") and TOOLS_COLUMN in r),
        None,
    )
    if start is None:
        return [f"has no skill table with a {TOOLS_COLUMN!r} column"]
    header = lines[start]
    # The table ends at the first line that is not a row.
    end = next(
        (i for i in range(start, len(lines)) if not lines[i].startswith("|")),
        len(lines),
    )
    cells = [c.strip() for c in header.strip("|").split("|")]
    column = cells.index(TOOLS_COLUMN)
    listed: list[str] = []
    for row in lines[start + 2 : end]:  # past the header and its rule
        cells = [c.strip() for c in row.strip("|").split("|")]
        skill = SKILL_CELL.match(cells[0])
        if skill is None:
            found.append(f"row {cells[0]!r} does not name a /vigil-soc:<skill>")
            continue
        listed.append(skill.group(1))
        # Only backticked names count: "the same, and `x`" checks x alone.
        for name in re.findall(
            r"`([^`]+)`", cells[column] if column < len(cells) else ""
        ):
            if name not in tools:
                found.append(
                    f"/vigil-soc:{skill.group(1)} names `{name}`, which "
                    f"{SERVER_SOURCE.relative_to(ROOT)} does not serve"
                )
    for name in sorted({n for n in listed if listed.count(n) > 1}):
        found.append(f"/vigil-soc:{name} has more than one row")
    for name in sorted(skills - set(listed)):
        found.append(f"skills/{name}/ has no row in the skill table")
    for name in sorted(set(listed) - skills):
        found.append(f"/vigil-soc:{name} has a row but no skills/{name}/ directory")
    return found


def main() -> int:
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"{MANIFEST.relative_to(ROOT)}: cannot be read: {error}")
        return 1
    if not isinstance(manifest, dict):
        print(f"{MANIFEST.relative_to(ROOT)}: is not a JSON object")
        return 1

    found = problems(manifest)
    for problem in found:
        print(f"{MANIFEST.relative_to(ROOT)}: {problem}")

    try:
        tools = served_tools(SERVER_SOURCE.read_text(encoding="utf8"))
        readme = README.read_text(encoding="utf8")
    except (OSError, SyntaxError) as error:
        print(f"cannot read the skill table or the server's tools: {error}")
        return 1
    skills = {p.name for p in SKILLS.iterdir() if (p / "SKILL.md").is_file()}
    listed = skill_problems(readme, skills, tools)
    for problem in listed:
        print(f"{README.relative_to(ROOT)}: {problem}")

    if found or listed:
        return 1
    print(
        f"{MANIFEST.relative_to(ROOT)}: the `{SERVER}` MCP server is declared and wired"
    )
    print(
        f"{README.relative_to(ROOT)}: {len(skills)} skills, each with a row, "
        f"every tool named served by `{SERVER}`"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
