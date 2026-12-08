"""Drafts changes to an operator manifest from plain English (#80, #4024, #5927).

The model is shown a whole base manifest and answers with only the top-level
fields the description changes. Those are spliced into the base in place of its
own blocks, so every other line, comments included, stays byte for byte. The
result is checked the way a PUT /api/v1/agents/{id} is before it is returned,
so the console never shows a manifest it could not save.
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

from core.agents.operator_manifest import (
    CheckUnavailable,
    ManifestRefused,
    read_manifest,
    vet_manifest,
)
from core.integrations.mcp.registry import MCPRegistry, safe_tool_names

logger = logging.getLogger(__name__)

_FENCE = re.compile(r"```(?:ya?ml)?\s*\n(.*?)```", re.DOTALL)
# A top-level key: a mapping key at column 0.
_KEY = re.compile(r"^([A-Za-z_][\w-]*)\s*:(?:\s|$)")


def _blocks(text: str) -> Tuple[List[str], List[Tuple[str, int, int]]]:
    """``text``'s lines (ends kept) and each top-level key's ``(key, start, end)``:
    its key line up to the next key line, less the blank and column-0 comment lines
    just above that next key, which belong to it and stay where they are."""
    lines = text.splitlines(keepends=True)
    starts = [(i, m.group(1)) for i, l in enumerate(lines) if (m := _KEY.match(l))]
    out = []
    for n, (i, key) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        while end > i + 1 and (not lines[end - 1].strip() or lines[end - 1][0] == "#"):
            end -= 1
        out.append((key, i, end))
    return lines, out


def splice(base: str, reply: str, fields: Dict[str, Any]) -> str:
    """``base`` with each of ``fields`` replaced by its block as written in
    ``reply`` (dumped when ``reply`` holds no such block); a field ``base`` lacks
    is appended. Every other line of ``base`` stays as it is."""
    lines, blocks = _blocks(base)
    rlines, rblocks = _blocks(reply)
    written = {k: "".join(rlines[a:b]) for k, a, b in rblocks}
    at = {k: (a, b) for k, a, b in blocks}

    def block(key: str) -> str:
        text = written.get(key) or yaml.safe_dump(
            {key: fields[key]}, sort_keys=False, allow_unicode=True
        )
        return text if text.endswith("\n") else text + "\n"

    # Back to front, so earlier blocks keep their line numbers.
    for key in sorted((k for k in fields if k in at), key=lambda k: -at[k][0]):
        a, b = at[key]
        lines[a:b] = [block(key)]
    out = "".join(lines)
    for key in (k for k in fields if k not in at):
        out = (out if not out or out.endswith("\n") else out + "\n") + block(key)
    return out


class AgentAIGenerator:
    """Drafts changes to a base operator manifest from natural language."""

    def __init__(self, mcp_registry: Optional[MCPRegistry] = None) -> None:
        self._mcp_registry = mcp_registry

    async def generate(self, description: str, base: str) -> Dict[str, Any]:
        """``base`` with the fields ``description`` changes, or why there is none.

        Returns ``{"success", "manifest", "changed", "error", "refused"}``.
        ``changed`` names the top-level fields that differ from ``base``.
        ``refused`` is True when the model answered but its draft can't be used.
        Refining is the same call with the current text as ``base``.
        """
        if not description or not description.strip():
            return _failed("description is required")
        base_doc = read_manifest(base)
        if not base_doc:
            return _refused("base must be a whole manifest: one YAML mapping")

        from core.llm.oneshot import NoProviderConfigured, ReplyCutShort, complete

        try:
            raw = await complete(
                message=await asyncio.to_thread(
                    self._build_user_prompt, description, base
                ),
                system_prompt=self._build_system_prompt(),
                # A changed system prompt comes back whole: investigate's is ~17 KB.
                max_tokens=16384,
                caller="agent_generator",
            )
        except (NoProviderConfigured, ReplyCutShort) as e:
            return _failed(str(e))
        except Exception as e:
            logger.exception("Agent generation call failed")
            return _failed(str(e))
        if not raw:
            return _failed("Empty response from the model.")

        fence = _FENCE.search(raw)
        reply = (fence.group(1) if fence else raw).strip() + "\n"
        try:
            fields = yaml.safe_load(reply)
        except yaml.YAMLError:
            fields = ""
        if fields is None:
            fields = {}  # an empty answer: nothing changed
        if not isinstance(fields, dict):
            logger.warning("unreadable agent draft: %.500s", raw)
            return _failed("Could not read the draft from the model's answer.")
        fields = {str(k): v for k, v in fields.items() if str(k) != "id"}
        if any(v is None for v in fields.values()):
            return _refused("a draft can't remove a field")
        # A field given as the base has it is not a change, and its bytes stay.
        fields = {k: v for k, v in fields.items() if base_doc.get(k, None) != v}
        if not fields:
            return _refused("the draft changed nothing")
        # A base field _KEY can't find (a quoted key, say) would be appended a second time.
        found = {k for k, _, _ in _blocks(base)[1]}
        if any(k in base_doc and k not in found for k in fields):
            return _refused("the draft could not be applied to the base")
        text = splice(base, reply, fields)
        if read_manifest(text) != {**base_doc, **fields}:
            return _refused("the draft could not be applied to the base")
        try:
            await asyncio.to_thread(vet_manifest, text, self._mcp_registry)
        except ManifestRefused as e:
            return _refused(str(e))
        except CheckUnavailable as e:
            logger.warning("could not check a drafted manifest: %s", e)
            return _failed("The agent service could not check the draft")
        return {
            "success": True,
            "manifest": text,
            "changed": list(fields),
            "error": None,
            "refused": False,
        }

    # --- Prompt building ---------------------------------------------------

    def _build_system_prompt(self) -> str:
        return (
            "You are a SOC agent designer for the Vigil SOC platform. You are given "
            "an agent's operator manifest (YAML) and a plain-English description of "
            "what should be different. Answer with one YAML mapping, in one ```yaml "
            "fenced block and nothing else, holding only the top-level fields the "
            "description changes. Give each changed field whole, as it should read "
            "in full; leave out every field that stays as it is. Never remove a "
            "field and never change `id`."
        )

    def _build_user_prompt(self, description: str, base: str) -> str:
        return "\n\n".join(
            [
                f"## What should be different\n{description.strip()}",
                f"## Base manifest\n```yaml\n{base.strip()}\n```",
                f"## Existing Agents (do not duplicate)\n{self._agents_context()}",
                "## Capabilities (a need may name one; Vigil binds it to whatever "
                f"tool this deployment has for it)\n{self._capabilities_context()}",
                "## Tools (a need may also name one of these exactly)\n"
                f"{self._tools_context()}",
                f"## Skills (skills may name these only)\n{self._skills_context()}",
                (
                    "## Answer\nOnly the changed top-level fields, each whole, as "
                    "one YAML mapping: for example a new `system` as a `|` block, "
                    "or a whole new `needs` list. Keep everything the description "
                    "doesn't ask to change, including `guard`, `conclusion` and "
                    "`escalation_guard`, out of the answer."
                ),
            ]
        )

    def _agents_context(self) -> str:
        try:
            from core.agents.custom_agent_service import CustomAgentService
            from core.agents.manager import SOCAgentLibrary

            agents = {
                k: p.description for k, p in SOCAgentLibrary.get_all_agents().items()
            }
            agents.update(
                (r["id"], r["description"])
                for r in CustomAgentService().list_manifests()
            )
        except Exception as e:
            logger.warning(f"Could not load agent library: {e}")
            return "(agent library unavailable)"
        lines = [f"- `{k}`: {d}" for k, d in agents.items()]
        return "\n".join(lines) or "(no existing agents)"

    def _capabilities_context(self) -> str:
        from core.workflows.playbook_resolver import CAPABILITY_NAMES

        return ", ".join(f"`{c}`" for c in CAPABILITY_NAMES)

    def _tools_context(self) -> str:
        from core.llm.tool_schemas import ALL_TOOLS

        names = sorted(
            set(self._get_mcp_tool_names())
            | {t["name"] for t in ALL_TOOLS if t.get("name")}
        )
        return ", ".join(f"`{n}`" for n in names) or "(none)"

    def _skills_context(self) -> str:
        try:
            from core.skills.skill_hold import agent_skills

            skills = agent_skills()
        except Exception as e:
            logger.warning(f"Could not load skills: {e}")
            return "(none)"
        lines = [f"- `{s.name}`: {s.description}" for s in skills]
        return "\n".join(lines) or "(none)"

    def _get_mcp_tool_names(self) -> List[str]:
        # Refreshed each draft, so a server connected since startup is offered.
        from core.integrations.mcp.registry import refresh_from_client

        registry = self._mcp_registry or MCPRegistry()
        try:
            refresh_from_client(registry)
        except Exception as e:
            logger.debug(f"MCP refresh failed: {e}")
        return safe_tool_names(registry)


def _failed(error: str) -> Dict[str, Any]:
    return {
        "success": False,
        "manifest": None,
        "changed": [],
        "error": error,
        "refused": False,
    }


def _refused(error: str) -> Dict[str, Any]:
    return {**_failed(error), "refused": True}
