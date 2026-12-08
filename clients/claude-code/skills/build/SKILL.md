---
name: build
description: Build a new Vigil custom agent from a description - draft it from Vigil's investigation agent or a copy of a custom agent, check it, try it on a past case, save it, and give it an alert route that is off. Use when asked to build, make or copy an agent.
argument-hint: <what the agent should do>
---

# Build

Build a new custom agent that does what `$ARGUMENTS` describes.

Vigil does the checking, trying and saving through the `vigil` MCP tools; this session writes the draft, since Vigil has no drafting tool over MCP. It never acts on Vigil any other way.

**Start.** From `get_agent_starter` (investigate's file under a free `custom-` id), or, when the person names one of their custom agents, from `get_operator_agent` with the file's id line rewritten to a new free `custom-` id. Change only what the description asks for; everything else, the harmless bar and verdict included, stays as the base has it. Show the draft part by part (route, instructions and steps, skills, tools, harmless bar and its reviewer guard, and anything else changed, such as the turn limit), each marked as the same as or different from the base and with what changed. Use plain labels; keep ids, tool names and commands in monospace. On request, write the file to a local path for the person's own Git.

**Check.** Run `check_agent` before any save and show every refusal and note word for word. Fix a refusal in the draft and check again. A check that cannot run is reported as Vigil says.

**Try**, only on request: `try_agent` on the past case or alert the person names, then poll `get_run` until it ends and show its disposition, declared gaps and the actions it proposed but did not take, beside the case's status from `get_case`. Try the base on the same case only on request, and say first that this is a second run.

**Save**, only after the person's explicit yes. Run `check_agent` again right before `save_agent`. If its notes lack the one saying this is a new agent that starts at the assist tier, the id is already stored: stop, say so, ask for another id, and do not call `save_agent`. Then report what `save_agent` returns: whether it was created, its notes, and that it was saved via MCP.

**Route**, only on request, after the agent is saved. Draft the rules (sources, techniques, severities, title words) and a command; `list_commands` is only for suggesting a free command name. Preview with `preview_route`, always sending the rules, over 7 days unless asked otherwise. If Vigil says the agent isn't saved, say it must be saved first and offer to save it. Show any refusal as given, and never read an empty preview as proof the rules are valid. On an explicit yes, save it with `save_route`, never with `on=true`. If the route save fails, the agent stays saved; say why.

**Hard rules.**
- New agents only, a copy included. Editing a saved agent stays in the console.
- Turning a route on or widening one is done by a person in the console's Workflows screen: say so when asked, show Vigil's refusal word for word when it refuses a change, and point there.
- Set `take_critical` only when asked.
- A harmless bar with exceptions (fewer sources for a known VPN, say) is not supported; say so instead of drafting one.
- Name only skills already in Vigil's library; never upload one with `save_skill`.
- Do not claim what the tools do not return, such as who closed a case or which agent a copy came from.
