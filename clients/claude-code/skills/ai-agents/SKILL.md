---
name: ai-agents
description: Show the AI agents Vigil knows on the estate - declared, sighted and undeclared - with their grants and where those differ from what was declared, and hunt on one agent's activity if asked. Use when asked which AI agents run, which are undeclared, or what an agent can reach.
argument-hint: [agent name] [hypothesis]
---

# AI agents

Show the analyst the AI agents on the estate and what they can reach, and, when asked, have Vigil hunt on one of them (`$ARGUMENTS`).

Vigil's kernel does the work. This session starts it, steers it and reads it: it does not reason through a workflow itself, and it never acts on Vigil except through the `vigil` MCP tools.

Read `get_site_context` (needs `platform.read`) and report its `agents`. For each agent give its state, owners, declared identities, MCP servers, grant patterns, first and last seen, and open Findings:

- `seen`: declared and sighted.
- `undeclared`: sighted with no declaration. Call these out first.
- `unobserved`: declared with no Sighting. Give Vigil's reason, and never report it as holding no grants.

When `agents_dropped` is present, say how many undeclared agents were left out past the cap. For each declared agent, report its `reach` per grant source as Vigil gave it: the grants its identities hold, when read, the parts not read, and the differences in both directions (granted, not declared; declared, not granted). A source whose reach is `unobserved` is reported with its reason, never as holding none. Do not infer grants Vigil did not report. A change to the declaration is a commit to `site/*.md`, not something this session does.

Hunt only when the analyst asks. Choose the hunt workflow from `list_workflows` (needs `automation.read`), and ask when more than one fits. Use the case the analyst names, or ask whether to open one with `create_case` (needs `cases.write`). Start it with `start_run` (needs `ai_chat.use`), the case id and the hypothesis, with `hypothesis_subjects` mapping each hypothesis line to the agent's declared identities as Entity Keys (for example `{"<hypothesis line>": ["user:svc-agent@corp"]}`); an undeclared agent has none, so use its sighted `agent:` keys. Give the analyst the run id. Read it with `get_run` (needs `ai_chat.use`, `findings.read` and `cases.read`) until it ends (point to `/vigil-soc:waiting` if it pauses on an approval), and report its conclusion, citations and declared gaps as Vigil gave them.

A refusal is the answer: report it word for word, with its reason, and name the permission it needs when the credential lacks it. A tool the `vigil` server does not list is missing from this Vigil: name it and point to `/vigil-soc:status`.
