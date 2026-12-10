---
name: leads
description: Show the insider and decoy leads the operator's rules produce and how their hunts ended, propose and start the restricted hunt Vigil proposes for one, and read its result as one of its readers. Use when asked about insider leads, decoy leads or a hunt on one.
argument-hint: [finding id]
---

# Leads

Show the analyst the insider and decoy leads Vigil's rules produce, and, when asked, start the restricted hunt Vigil proposes for one (`$ARGUMENTS`).

Vigil's kernel does the work. This session starts it, steers it and reads it: it does not reason through a workflow itself, and it never acts on Vigil except through the `vigil` MCP tools.

Read `insider_leads` (needs `automation.read`). For insider and for `decoy`, report which sources and rule names count as leads and the readers and teams of the cases they open. A kind with no source and no rule name is off: say so, and that a person turns it on in the console's Workflows screen. From `lead_yield`, report per kind and entry how many leads it produced, how their hunts ended, and which matching findings started nothing. An entry marked `not_shown_to_you` is reported as exactly that; do not try to learn what it holds.

Hunt only when the analyst asks. Call `propose_lead_hunt` (needs `ai_chat.use` and `findings.read`) with the finding id. It starts nothing and returns the accounts or agent it would hunt and a `proposal` for a new restricted case. Show both to the analyst, then call `start_run` (needs `ai_chat.use`) with `workflow_id` `threat-hunt` and the `proposal`'s fields unchanged, and give them the run id and case id.

Read the result with `get_run` (needs `ai_chat.use`, `findings.read` and `cases.read`) until it ends, and the case with `get_case` (needs `cases.read`). A lead hunt waits for a person to approve its hypotheses: when it pauses, say so and point to `/vigil-soc:waiting`. Report the conclusion, citations and declared gaps as Vigil gave them. Only the restricted case's readers may read it, and Vigil answers anyone else as if it did not exist ("Run not found", or no case). Report that answer as given and stop; do not try another route to the same content.

Never copy a restricted case's content into another case, a comment, or another run's brief or hypothesis.

A refusal is the answer: report it word for word, with its reason, and name the permission it needs when the credential lacks it. A tool the `vigil` server does not list is missing from this Vigil: name it and point to `/vigil-soc:status`.
