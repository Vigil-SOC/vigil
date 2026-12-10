---
name: posture
description: Read what Vigil cannot see and what its reports say - the gaps report, detection coverage by layer, the declared site, and the Day 1, Production Start and Proof Reports - and start a gaps run when asked. Use when asked about gaps, coverage, blind spots, posture or the reports.
argument-hint: [what to look at]
---

# Posture

Tell the analyst what their Vigil cannot see and what its reports say, as `$ARGUMENTS` asks.

Vigil's kernel does the work. This session starts it, steers it and reads it: it does not reason through a workflow itself, and it never acts on Vigil except through the `vigil` MCP tools.

**Read.** Use only what the question needs:
- `get_gaps_report`: techniques no active rule declares, blind spots, runs no rule alerted on, rules that broke.
- `get_detection_coverage` with `by_layer` for which layer catches each technique; add `compare_to` or `history` only when asked how coverage moved.
- `get_site_context` for the declared zones, crown jewels and blind spots.
- `get_day1_report`, `get_production_report` and `get_proof_report` for the latest report of each kind. A result with `error` and `status` means there is no record yet; say so and give the status.

Report what the tools return, counts and states as Vigil gave them; a withheld section is withheld, not empty.

**Gaps with no proposal.** Match the gaps report's techniques against the `technique` field of `list_detection_proposals`, and say that is how they were matched; a rejected proposal counts as none. Claim nothing more than the two lists show.

**Gaps run**, only when the analyst asks: `start_gaps_run`, then report its `status` and `message`, or its `error`, as given.

**Permissions.** Gaps, coverage and proposals need `detections.read`; the site and the reports need `platform.read`; a gaps run needs `detections.write` and `ai_chat.use`. Report a refusal as Vigil gave it and name the permission the credential lacks.

If a tool named here is missing from the `vigil` server, name it and point to `/vigil-soc:status`.
