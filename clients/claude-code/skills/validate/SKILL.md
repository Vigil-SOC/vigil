---
name: validate
description: Red team validation in Vigil - what to emulate next, start an emulation on listed hosts, record an outside engagement and import its steps, and read what each detection layer caught along each attack path. Use when asked to emulate, validate detections, or record or read a red team engagement.
argument-hint: [technique, campaign, engagement id or question]
---

# Validate

Validate Vigil's detections as `$ARGUMENTS` asks: by emulation, or from an outside engagement.

Vigil's kernel does the work. This session starts it, steers it and reads it: it does not reason through a workflow itself, and it never acts on Vigil except through the `vigil` MCP tools.

**What to emulate next.** `get_emulate_next` orders the coverage map's techniques: no rule, unproven, proven with nothing caught, caught but stale, then the rest. It says nothing about which tests a runner holds.

**Start an emulation**, when asked: `start_run` with `workflow_id` `agent-run-mitre_analyst` and no `case_id`, `finding_id` or `restricted`, the brief in `hypothesis` and `context`. It queues and returns `intake_id` and `state: queued`, not a run id; find the run with `list_runs` and read it with `get_run`. For a campaign, the hypothesis names the `campaign-…` skill and a listed host for each role, for example "Run the campaign-remote-service-example campaign with source on lab-a and target on lab-b. Read the campaign-remote-service-example skill." A role with no host runs nothing.

Vigil refuses a host not listed for emulation. Report that refusal as the run gives it, and say that hosts are listed under Settings → Limits & autonomy. A step waiting on the autonomy ceiling has not run: say so and point to `/vigil-soc:waiting`.

**Outside engagements.** `record_engagement` with name, window (`start`/`end`, ISO 8601), `scope` selectors and the `attacker` addresses; it authorizes and starts nothing. Report every `crown_jewels` entry the scope touches. `import_engagement_steps` takes the attacker's steps in the shape of docs/emulators.md (`id`, `technique_id`, `hostname`, `address` or `subject`, `started_at`/`ended_at`, `exit`, `campaign`); report how many were taken, set aside (with each reason) and refused. `change_engagement` and `end_engagement` only on request.

**Results by layer and by path.**
- An engagement: `get_engagement` (no id lists the newest). Report `by_layer`, each of `paths` with its depth, first layers, time to first catch and uncredited steps, and what was set aside and why. `compare_to` another engagement's id shows what improved or regressed.
- Emulation runs: `get_detection_coverage` with `scope="emulated"` and `by_layer`; report `by_layer` and `emulation.paths`.

Report verdicts as Vigil scored them; a step with no exit reads unknown, not missed.

**Permissions.** Reading needs `detections.read`; recording, importing, changing and ending an engagement need `detections.write`; starting an emulation needs `ai_chat.use`, and finding and reading its run with `list_runs` and `get_run` also needs `findings.read` and `cases.read`. A refusal is the answer: report it word for word, with the permission it names.

If a tool named here is missing from the `vigil` server, say which one: this Vigil is older than the skill. Point to `/vigil-soc:status` when the `vigil` server answers nothing at all.
