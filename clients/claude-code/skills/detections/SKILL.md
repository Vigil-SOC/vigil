---
name: detections
description: Work Vigil's detection rules - list broken, held or flagged rules, read a proposal with its replay and checks, import a rule library at a commit, and approve a rule the import check holds. Use when asked about detection rules, proposals, rule libraries or held rules.
argument-hint: [rule id, proposal id, repo or question]
---

# Detections

Work the detection rules and proposals `$ARGUMENTS` asks about.

Vigil's kernel does the work. This session starts it, steers it and reads it: it does not reason through a workflow itself, and it never acts on Vigil except through the `vigil` MCP tools.

**Rules.** `list_detection_rules` lists rule copies by health (`attention` for every state to act on), stage, `flag`, tool or search `q`, a page at a time from `offset`; `get_detection_rule` reads one with its checks, stage history and the proposals it answers.

**Proposals.** `list_detection_proposals` (narrowed by `state`) and `get_detection_proposal` for one, with its Sigma, copies, replay and every step on its record. Report the replay counts and checks as Vigil gave them.

**Held rules.** Two holds differ; keep them apart in what you say:
- *Held by the import check*: a new repo rule or version that does not count as coverage until its import check passes or a person approves it. List them with `list_detection_rules` and `import_held`; each row's `import_result` (pending, flagged or failed) and `import_reason` say why.
- A row's `held` field is a person's hold: a Revert keeping the rule in shadow, or a switch off keeping it off. It is not the import check.

Approve a rule the import check holds only when the analyst asks: `approve_detection_rule` with the rule id and their reason. Vigil refuses it when lint fails or the rule is not held; its next version is held again.

**Rule libraries.** `read_rule_repo` with the repo (owner/repo, a link or an https URL, `@ref` for a commit or branch) or a library's `source_id` installs nothing: show the commit it read, the files by folder, and each file's `problem`. Let the analyst pick, then `import_rules` with that `commit`, those picks and the same `repo` (a new library) or `source_id` (an update to that library). If Vigil says the repo has moved since, read it again. `remove_rule_library` only when explicitly asked.

**Narrowing.** `dismiss_detection_proposal` and `switch_off_detection_rule` only on request, each with the analyst's reason. Switching off takes a shadow or live rule; a live one's deploy PR is closed at the next rollout sweep. Off is not final: `switch_on_detection_rule`, on request with the analyst's reason, returns an off rule to shadow with no hold, whoever turned it off. Vigil refuses it when the rule's source was removed or its latest version fails lint.

**Permissions.** Reading rules and proposals needs `detections.read`. Approving, importing, removing a library, dismissing and switching off or on need `detections.write`, and so does `read_rule_repo`, although it only reads. A refusal is the answer: report it word for word, with the permission it names.

If a tool named here is missing from the `vigil` server, say which one: this Vigil is older than the skill. Point to `/vigil-soc:status` when the `vigil` server answers nothing at all.
