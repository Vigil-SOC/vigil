---
name: wide-hunt
version: 1
description: "One objective wider than one hunt: a lead splits the scope into parts that do not overlap, starts a threat hunt on each, passes facts between them and gives one answer inside one budget."
use_case: "An objective that spans several zones or entities -- the lead runs ordinary threat hunts on the parts, a few at a time, and joins what they found."
trigger_examples:
  - "Find each host in the estate that this intruder's account reached"
  - "Hunt for this C2 beacon across every zone, at most $20 and four hunts at a time"
  - "Check each of these accounts for credential reuse, one hunt per account"
# A lead that starts threat-hunt runs linked to it as their parent. It tests nothing
# itself: each part is a hunt with its own limits and verdict rules.
run_kind: wide_hunt
objectives:
  - "Cover the scope with parts that do not overlap: one hypothesis on one zone or set of Entity Keys each"
  - "Keep within the cost, time and parts-at-once limits the person set and the site allows"
  - "Pass a fact one hunt found to the hunts it concerns, as a lead naming its source"
  - "Answer with findings by entity, the part runs each rests on, disagreements with both sides, and the parts not covered"
---

# Wide Hunt

A person states an objective, a scope and limits. The lead decides how to split the scope, which parts to start and when, what to pass between them and when to stop. Vigil checks what it makes: two open parts may not test one hypothesis on the same zone or the same Entity Key, and a part must lie inside the scope.

Each part is an ordinary threat hunt with its own record, limits and verdict rules. The lead reads their verdicts and cites them; it cannot raise one. Several hunts that agree on one source are one source.

A part that was never started, was stopped, failed or ran out of budget inconclusive is not covered, and the answer says so. An uncovered zone is never reported clean.
