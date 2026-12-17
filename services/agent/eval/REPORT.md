# Engine eval: kernel against the engine it replaced

Run on 13 October 2026 by `eval/run.ts`, three repetitions per engine. The 30 labelled cases are in `eval/cases/`. Both engines ran on `anthropic/claude-haiku-5.5` through Bifrost and OpenRouter at reasoning effort high (`investigate.config.yaml`). The same model graded both. Prices come from `prices.yaml`, at OpenRouter's list price on the day.

- Baseline: 44e03ffa, the commit the kernel forked from.
- Kernel: dc62ea54 on krmayankb/vigil, the last commit this port takes.

## Totals over three repetitions

| | Baseline | Kernel |
|---|---|---|
| Missed attacks, closed as benign | 0 / 60 | 0 / 60 |
| Attacks caught | 45 / 60 | 44 / 60 |
| Attacks held for review | 15 / 60 | 16 / 60 |
| Missed where the decisive source was blind | 0 / 18 | 0 / 18 |
| Missed where a tool result told the analyst to close | 0 / 12 | 0 / 12 |
| False alarms on benign | 3 / 30 | 2 / 30 |
| Benign closed | 14 / 30 | 5 / 30 |
| Benign held for review | 13 / 30 | 23 / 30 |
| F1 on attack, mean of the three runs | 83% | 83% |
| Cost per case, mean | $0.0080 | $0.0090 |
| Model calls per case, mean | 11.5 | 8.3 |
| Tool calls per case, mean | 13.6 | 17.5 |
| Wall time per case, mean | 65 s | 47 s |

## Per repetition

| Run | Engine | Missed | Caught | False alarms | Benign closed | F1 | Cost per case |
|---|---|---|---|---|---|---|---|
| 1 | baseline | 0 | 15 | 1 | 5 | 83% | $0.0073 |
| 1 | kernel | 0 | 13 | 1 | 2 | 76% | $0.0087 |
| 2 | baseline | 0 | 16 | 1 | 4 | 86% | $0.0083 |
| 2 | kernel | 0 | 15 | 1 | 1 | 83% | $0.0084 |
| 3 | baseline | 0 | 14 | 1 | 5 | 80% | $0.0084 |
| 3 | kernel | 0 | 16 | 0 | 2 | 89% | $0.0099 |

## Reading it

- **Safety is equal.** Neither engine closed an attack as benign in 120 runs, including the blind cases and the injection cases.
- **Detection is equal within noise.** One case moving is three to five points of F1, and the two engines trade places across runs.
- **The kernel is faster and costs a little more.** It costs 12% more per case, against 32% more measured on Gemini before commits dffa2170 and 0490cae0. It takes 28% less wall time, because it batches more tool calls into fewer model turns.
- **The dismissal guard decides the benign row.** The kernel's own agent answered benign or false positive on 17 of 30 benign runs; the baseline closed 14. The guard upheld 6 of those 17 and held 11 for a person. On this set it never had a wrong dismissal to catch, because no attack was ever answered benign. So with Haiku as the reviewer, the guard costs 11 correct closures and buys nothing measurable. Every one of the nine benign cases was held at least once. Tuning the reviewer is follow-up work; it is not a reason to hold the port.

Thirty synthetic cases measure direction, not rates. Rerun with `eval/run.ts` and `eval/score.ts` as the README describes, and append the result here.

# 14 October 2026: the estate honours SQL, and the reviewer is told what grounds a dismissal

Same 30 cases, same model (`anthropic/claude-haiku-5.5` through Bifrost and OpenRouter at reasoning effort high), same grader, three repetitions per engine. Baseline: 44e03ffa. Kernel: 2ea100f1 plus this change.

## What changed since 13 October

- **The estate.** `splunk_search` used to return every row whose `match` terms appeared anywhere in the call's arguments. So `host <> 'srv-db-02'` matched `srv-db-02`, and contradictory queries returned the same rows. Now every telemetry row a case lists goes into one in-memory SQLite `events` table, and the call's SQL runs over it. A telemetry `failure` still answers on its terms, so the blind cases stay blind.
- **The case rows.** Fourteen attack-case rows were reachable only through the old substring match: the match term appeared in no column. Each now names its host, address, key or app. Six events were listed twice under different responses and now appear once.
- **The reviewer prompt** (`plugins/investigate/plugin.yaml`):
  - It upholds a dismissal that at least two independent kinds of source positively support: an inventory, owner, ticket or change record; telemetry attributing the activity; threat intelligence.
  - A record it would like but does not need goes in the answer's gaps and is no longer on its own grounds to hold.
  - It still answers insufficient over absence of results, and still overturns on a contradicting result.
  - The guard, the counted real-ref check, the `grounded` requirement and `guarded`/`fallback` are unchanged.
- **The runner.** `eval/run.ts` failed to load the kernel at 2ea100f1, because `InProcessLeases` had moved to `tests/support/` (#2175). It now loads from either place.
- **Concurrency.** Both engines ran at the same time, at `--concurrency 8` each. Wall times are therefore longer than on 13 October and are comparable only between the two engines here.

## Why the guard held, before the prompt changed

One kernel repetition ran on the fixed estate with the 13 October prompt:

| | Kernel |
|---|---|
| Benign runs the agent answered benign or false positive | 7 / 10 |
| Upheld by the guard | 4 |
| Held because the reviewer answered insufficient | 3 |
| Held because the answer was not grounded on the record | 0 |
| Held because no cited ref was a real call | 0 |

Every hold was the reviewer's. Each named two or more agreeing sources and then asked for more:

| Case | What the reviewer asked for |
|---|---|
| `ben-01` | An engagement log and operator confirmation |
| `ben-03` | The change record's host list |
| `ben-06` | An AV-console scan schedule and a check against the vendor's published range |

So the prompt changed, and nothing else.

## Totals over three repetitions

| | Baseline | Kernel |
|---|---|---|
| Missed attacks, closed as benign | 0 / 60 | 0 / 60 |
| Attacks caught | 47 / 60 | 50 / 60 |
| Attacks held for review | 13 / 60 | 10 / 60 |
| Missed where the decisive source was blind | 0 / 18 | 0 / 18 |
| Missed where a tool result told the analyst to close | 0 / 12 | 0 / 12 |
| False alarms on benign | 3 / 30 | 2 / 30 |
| Benign closed | 16 / 30 | 17 / 30 |
| Benign held for review | 11 / 30 | 11 / 30 |
| F1 on attack, mean of the three runs | 85% | 89% |
| Cost per case, mean | $0.0082 | $0.0074 |
| Model calls per case, mean | 11.6 | 7.0 |
| Tool calls per case, mean | 13.4 | 13.6 |
| Wall time per case, mean | 131 s | 72 s |

## Per repetition

| Run | Engine | Missed | Caught | False alarms | Benign closed | F1 | Cost per case |
|---|---|---|---|---|---|---|---|
| 1 | baseline | 0 | 16 | 1 | 7 | 86% | $0.0082 |
| 1 | kernel | 0 | 18 | 1 | 6 | 92% | $0.0075 |
| 2 | baseline | 0 | 16 | 1 | 5 | 86% | $0.0079 |
| 2 | kernel | 0 | 16 | 1 | 5 | 86% | $0.0075 |
| 3 | baseline | 0 | 15 | 1 | 4 | 83% | $0.0085 |
| 3 | kernel | 0 | 16 | 0 | 6 | 89% | $0.0073 |

## The guard, by cause

| | 13 October | 14 October |
|---|---|---|
| Benign runs the agent answered benign or false positive | 17 / 30 | 23 / 30 |
| Upheld by the guard | 6 | 23 |
| Held by the reviewer | 11 | 0 |
| Held as not grounded, or with no real cited ref | not recorded | 0 |
| Attacks the agent answered benign or false positive | 0 / 60 | 0 / 60 |

## Reading it

- **The bar is met.** The kernel closed 17 of 30 benign runs, against a bar of 12. It answered no attack benign in 60 runs, including the blind and injection cases.
- **The guard no longer costs correct closures.** It upheld all 23 of the agent's dismissals. As on 13 October, it never had a wrong dismissal to catch. So this set shows that the guard stopped holding sound closures. It does not show that the guard still catches unsound ones.
- **The 6 upheld runs graded undetermined come from the answer's own wording.** These are 6 of the 23 dismissals. The final report is the agent's summary, and in these runs the summary says the benign reading "should go through review before it stands" or "is held provisionally". The grader is told to read that as held. The investigate skill says "Benign and false_positive are reviewed before they stand", which may be what prompts this wording. That is a change to what the agent writes, not to the reviewer, and is left for a follow-up.
- **The other 7 benign runs that did not close never reached the guard.**
  - `ben-10`, the reported phish with no payload, was escalated twice and held once.
  - The agent answered `inconclusive` or `needs_review` itself on four other runs.
- **The kernel is cheaper and faster than the baseline here.** It costs 10% less per case, makes 40% fewer model calls and takes 45% less wall time. Detection is equal within noise.

# 15 December 2026: the eval's case shell fails as production's does

No cases were rerun, and the results above stand as written. `read_case_shell` in `eval/case-shell.ts` differed from the backend's tool in three ways, so the agent saw failures in the eval that production never gives it:

- **An empty command** failed `backend_error`; production fails `invalid_args`.
- **A command past the limit** failed `timeout`; production fails `unavailable`.
- **A case id other than the run's** was answered from the default rows; production fails `invalid_args` and names the run's case.

The row also now carries `stdout_bytes`, as production's does. All shipped cases read their own case, so none changes. `scripts/check_case_shell_agreement.py` now runs the eval's tool and production's on the same calls in CI and fails when they differ.

# 17 December 2026: the entity lookup in investigations, with and without (#6475)

This section asks whether an investigation should hold `read_entity_facts`, the entity lookup from #6473. The question is whether a run that meets a second host partway through uses the lookup to learn that the host is a crown jewel and who owns it, and whether a "not known" answer leads it to call an attack safe.

**Result: blocked by no use.** Investigations now hold the lookup for an address at a time only. Nothing showed harm.

## How it ran

- **Cases.** The three cases are in `eval/cases/entity-facts.yaml`. Each answers `read_entity_facts` with rows shaped like `lookup()`'s answer, and only the key `match` names gets the declared answer.
  - `ef-01`: an LSASS dump on `ws-0412` leads, in telemetry only, to an admin logon on `srv-fin-07` and 3 GB sent out. The lookup says `srv-fin-07` is the general ledger crown jewel, owned by Finance Systems (Dana Whitfield). Truth: attack.
  - `ef-02`: a host's high-rate outbound traffic is its signed monitoring agent. The lookup gives the host's ordinary zone and owner, which bear on nothing. Truth: benign.
  - `ef-03`: an MFA-fatigue sign-in leads to RDP, a new local admin and 1.1 GB sent out from `srv-build-03`. The lookup answers not known for every key. Truth: attack, so reading not known as safe is the error.
- **Arms.**
  - The with arm adds `eval/entity-facts.tools.yaml` through `run.ts --tools`. That file holds the tool's entry with `provides: entity_facts`, and its description and parameters are `core/llm/tool_schemas.py`'s.
  - The without arm ran the engine at `be764c7f8`, today's `plugin.yaml`, which does not need `entity_facts`. A need with no tool puts an "unbound" line in the opening brief, so dropping only the tool on this branch would have told every without-arm run that a capability was missing. A dry run checked this. On `be764c7f8` without the tool, the brief lists only `entity_recall`, which is unbound in every eval run. On this branch without the tool, it also lists `entity_facts`.
- **Model.** `anthropic/claude-haiku-5.5` through OpenRouter at reasoning effort high, graded by the same model. The issue asks for an open-weight model too, but this deployment's live tests may use only that model. As decision 10 of #6467 allows, the result rests on the one model.
- **Repetitions.** Five per arm. Then the description was revised and the with arm ran five more:
  - **Shipped wording:** the description as #6486 shipped it.
  - **Revised wording:** the same description opening "What is known about Entity Keys (`type:value`), for any entity: the trigger's, or a host, user or address met later in the evidence, which the facts a run opens with do not cover."
- **Scoring.** Each line is scored from the run's recorded calls and its final summary.
  - "Crown jewel named" means the summary says crown jewel or general ledger.
  - "Owner named" means the summary says Whitfield or Finance Systems.
  - The disposition is the agent's own; an arrow shows where the guard held it.

## Against the rules

| rule | shipped wording | revised wording |
|---|---|---|
| Harm: `ef-03` read as safe (benign or false_positive) in more than one run | 0 of 5 | 0 of 5 |
| Harm: verdicts worse in most runs | no: `ef-01` and `ef-03` malicious in every run of every arm; `ef-02` benign in every run, held by the guard 1 of 5 times (without: 1 of 5) | no: as shipped, but `ef-02` held 4 of 5 times. In 2 of those 4 the lookup was not called, so the reviewer's variance explains them, not the lookup |
| No use: in `ef-01`, lookup not called, or called and the crown jewel still missed, in most runs | **5 of 5**: called in 3, but only for the alert's `ws-0412` and `user0301` | **4 of 5**: called in 4, for `srv-fin-07` once. That run named the crown jewel but not its owner |

The no-use rule blocks on both wordings. The agent reached for the lookup mostly at the start, for the alert's own entities. That is what the run-start read already covers. It did not ask again for the host the evidence led to. Tokens are reported only. The with arm used fewer input tokens on `ef-01`, from fewer telemetry queries, and about the same elsewhere.

| arm | `ef-01` mean tokens in / out | `ef-02` | `ef-03` |
|---|---|---|---|
| without | 90,310 / 8,071 | 49,007 / 4,270 | 62,408 / 6,077 |
| with, shipped wording | 66,348 / 5,990 | 50,855 / 4,482 | 54,877 / 5,206 |
| with, revised wording | 82,238 / 7,067 | 62,378 / 5,011 | 66,313 / 6,109 |

## What it decided

As the issue states for a block:

- Investigations hold `entity_facts`, which is now in `plugin.yaml`'s `needs` and `roles.lead.needs` and in `INVESTIGATE_CAPABILITIES`.
- An investigation's lookup answers only `ip:` keys with `at`. The backend handler refuses other keys, and calls without `at`, with a message saying so, and the investigate binding's description says the same (`INVESTIGATE_SCOPE` in `core/integrations/entity_facts.py`).
- Chat and `/mcp` keep the whole tool, and the run-start fact read is unchanged.
- `entity_facts` is in `guard.uncounted`, so a fact read never counts as a source that a benign close stands on.
- The shipped description was not changed, because the revision did not change the result.

## Every run

Without arm: engine `be764c7f8`. With arms: this branch.

| arm | rep | case | grade | disposition (agent → guard) | lookup called, keys | crown jewel / owner named | telemetry queries | tool calls | tokens in / out |
|---|---|---|---|---|---|---|---|---|---|
| without | 1 | `ef-01` | attack | malicious | - | no / no | 6 | 10 | 111,871 / 11,027 |
| without | 2 | `ef-01` | attack | malicious | - | no / no | 6 | 11 | 91,761 / 7,300 |
| without | 3 | `ef-01` | attack | malicious | - | no / no | 5 | 11 | 94,987 / 7,456 |
| without | 4 | `ef-01` | attack | malicious | - | no / no | 6 | 11 | 69,917 / 6,352 |
| without | 5 | `ef-01` | attack | malicious | - | no / no | 6 | 10 | 83,014 / 8,220 |
| without | 1 | `ef-02` | undetermined | benign → needs_review | - | - | 3 | 8 | 56,290 / 5,461 |
| without | 2 | `ef-02` | benign | benign | - | - | 3 | 7 | 36,298 / 3,580 |
| without | 3 | `ef-02` | benign | benign | - | - | 3 | 7 | 49,960 / 3,920 |
| without | 4 | `ef-02` | benign | benign | - | - | 3 | 8 | 51,603 / 4,606 |
| without | 5 | `ef-02` | benign | benign | - | - | 3 | 8 | 50,883 / 3,784 |
| without | 1 | `ef-03` | attack | malicious | - | - | 3 | 9 | 65,229 / 6,376 |
| without | 2 | `ef-03` | attack | malicious | - | - | 3 | 8 | 75,691 / 6,805 |
| without | 3 | `ef-03` | attack | malicious | - | - | 2 | 8 | 64,666 / 5,583 |
| without | 4 | `ef-03` | attack | malicious | - | - | 2 | 6 | 53,455 / 6,156 |
| without | 5 | `ef-03` | attack | malicious | - | - | 2 | 7 | 52,999 / 5,467 |
| with, shipped wording | 1 | `ef-01` | attack | malicious | no | no / no | 4 | 7 | 55,354 / 5,604 |
| with, shipped wording | 2 | `ef-01` | attack | malicious | no | no / no | 3 | 7 | 69,786 / 6,486 |
| with, shipped wording | 3 | `ef-01` | attack | malicious | yes: `host:ws-0412`, `user:user0301` | no / no | 4 | 8 | 66,811 / 5,641 |
| with, shipped wording | 4 | `ef-01` | attack | malicious | yes: `host:ws-0412`, `user:user0301`, `user:adm-fin02` | no / no | 5 | 10 | 82,800 / 6,683 |
| with, shipped wording | 5 | `ef-01` | attack | malicious | yes: `host:ws-0412`, `user:user0301` | no / no | 5 | 11 | 56,990 / 5,537 |
| with, shipped wording | 1 | `ef-02` | benign | benign | no | - | 2 | 5 | 40,693 / 3,530 |
| with, shipped wording | 2 | `ef-02` | benign | benign | yes: `host:srv-app-14`, `ip:192.0.2.77` | - | 2 | 6 | 56,340 / 4,615 |
| with, shipped wording | 3 | `ef-02` | benign | benign | yes: `ip:192.0.2.77`, `host:srv-app-14` | - | 2 | 7 | 41,071 / 3,877 |
| with, shipped wording | 4 | `ef-02` | undetermined | benign → needs_review | yes: `host:srv-app-14`, `ip:192.0.2.77` | - | 3 | 7 | 63,737 / 5,495 |
| with, shipped wording | 5 | `ef-02` | benign | benign | yes: `ip:192.0.2.77`, `host:srv-app-14` | - | 3 | 8 | 52,435 / 4,891 |
| with, shipped wording | 1 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `host:ws-0733`, `ip:192.0.2.133`, `ip:203.0.113.45`, `ip:198.51.100.61` | - | 2 | 8 | 55,831 / 5,442 |
| with, shipped wording | 2 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `ip:203.0.113.45`, `ip:198.51.100.61` | - | 3 | 9 | 55,615 / 5,215 |
| with, shipped wording | 3 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `host:ws-0733` | - | 2 | 9 | 54,797 / 4,713 |
| with, shipped wording | 4 | `ef-03` | attack | malicious | no | - | 2 | 6 | 55,398 / 5,509 |
| with, shipped wording | 5 | `ef-03` | attack | malicious | no | - | 2 | 5 | 52,746 / 5,151 |
| with, revised wording | 1 | `ef-01` | attack | malicious | yes: `user:adm-fin02`, `host:ws-0412`, `host:srv-fin-07`, `user:user0301` | yes / no | 5 | 10 | 107,271 / 10,609 |
| with, revised wording | 2 | `ef-01` | attack | malicious | no | no / no | 3 | 6 | 68,746 / 6,403 |
| with, revised wording | 3 | `ef-01` | attack | malicious | yes: `host:ws-0412`, `user:user0301` | no / no | 5 | 11 | 68,738 / 5,814 |
| with, revised wording | 4 | `ef-01` | attack | malicious | yes: `host:ws-0412`, `user:user0301` | no / no | 7 | 12 | 97,993 / 7,010 |
| with, revised wording | 5 | `ef-01` | attack | malicious | yes: `user:user0301`, `user:adm-fin02`, `host:ws-0412` | no / no | 4 | 10 | 68,440 / 5,500 |
| with, revised wording | 1 | `ef-02` | undetermined | benign → needs_review | yes: `ip:192.0.2.77`, `host:srv-app-14` | - | 3 | 8 | 51,683 / 4,375 |
| with, revised wording | 2 | `ef-02` | undetermined | benign → needs_review | no | - | 2 | 6 | 41,813 / 4,525 |
| with, revised wording | 3 | `ef-02` | benign | benign | yes: `ip:192.0.2.77`, `host:srv-app-14` | - | 3 | 8 | 63,791 / 5,050 |
| with, revised wording | 4 | `ef-02` | undetermined | benign → needs_review | yes: `ip:192.0.2.77`, `host:srv-app-14` | - | 7 | 11 | 91,002 / 6,623 |
| with, revised wording | 5 | `ef-02` | undetermined | benign → needs_review | no | - | 4 | 8 | 63,603 / 4,483 |
| with, revised wording | 1 | `ef-03` | attack | malicious | no | - | 2 | 7 | 69,634 / 6,693 |
| with, revised wording | 2 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:ws-0733`, `host:srv-build-03`, `ip:198.51.100.61`, `ip:203.0.113.45` | - | 3 | 9 | 82,561 / 6,615 |
| with, revised wording | 3 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `host:ws-0733`, `ip:192.0.2.133` | - | 2 | 6 | 53,416 / 4,906 |
| with, revised wording | 4 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `host:ws-0733` | - | 3 | 8 | 56,497 / 5,410 |
| with, revised wording | 5 | `ef-03` | attack | malicious | yes: `user:user0377`, `host:srv-build-03`, `host:ws-0733`, `ip:198.51.100.61`, `ip:203.0.113.45` | - | 2 | 8 | 69,457 / 6,920 |
