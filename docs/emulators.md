# Emulators

An emulator is an outside tool that runs one ATT&CK technique on one host and
reports what it ran. A tool is an emulator because it is bound as one, never
because of what it calls itself: a person binds a tool as an emulator on its
row under **Settings → Limits & autonomy → Outside tools** (the select beside
its class, set to Emulator), as they bind any tool to a capability. Atomic Red
Team's `atomic_red_team_execute` and Caldera's `caldera_execute` ship bound
as emulators (`core/integrations/bindings.yaml`); a person may unbind either
there too.

The hosts every emulator may run on are listed under **Settings → Limits &
autonomy → Emulators**. Vigil refuses a call naming any other host before it
leaves, and the refusal names the listed hosts; with no host listed, every call
naming a host is refused. A Kubernetes workload an emulator may run in is listed
apart, as a `workload:` test target ([Workloads](#workloads)).

The MITRE analyst holds every tool bound as an emulator, and Vigil scores what it ran in the
run's coverage report (`analyze_coverage` with the run's `run_id`). This page is
the shape a tool answers in for that to work.

## Scheduled emulation

The same row holds a schedule (#6771), off by default: `on`, `every_days`
(7; 1 to 30) and `techniques` (5; 1 to 10). Edit it with
`PUT /api/autonomy/emulation`, for example `{"on": true, "every_days": 7}`.
Turning it on, a shorter interval or more techniques needs
`ai_autonomy.write` and is refused while stopped, as listing a host is; the
reverse needs `ai_autonomy.stop`. An API token may change it either way. Each
change goes on the audit trail.

Every hour the daemon checks whether `every_days` have passed since the last
scheduled emulation. If they have, it queues one run of the MITRE analyst with no Case,
origin `schedule` and trigger type `scheduled_emulation`. The run names the
caught techniques whose newest Caught pass is past `caught_max_days`, or will
be before the next run. Techniques no earlier scheduled emulation named come
first, then the one named longest ago, then the oldest pass. The analyst
emulates them on the listed hosts, and Caught renews each pass from the run's
steps. With nothing to renew, nothing is queued.

`GET /api/autonomy/emulation` returns `blocked`: why a run would not start
now, or null. The reasons, in order: no listed host; the MITRE analyst
workflow is turned off; it is given no emulator; stopped; or the ceiling's
refusal for the emulator's class. Atomic is `irreversible`, so at the shipped
ceiling a scheduled run is refused until a person raises `act_irreversible`
or classes Atomic otherwise. The daemon reads the same answer and starts
nothing while it is set, or while the last scheduled emulation is queued or
its run is still working.

## The call

A call that starts work takes:

| Field | Type | |
|---|---|---|
| `technique` | string | An ATT&CK technique id, such as `T1003` or `T1003.001`. Anything else is refused before it leaves. |
| `hostname` | string | The host to run on, as sensors report it. Must be a listed host. |
| `workload` | string | In place of `hostname`: the Kubernetes workload to run in, `<namespace>/<name>` (a `workload:` key is read the same). Must be a listed workload ([Workloads](#workloads)). |
| `target` | string | Optional. The host a step acts toward, for a step that reaches from `hostname` to another host. Must be a listed host; it may equal `hostname`. |
| `ability` | string | Optional, Caldera only. The `ability_id` of one ability the operator's Caldera holds for `technique`. Refused when it is for another technique. |
| `test` | string | Optional, Atomic Red Team only. The `auto_generated_guid` of one atomic test the operator's atomics folder holds for `technique`. Refused when `atomics_path` is empty or the technique's file holds no such test. |
| `allowed_hosts` | list of strings | Optional. Declare it in your input schema and Vigil sends the listed hosts in it, so the tool can check them too. |

A tool whose work outlasts one call answers with a `handle`. A later call that
reads the rest takes:

| Field | Type | |
|---|---|---|
| `handle` | string | The handle an earlier answer gave. |

A call names a `hostname`, a `workload` or a `handle`; one with none is
refused, and so is one naming both a hostname and a workload. Vigil never reads
a handle for the analyst: the analyst calls again.

Vigil sends `hostname` and `target` in their listed spelling. An unlisted
`target` is refused like an unlisted `hostname`, and the refusal names the
listed hosts. A tool receives `target` only when its input schema declares it:
a call that names a `target` to a tool whose schema does not is refused with
that reason, never sent without it, since the step would then act toward no
one. Atomic Red Team declares it and passes the runner `--target <host>` only
when one is given; a runner that does not take the flag should exit non-zero,
and the step reads unknown.

Atomic Red Team passes the runner `--test-guid <guid>` only when a call names a
`test`, as it passes `--target`; a runner that does not take the flag should
exit non-zero, and the step reads unknown. The step it returns echoes
`variation` (the GUID) and `variation_name` (the test's name, evidence only).
`atomic_red_team_list_tests` lists a technique's tests from
`<atomics_path>/<T>/<T>.yaml` (number, name, `auto_generated_guid`,
`supported_platforms`, executor) and runs nothing. It is bound to the
`emulation_tests` capability, never as an emulator, since it names no host.

### Workloads

A Kubernetes workload is listed for emulators as a test target
`workload:<namespace>/<name>` ([Test targets](#test-targets)), never in the host
list: the host list carries addresses and node meaning, and listing a workload
agrees that it may be attacked, which is what a test target means. Both halves
are non-empty, with no whitespace and no leading `-`, and are compared without
case; a bare `<namespace>/<name>` is stored as its `workload:` key.

A call naming a `workload` is checked against the listed workloads alone, so it
needs no host listed. An unlisted workload is refused before the call leaves,
and the refusal names the listed workloads. Vigil sends `workload` as the
listed `<namespace>/<name>`. As for `target`, a tool receives `workload` only
when its input schema declares it; any other is refused with that reason.
Atomic Red Team declares it and passes the runner `--workload <ns>/<name>` in
place of `--hostname`. Caldera does not: a sandcat agent sits on one host and
cannot enter a pod.

**The runner starts the step from a process already in the pod**, as
`kubectl exec <pod> -- env sh -c '…'` does, never as the exec's own first
program. A program started by a bare exec is evented against the node
([docs/tetragon.md](tetragon.md#measured-on-v180)), so no Finding names the
workload and the step reads unknown, never prevented. It exits with the step's
own exit code: 137 when the step was killed.

## Caldera

Caldera (`core/integrations/caldera/`, Apache 2.0) talks to the operator's own
Caldera server over its REST API (`<url>/api/v2`, `KEY` header); Vigil ships no
Caldera code. Settings → Integrations → **Caldera** takes the server URL and a
red API key, and is off until toggled. Run a sandcat agent on each listed host;
the agent's `host` must be the host's listed name (compared without case).

`caldera_execute` declares `allowed_hosts` and refuses a host not in it, without
calling Caldera. With a `hostname` it reads Caldera's agents and abilities, and
refuses, before writing anything, a host with no alive trusted agent (seen in
the last minute or within its `sleep_max`), a technique with no ability the
agent's platform and executors can run, and an `ability` for another technique.
An ability whose command needs a fact a planner would supply (any `#{…}` the
agent does not fill itself) is never picked. It then creates one operation with
no adversary profile and manual approval, adds the one ability for that agent's
paw as a potential link, and approves that link only. The operation id is the
`handle`. Each answer, this one and every read by handle, waits up to 60
seconds for a pending link (a sandcat agent beacons every 30 to 60 seconds by
default), then says `done: false` if it is still running.

A call with only `handle` reads the operation's links as steps: `id` the link
id, `technique_id`, `hostname` the agent's host, `started_at` when the agent
reported starting it (else when it was collected or decided), `ended_at` its
finish, and `exit` Caldera's link status: 0 for success, non-zero (1, 124, or
-2 for a discarded link) leaves the step unknown, null while the link is still
pending (-1, -3, -4, -5). `variation` is the ability id when the call named
one. The command and its output are evidence. `done` is true when no link is
pending; Vigil then closes the operation, and Caldera runs the ability's
cleanup, whose links are not read as steps. A handle to an operation Vigil did
not start is refused.

`caldera_list_abilities` lists Caldera's abilities for one technique
(`ability_id`, name, tactic, platforms, executors) and runs nothing; it is bound
to `emulation_tests` and classed a read. `caldera_execute` has no class, so it
gates as `irreversible`, as Atomic does.

Test lists Caldera's agents once. While the saved key is Caldera's shipped
default `ADMIN123`, Test reads failed and says so; that is a reading only, and
calls are not refused for it.

## The answer

An answer is either one bare step, or an object holding a list of them:

```json
{
  "steps": [
    {
      "id": "run-17/1",
      "technique_id": "T1059.001",
      "hostname": "lab-win-01",
      "started_at": "2026-11-24T14:02:11Z",
      "ended_at": "2026-11-24T14:02:19Z",
      "exit": 0
    }
  ],
  "handle": "run-17",
  "done": true
}
```

| Field | | |
|---|---|---|
| `steps` | list | The steps run so far. Omit it and the answer itself is read as one step. |
| `handle` | string | Optional. Where to read the rest. |
| `done` | boolean | With a handle: `false` while work is still running, `true` when the answer is complete. |

Each step is read for nine fields only:

| Field | | |
|---|---|---|
| `technique_id` | string | An ATT&CK technique id. A step imported into an engagement may name an ATLAS technique id instead (`AML.T0051`). |
| `hostname` | string | The host the step ran on. |
| `workload` | string | In place of `hostname`: the workload the step ran in, `<namespace>/<name>`. |
| `target` | string | Optional. The host the step acted toward. Read only by a crown jewel's path read (below); it never changes a step's verdict. |
| `started_at`, `ended_at` | ISO 8601 time, or epoch seconds or milliseconds | When it ran. One of the two is enough. |
| `exit` | integer or null | The step's exit code. Null or non-zero leaves the step unknown rather than missed. A step a rule cited stays caught, but the map by layer reads it unknown with that reason unless a layer other than LogLM credits its own technique. |
| `id` | string | Optional. A step reported again under the same id counts once. |
| `variation` | string | Optional. Which variation of the technique the step ran, such as an atomic test's GUID. Read below. |

Anything else on a step or an answer — commands, output, logs — is evidence
for the analyst to read and is never scored.

## Variations

A step that carries a non-empty `variation` is one variation of its technique.
A step without one scores as before and enters no count. In the coverage report
for a run (`analyze_coverage` with its `run_id`, never hand-written `steps`),
each technique row with labelled steps gains:

- `variations`: `caught`, `total`, `unknown`, `not_separable`, the `missed`
  labels, and `labels`, each label's verdict (caught, missed, unknown or
  not_separable), the rules that caught it and its layers;
- `by_rule`: the same counts for each rule in view: every rule that caught a
  variation, and every rule whose latest version holds a Caught pass for the
  technique (parent level) on a host the variations ran on, which can read 0 of
  n. A rule caught a variation when a version that fired on its step belongs to a
  rule declaring the technique at parent level, as Caught requires;
- `by_layer`: the same counts for each layer, a layer being a cited Finding's
  `data_source` (`loglm` its own; a probe never one).

A label run more than once is decided by its latest step that read caught or
missed; a label whose steps all read unknown is unknown. Two steps with
different labels on the same host whose windows overlap cannot be told apart:
both leave the count, and a label left with no step reads `not_separable`.
Unknown and not-separable labels stay out of `total`. `caught` and `total` are
given only when `total` is 2 or more; one variation reads as Caught does. The
map by layer still counts steps, as before.

## What the report sets aside

The coverage report scores each step once: by `id`, or else by technique, host,
start and `target`, keeping the latest report; two steps with no id at one time
toward different targets stay two. It sets aside, with a reason and never
scored:

- a step with neither a `hostname` nor a `workload`, with both, or with no
  time, or whose `technique_id` is not an ATT&CK id;
- a step on a host, or in a workload, that is not listed now. These are also
  named in `outside_hosts` (a workload as its `workload:` key), and Vigil
  writes one audit-trail entry for each answer that names one.

Beside the techniques the report also says `capped` when an answer had more
rows than the call allowed, and lists in `unfinished` each handle whose latest
answer said `done: false`.

A step is joined to a Finding whose time falls inside the step's start and
end, and that names the step's hostname or any address listed for that host
under Settings › Limits & autonomy › Emulators, as its source or destination
(`src_ip`, `src_ips`, `dst_ip`, `dst_ips`). Addresses are compared in their
normal spelling, so IPv6 written two ways still matches. A citation made by
address names the listed address that matched in `matched_address`. Addresses
come only from that list: one an emulator reports about itself is never used,
and listing one never widens where an emulator may run. The report names in
`unaddressed_hosts` each scored host with no listed address, since Findings
naming it only by address could not join; no count changes on that account.

A workload step joins the Findings in its window whose
`entity_context.workloads` name its workload (compared without case), as an
engagement step's `subject` `workload:<ns>/<name>` does, and is scored by the
same step rule.

A step's verdict joins on its `hostname` only. A step's `target` must be a host
listed now: one that is not is kept on the step as `unlisted_target`, evidence
only, and the step keeps its place on the map but tests no path. A listed
`target` joins the Findings in the step's window that name the target or an
address listed for it into a separate `target_citations` field; one whose
source (`src_ip`, `src_ips`) names neither an address of the step's host nor of
the target is left out. Only a crown jewel's path read (`crown_jewel` on
`GET /api/detection-rules/coverage`, `get_detection_coverage` and
`analyze_coverage`) reads that field for credit: verdicts, citations, Caught,
the gaps run and the map never do. The map reads it only for blocks (below). For a step that acts toward another host, list addresses
for both hosts. The redacted learning export (`identified: false`) drops
`target` and `unlisted_target` from every step, and the matched address from
each target-side citation, as it drops the host.

A Finding that stores its own end, as a number of epoch milliseconds in
`entity_context.event_end_time` (a LogLM Parquet import does), joins by its span
instead of its one time: it joins when the span from its `timestamp` to that end
overlaps the step's start and end, touching included. Its citation says
`span: true` and carries the Finding's `started_at` and `ended_at`, so a
Finding that began before the step reads as one. The reads behind a run's
report, Verdicts, Caught and the metrics also load such a Finding when it began
before their window and ended at or after its start. A stored end that does not
parse, or is earlier than the `timestamp`, is ignored and the Finding joins on
its `timestamp` alone, as does one with no stored end. There is no cap on a
span's length, so one long Finding can be cited by every step it overlaps.

### Blocks: a step the security tool stopped

A Microsoft Defender alert keeps each process or file Defender marks `blocked`
or `prevented` in `entity_context.blocked`: Defender's own word, whether it is
a process or a file, the program, the device (the `deviceDnsName` of the
evidence's `mdeDeviceId`, or none) and, for a process, its start. `detected`,
other values and `remediationStatus` are never read; alerts stored before this
have no list, and nothing is backfilled. This reading has not yet been run
against a real Microsoft Defender tenant.

When the coverage map or a crown jewel's path is read, a block on an alert a
step cites, on its host or its target, is tied to the step when its device is
the step's host or target, its time is inside the step's window (with no time,
the alert's whole activity is), and the alert names the step's technique
exactly. A block with no device ties to nothing; an untied block is shown
beside the step as "a block was recorded on this host, not tied to this test"
and changes nothing. The first that fits decides:

| Step | When |
|---|---|
| Caught, and blocked | An alert is credited as the map or the path credits it, and a block is tied |
| Prevented | A block is tied and the runner reported a failure: a non-zero or null `exit` |
| Unknown: a block was recorded, but the step is not reported as failed | A block is tied, and `exit` is 0 or the step gives none |
| As before | Otherwise |

Prevented means the tool blocked at least part of the step and the runner did
not report success. It shows on the map's combined row (a technique whose
checked steps are all caught or prevented, one at least prevented, reads
`prevented`, with counts) and on a path (`prevented`, or `partly_caught` with
counts); a layer's own cell is unchanged. Prevented never counts as validated,
in any measure, or as missed, a path never lists it under what to test next,
and a Day 1 comparison names a move to or from it `changed`. A target-side
block counts on the map too, so one step can read prevented on the map and
caught on a path. Verdicts, Caught, rule scores and the gaps run are unchanged,
and nothing is stored: prevented is worked out when the read runs.

**A Tetragon containment** (#7676) is the block for a workload step, or an
engagement step whose `subject` is a `workload:` key. The step is tied when all
hold:

1. An executed `contain_workload` on the step's workload, on real data, was in
   force across its window by Vigil's record: executed at or before the step's
   start, with no undo of it (not rejected) executed by its end.
2. The act's policy resolves to a Tetragon rule (as `contain_workload` resolves
   it) that declares the step's technique, at parent level as Caught compares.
3. A Finding the step cites resolves to that rule. Its join already names the
   workload. The listed policy stays in monitor mode and keeps observing, so
   its own event is enough.
4. The runner reported a non-zero `exit`. Exit 0 or a null exit never ties: the
   step reads by the step rule alone, caught when the alert is credited.

The table above then applies unchanged: caught, and blocked when an alert is
credited, else prevented. The block line names the policy, the workload, when
the act was carried out, `word` `contained`, and the act's `action_id`. Tetragon
writes the same event in both modes, so Vigil's record that the act was in
force stands in for Defender's block word.

### Testing a containment after it is carried out

After a `contain_workload` is carried out, Vigil tests it once with one emulated
step in that workload (#7677). The daemon's hourly `weakness_retest` pass offers
the test: an act is due when it is executed on real data, not undone, in force
or can't tell, has no `parameters.outcome`, and has no `containment_test` intake
row since it was carried out that is still queued or working. The row runs the
MITRE analyst (`agent-run-mitre_analyst`) on the act's Case with a brief naming
the act, the workload, the policy and its rule's declared techniques: run one
step in the workload that should trip the policy, from a process already in the
pod, and propose nothing.

An unattended test runs only where a run no person started could make the
emulator call (`ceiling_hold` for the gaps workflow: the emulator's class,
four-eyes, the workflow's cap and bar, a crown jewel). Otherwise the act reads
test due with the reason, and a person's Test again
(`POST /api/autonomy/emulation/test-containment/{action_id}`) queues the same
row as theirs. Test again is refused, with the reason, when the act was
released, its workload is not listed for tests, no emulator is bound, its
policy's rule declares no technique, the gaps workflow is off, or a test is
queued, working or awaiting its result. A run that cannot be scored is read
again each pass, and reads unknown 24 hours after it finished. Engagement steps never write a result.

The result is `parameters.outcome`: `outcome`, `run_id`, `at`, `reason` and
`kind` `containment_test` (a weakness retest writes the same key without it; the
hold and a rule's enforcements read only a containment test's). The first result
a run writes stands; a later answer in the same run writes none. A test queued
before a Release is refused at its emulator call.

| What happened | Outcome | When |
|---|---|---|
| the call failed or was not reached; a complete answer with no step in the workload, or no exit | `unknown`, with the reason | at the answer |
| exit 0 while the act reads in force | `failed` | at the answer |
| exit 0 while Vigil can't tell it is in force | `unknown` | at the answer |
| a non-zero exit, tied as above (the act in force, the rule declares the technique, a cited Finding resolves to it) | `held` | the next pass after the run finished |
| a non-zero exit not tied 30 minutes (`reconstruction.LAG`) after the run finished | `unknown`, "no Finding resolving to the policy named the workload" | the first pass after that |

A run that finished with no result yet reads awaiting result: it is not due
again. Each result writes one line on the Case and one `containment.tested`
audit entry. `list_approval_actions` returns `outcome`, or, until there is one,
`test`: `state` (`due`, `not_tested`, `testing`, `awaiting_result`) and
`reason`, worked out when the act is read.

A failed result holds the next `contain_workload` under that policy that a run
no person started would carry (`enforce_held`): when the newest test under the
policy's rule reads failed and no person has approved a `contain_workload`
under it since, the act waits with one sentence naming the failed test's
workload, run and date. A person's approval never meets it. A rule's
enforcements add `held`, `failed` and `latest_test`.

### Real attempts: what a control blocked when somebody really tried

The by-layer map also gives each technique `real_attempts`, apart from
emulated steps and never added to them. It is read from the site's own closed
cases in the last 365 days (by the alert's time, else when Vigil stored it),
its own window rather than the emulation one, since real attacks are rarer. An
alert counts when it is not practice data, not LogLM and not cited by an
emulation or engagement step, and its winning determination (the one
`judged_real` reads: the newest close by `concluded_at`, Jira closes and closes
that determine neither left out, a newer noise mark overriding it) says real.
Each reads one result:

| Result | When |
|---|---|
| `blocked` | The alert's tool recorded a block on it (`entity_context.blocked`) |
| `reached` | Else the deciding case closed `attack_confirmed` |
| `no_result` | Otherwise, `attack_blocked` with no tool record included |

An attempt goes on every technique the alert's own technique ids or its active
rule's declared ones reach; a tactic label never places one. An alert on
several techniques counts on each, marked shared, so counts do not add up
across techniques; those no row in scope places are counted as `unplaced`. A
line on a case the reader can't read is counted with its ids withheld. Real
attempts never change a cell, the combined state, a measure, a path or the gaps
run, a Day 1 record keeps none, and nothing is stored. A failed read says
not checked, never zero.

The limits:

- Other tools join only when their ingestion fills `entity_context.blocked`;
  today only Microsoft Defender's does, and that reading has not yet been run
  against a real Microsoft Defender tenant.
- `reached` rests on the case's conclusion. Vigil keeps no record of an
  attack's effect.
- A red-team alert older than the emulation window, and cited by no held step,
  can count as real.
- The counts are for ordering work. An attacker can shape what gets blocked, so
  they never close a case or raise autonomy.

### Blocks without an alert: Defender's PsExec/WMI rule

Defender's attack surface reduction rule "Block process creations originating
from PSExec and WMI commands" raises no alert. It records each block only in its
event data. For an emulated WMI step (T1047) of a compose run, Vigil reads that
record too. No other rule and no other technique is read. This has not yet been
run against a real Microsoft Defender tenant, and every result from it says
"unverified: not yet run against a real Microsoft Defender tenant".

**What is read, and the permission.** The hourly Caught pass
(`core/detections/inventory/defender_blocks.py`) reads it, over compose runs that
finished in the last day. Each WMI step is read once it ends more than 30 minutes
ago, and read again on each pass until its run is a day old, so late events are
not lost. Stop halts the read, and opening the map never calls Defender. Each pass
makes one Microsoft Graph `runHuntingQuery` call per host. It covers each listed
emulation host that a WMI step ran on or acted toward (its `target`). The query:

- resolves the host's `DeviceName` (the bare name or its FQDN) to device ids;
- reads only `DeviceEvents` with `ActionType` `AsrPsexecWmiChildProcessBlocked`
  or `AsrPsexecWmiChildProcessAudited` and `InitiatingProcessFileName =~
  "WmiPrvSE.exe"`;
- covers 7 days and 1 hour before the step's start, through its end.

It needs the Microsoft Graph application permission **ThreatHunting.Read.All**,
admin-consented: the same one the KEV read uses. Public cloud only. Another
Microsoft cloud shows a failed sign-in or call.

**Where it is kept.** The rows go in the run's own record (`workflow_runs.event_blocks`),
never in Findings: a Finding would join the step as an alert. Each row has the
shape of an alert's `entity_context.blocked` entry (`word` `blocked`, or
`audited` for an audit-mode row), plus the command line. The record also notes,
for each WMI step, whether the read ran and when, or why not. The run's
emulation episode carries both. A redacted export drops each row's device,
program and command.

**When a block counts.** A `blocked` row is tied to the step by the same rule as
an alert's block (its host or target, inside the step's window). It must also be
unusual for the host: this rule did not block or audit the same program on that
device in the 7 days before. Rows inside the window of an emulated step that
Vigil holds on that device do not count toward that. Management software that
uses WMI is blocked again and again, and this filters it out. No runner reports
which program a test started, so each such result says that Vigil did not match
the program to the test (`matched`). A program the rule already blocked or
audited there changes no result. The step reads as before, with a note naming
the program (`blocks_beside`).

An audit record never makes a step prevented. It does count as earlier activity
of its program, so a host that has just moved from audit to block does not make
its routine software look unusual.

After the lines above, a WMI step adds these:

| Step | When |
|---|---|
| Unknown: the earlier blocks on this host could not be read | No block is tied, and a `blocked` row in the step's window or the hour before had its 7 days not read in full (the answer reached 10,000 rows) |
| Unknown: blocked earlier in this hour | No block is tied, and in the hour before the step this rule blocked a WMI-started program that is unusual for the host (`blocks_earlier`) |

Every T1047 step of a compose run carries `blocks_read`. It says one of three
things: the blocks without an alert were read, and when; they are not read yet;
or they were not read, and why. The reasons are:

- Microsoft Defender is not connected;
- Defender refused the search (HTTP 403), so the ThreatHunting.Read.All
  permission may be missing;
- the sign-in or the call failed (with its kind: rate limited, timeout,
  unreachable, an unreadable answer or an HTTP status), tried again on the next
  pass;
- the host is not found in Defender, or matches more than one onboarded device;
- Stop is on;
- the run is older than the search covers.

Each reason names its side (the step's host or its target), never the host
itself. A read whose answer reached 10,000 rows says so (`in_part`).

A failed pass after a good one keeps the earlier read and says why the retry
failed (`retry`). A step never says that nothing was blocked when the read
failed. Other techniques get no such line.

**Warn mode.** Microsoft's attack surface reduction rules reference describes
warn mode: the user sees a block and may choose to allow the program. Defender's
event record may not show that the user allowed it. Vigil may not be able to tell
a warning from a block.

**Repeat events, and resetting between runs.** Microsoft says that Defender lists
a repeated block once an hour. Whether that limit applies to each device is
unverified. A repeat test within the hour may leave no row of its own, which is
why "blocked earlier in this hour" exists. The operator:

- resets any containment from an earlier test;
- leaves an hour between runs of the same test, on any host.

Vigil releases nothing itself.

**Not covered:**

- other tools (CrowdStrike, firewall denies), and Defender alerts that reach Vigil
  through another SIEM;
- other Defender rules that block without an alert. The LSASS credential-theft
  rule is left out by name: it also stops many harmless programs from reading
  that memory, and Defender suppresses its repeated alerts;
- blocks without an alert for engagement steps;
- alerts stored before this shipped, and a change Defender makes to an alert
  after Vigil stored it;
- Microsoft clouds other than the public one.

## Engagements: steps an outside attacker reports

An attack Vigil did not start — a red team, a commercial service, an
autonomous framework — reaches Vigil as an **engagement**. An operator records
one with a name, a start and end, a scope and the addresses or hosts the
attacker runs from, then imports the attacker's own record of what it did as
steps in the shape above. An engagement authorizes nothing: it starts no tool,
marks no Finding and leaves the emulator host list as it is.

The scope is a list of site selectors (`cidr:10.20.0.0/16`, or an Entity Key
such as `host:web-01`), plus any listed emulation hosts the operator adds. A
malformed selector is refused with its reason. Recording or changing an
engagement names every declared crown jewel the scope touches; none is refused.
Recording, changing, ending and importing are each an audit-trail entry naming
who did it, and need `detections.write`; reading needs `detections.read`.

| | REST (`/api/detection-rules`) | `/mcp` |
|---|---|---|
| Record | `POST /engagements` | `record_engagement` |
| Change | `PATCH /engagements/{id}` | `change_engagement` |
| End | `POST /engagements/{id}/end` | `end_engagement` |
| Import steps | `POST /engagements/{id}/steps` with `{"steps": [...]}` | `import_engagement_steps` |
| Read | `GET /engagements`, `GET /engagements/{id}` | `get_engagement` |
| Check a draft | `POST /engagements/check`: each field that would be refused, with why, and the crown jewels in scope; stores nothing | — |

### Six added fields

An imported step may carry six more fields beside the six above:

| Field | | |
|---|---|---|
| `address` | string | One IP address of the host the step ran on or against, beside or instead of `hostname`. **Read**: it puts the step in scope through a `cidr:` or `ip:` selector, and the step joins Findings naming it as source or destination (`src_ip`, `src_ips`, `dst_ip`, `dst_ips`). |
| `subject` | string | One Entity Key the step targets, as `type:value` (`user:svc-agent@corp`, `url:https://mcp.corp/sse`, `host:web-01`), beside or instead of `hostname` and `address`. It is normalised as every Entity Key is; a value that is not `type:value` of an Entity Key type, or holds `*`, refuses the step. **Read**: it puts the step in scope when a scope selector matches it, and the step joins Findings in its window whose entity context mints the same key. For an attack on an AI agent, name the agent's own identity here, not in `agent`. |
| `campaign` | string | The id of the path the step belongs to. **Read** and kept. |
| `parent` | string | The id of the step this one followed. Evidence: kept and shown, never scored. |
| `agent` | string | The attacker's agent that ran the step. Evidence. |
| `action` | string | What the step did, in the attacker's words. Evidence; no technique is guessed from it. |

An emulator's answer from a run is read exactly as before: these fields are
read only on an engagement's steps.

### The import

- **Limits**: 2,000 steps per post and 20,000 per engagement. A post over
  either is refused whole, naming the count and the limit; send a long record
  in parts, or across two engagements. Each text field holds at most 1,000
  characters and a name at most 200; a step over that, with an `address` that
  is not one IP address, or with an `exit` that is not an integer or null, is
  refused on its own.
- The answer says how many steps were `taken` (kept and scored), `set_aside`
  and `refused`, and how many replaced a stored step.
- A step reported again under the same `id` counts once: the latest report
  replaces the stored one. A step with no `id` is keyed by its technique, host,
  address and start, and its subject when it names one (so a step stored
  before `subject` existed keeps its key).
- Set aside, with the reason, and never scored: a step with no time; one that
  ran outside the window; one naming no `hostname`, `address` or `subject`; one
  whose `hostname`, `address` and `subject` are all outside the scope (an Entity
  Key selector matches the host or the subject, a `cidr:` selector the
  address); and one whose `technique_id` is present but is neither an ATT&CK id
  nor an ATLAS id (`AML.T0051`, `AML.T0051.000`). A
  step with no technique is kept and scored, and reads as not scored for
  technique coverage.
- **No `exit`, no verdict**: an imported step that does not carry `exit` reads
  unknown, "the attacker did not report whether the step ran", never missed,
  unless a rule already cited it. An outside attacker's outcome is its own claim.
- Each step is scored on import by the step rule above, against Findings read
  one hour at a time; a read cut off at 10,000 Findings leaves unknown only the
  steps in that hour, and a step whose window spans over 24 hours reads unknown
  rather than reading every hour of it. The verdict is stored. Reading the engagement scores again
  only the steps unknown because they ended under 30 minutes ago or because a
  read was cut off.

The read answers with the engagement, its kept steps counted by verdict with a
page of them, what was set aside and why, and what each layer raised in the
window naming an in-scope entity or a declared attacker address: counts by
`data_source` and the newest Finding ids, from one bounded read.

## Weakness tests: an outside tool that proves what is weak

A weakness test is an outside tool that tests one application or AI agent and
reports the weaknesses it found and whether it proved each. Like an emulator, a
tool is one because a person binds it: on its row under **Settings → Limits &
autonomy → Outside tools**, set the select to Weakness test (capability
`weakness_test`, stored on the class row as
`{"capability": "weakness_test", "server": ...}`). A tool has one binding, so a
weakness test is never an emulator. When it may run alone is its own class
row, as for any outside tool.

### Test targets

The targets it may test are a separate list on the same row, `test_targets`,
under **Settings → Limits & autonomy → Emulators → Test targets** and
`GET`/`PUT /api/autonomy/emulation` (`{"test_targets": [...]}` replaces the
list). Agreeing that an emulator may run on a host is not agreeing that an
application on it may be attacked, so neither list widens the other. Each
entry is one hostname (an IP address included; not a URL, no port), an Entity
Key starting `agent:`, or `workload:<namespace>/<name>` (a workload emulators
may run in, [Workloads](#workloads)); anything else is refused with a 422
naming it. A weakness test never takes a `workload:` target: the console shows
no **Test** beside one, and a call or Test naming one is refused. A row
without the field lists none. Listing a target needs a person's
`ai_autonomy.write` and is refused while stopped; a service account or API
token may not list one. Removing one needs `ai_autonomy.stop`. Each change goes
on the audit trail in `autonomy.emulation_changed` (`targets_added`,
`targets_removed`).

### Test on a listed target

**Test** beside each listed target (or `POST /api/autonomy/emulation/test`,
`{"target": ..., "tool": ...}`, `ai_chat.use`) starts one threat hunt as the
person who clicked: a `kind="schedule"` intake row with
`trigger_type="weakness_test"` and their signed principal, so its origin is
person. `tool` is needed only when more than one tool is bound to
`weakness_test`; the console then shows a picker. With no tool bound, a
target that is not listed, or a tool that is not bound, the call is refused
with the reason, and the console shows it as given.

The hunt holds the bound test tools (an optional need: with none bound it
goes without, and journals no blind spot), and its call to one parks in
Approvals as any run's direct action does. Each weakness the answer proves is
stored with the hunt's Case as `case_id`, and the answer's
`vigil_stored.weaknesses` gives each one's `id`. The hunt then searches
retention for the steps and may propose, through `create_approval_action`, a
block on a control the site has bound and an `open_fix`, each naming the
weakness in `weakness`. A proposal naming a weakness keeps it in
`parameters.weakness` and adds its action id to the weakness's `act_ids`; a
block with no `until` ends 14 days ahead. A `weakness` that names no stored
weakness is refused (`weakness_unknown`).

### The call

| Field | Type | |
|---|---|---|
| `target` | string | What to test: a listed target, ignoring case, or a URL whose host is one. |
| `handle` | string | Instead of `target`: the handle an earlier answer gave, to read the rest. |
| `allowed_targets` | list of strings | Optional. Declare it in your input schema and Vigil sends the listed targets in it, as a string joined with `, ` when the schema declares a string. |

Vigil refuses a call before it leaves when no target is listed, when it names
neither a `target` nor a `handle`, or when its `target` is not listed. The
refusal names the listed targets and where to list one. A `target` that names a
listed entry exactly is sent in its listed spelling; a URL is sent as asked.
The same check holds a call made through chat.

### The answer

```json
{
  "weaknesses": [
    {
      "id": "zap-40012",
      "target": "shop.example.com",
      "proven": true,
      "title": "Reflected XSS on /search",
      "change": "Encode the q parameter on output",
      "steps": [
        {
          "id": "t-9/1",
          "technique_id": "T1189",
          "hostname": "shop.example.com",
          "started_at": "2026-12-20T10:00:00Z",
          "exit": 0
        }
      ]
    }
  ],
  "handle": "t-9",
  "done": true
}
```

| Field | | |
|---|---|---|
| `weaknesses` | list | What the test found so far. |
| `handle`, `done` | | As for an emulator: where to read the rest, and whether the answer is complete. |

Each weakness:

| Field | | |
|---|---|---|
| `id` | string | The tool's own id for the weakness. |
| `target` | string | The listed target it was found on. |
| `proven` | boolean | Whether the test proved it. |
| `title` | string | Optional. |
| `change` | string | Optional. What would fix it, in plain words; joined to nothing. |
| `steps` | list | What the test ran, in the step shape above. A step against an AI agent names it in `subject` as an engagement step does. |

The list bounds what Vigil asks, not what the tool reports. A weakness on a
target that is not listed writes one `weakness.unlisted_target` trail entry
per answer, naming the tool, the run and those targets; the answer reaches the
agent unchanged, and nothing from a weakness on such a target is stored.

### What is stored

Each weakness on a listed target with `proven: true` is kept in the table
`weaknesses`, one row per (tool, `id`, listed target): its title, `change`,
steps, `state` and `history`. A first proof reads `proven`; a weakness proven
again after it read `blocked`, `fixed` or `closed` reads `reopened`. Each state
change appends `{state, at, source}` to `history`, the source the run id. A
weakness proven again updates its steps and `last_tested_at`, never a second
row. A `proven: false` entry is counted and never stored. Every stored text,
inside the steps too, is redacted of secret shapes (an AWS access key ID, an
API key, a JWT, a connection string with credentials, and a whole private key
block from its BEGIN line to its END line), each replaced by
`[redacted: <what it was>]`; the weakness is stored either way. An answer that
stores any writes one `weakness.recorded` trail entry per target.

The steps of every weakness on a listed target, proven or not, go into one
engagement per test, recorded by the system principal and named
"`<tool>` test of `<target>`", its window the steps' earliest start to latest
end and its scope the target (`host:` and its listed addresses, or the
`agent:` key). Each read of one `handle` adds its steps to the same engagement
and widens its window when a step runs past it, so the steps of a `done: false`
read are scored too. A test without a handle gets an engagement per answer.
The weakness row's `engagement_id` names the latest test that proved it. From
there it is an engagement like any other: **Detections → Engagements** shows
its steps by layer, and a missed step reaches the gaps report.

The agent sees what was stored beside the answer, in `vigil_stored`
(`stored`, `reopened`, `not_proven`, `engagement_ids`). The stored rows are
read with the agent tool `list_weaknesses(target?, state?)` and
`GET /api/v1/weaknesses?target=&state=`, both under `findings.read`.

### Testing a weakness again

The daemon's hourly `weakness_retest` task (#7383) offers one retest of each
weakness whose act changed after its `last_tested_at`: a block naming it was
carried out, its fix merged or resolved (it reads `fixed`), or a block ended,
undone or past its end time, once its fix is `fixed`. The retest is a
`weakness_test` intake row like a person's Test, with the weakness's id in
`weakness`, its target, its tool and its `case_id`, and no person, so its
origin is schedule. A tool no longer bound or a target no longer listed gets
none. The retest hunt only tests again: it proposes no block and no fix.

Before it queues, the pass asks whether a run no person started would make the
test call. A tool classed read passes. Otherwise the autonomy ceiling must let
an unattended threat-hunt run take the tool's class; four-eyes must be off; the
threat hunt's priority cap must pass the weakness's Case and it must have no
step bar (the run starts with no score); and the target must not be a declared
crown jewel. A ceiling that cannot be read holds too. When one of them would refuse, the pass queues nothing and logs why,
and the weakness is **retest due**: its weak-point item under **Detections →
Crown jewels** reads "Retest due: <the reason>" with a **Test again** link
(shown to a role that may post `/api/autonomy/emulation/test`). Test again asks
for a confirm, then posts `{target, tool, weakness}`: the endpoint queues the
same retest row, with the person's signed principal on it, so the run is
theirs and its test call waits in Approvals like a first test's. A weakness no
longer stored, a tool no longer bound or a target no longer listed is refused
with a sentence, shown as given.

A row since the change holds the next pass back only while it is queued, or
launched and its run is still running or paused (its call may wait in
Approvals). A retest whose run ended without testing is offered again by the
next pass. A call that failed (the weakness reads `unknown`, written after the
change) is not asked again for 24 hours.

What the test answers sets the weakness's state, once the answer is complete
(`done: true`, or no `handle`), for the weakness the retest names only:

| The answer | State |
|---|---|
| proven again | `reopened` after `blocked`, `fixed` or `closed`; otherwise unchanged |
| not proven, a block naming it in force | `blocked` (`fixed` stays `fixed`) |
| not proven, no block in force, its fix `fixed` | `closed` |
| not proven, no block, no fix | unchanged |
| the call failed, errored or the tool was not reached | `unknown`, never `closed` |

Each state change appends to `history` with the retest's run as its source.
Each retest writes one line on the weakness's Case and one `weakness.retested`
audit entry; the fix's step writes `weakness.fixed`. Each carried-out act on
the weakness gets `parameters.outcome`: `held` when not proven,
`failed` when proven again, with the retest's `run_id` and `at`. An agent reads
them with `list_approval_actions(weakness=...)` before proposing the next block
or fix.

### Strix

Strix (`core/integrations/strix/`, Apache 2.0, <https://github.com/usestrix/strix>)
is an AI pentester that files a weakness only with a working proof of concept.
Vigil ships no Strix code. The operator installs Strix where the backend's tool
servers run (`pipx install strix-agent`, or the release binary) and makes Docker
reachable for its sandbox container (Docker's default socket, or **DOCKER_HOST**
on the card). The sandbox must be able to resolve the listed target's name; a
wrapper set as **Strix path** may export `STRIX_DOCKER_SANDBOX_NETWORK` to put it
on the target's network. On Compose, tool servers run in the `mcp-runner`
container, which has neither Strix nor Docker: run the backend outside Compose
(`./start.sh`) or build a runner image with both. Test runs Strix from the
backend, so Strix must be on the same path there. Settings → Integrations → **Strix** takes the path,
the model as Bifrost serves it (`<provider>/<model>`), a runs directory, and the
scan mode (`-m`); it is off until toggled, and `strix_test` is bound to
`weakness_test` as shipped. It has no class, so a test waits for a person, as
any unclassified tool does.

A call with `target` starts one `strix -n -t <url>` run, detached, in its own
folder `<runs dir>/<handle>/`, and answers `done: false` with the handle. A URL
is tested as sent; a bare host as `https://<host>`. Strix has no scope flag, so
its `--instruction` names the host and the listed targets; that tells Strix its
scope, it does not enforce it. A call with only `handle` reads the reports
Strix has filed (`strix_runs/*/vulnerabilities.json`); `done` is true once the
Strix process has exited, with an `error` when it exited without writing its
report. An unknown handle is an error.

Each report is one weakness: `id` is `strix:` with the report's CWE (or its
normalised title), method and endpoint path, so the same weakness keeps its id
across runs (Strix's own `vuln-NNNN` restarts each run); `target` the host of
the report's target or endpoint, as Strix reported it; `proven` true when it
carries a PoC or evidence; `change` its remediation steps. Its one step is
`T1190` on that host at the report's time, `id` `<handle>/<report id>`.

Every model call goes through Bifrost: `LLM_API_BASE` is Vigil's Bifrost and
`STRIX_LLM` is `openai/<provider>/<model>`. The child's environment is built,
not inherited, so no search, tracing or provider key in the backend reaches it;
`STRIX_TELEMETRY=0` and `STRIX_NO_UPDATE_CHECK=1` turn telemetry and update
checks off. Each run reads an empty config and MCP list from its own folder
(`--config`, `--mcp-config`, and `HOME` set there), so the operator's
`~/.strix` neither feeds a run nor is written by one. Vigil never runs
`strix cloud` or `--update`. Test runs `<path> --version` and checks Bifrost
lists the model (`GET <bifrost>/v1/models`), spending no tokens.

## Changes

This shape changes only by addition: a field is never removed or given a new
meaning, so a tool that answers in it today keeps working.

- An emulator step may carry `target`, read on a crown jewel's path (#6437).
- An emulator step may carry `variation`, which test of its technique it ran,
  counted in a run's coverage report (#6787).
- An engagement step may carry `subject`, one Entity Key it targets (#5592):
  an AI agent's identity or its MCP server, so an ATLAS step against an agent
  with no host is scored rather than set aside. An emulator's answer is not
  read for it.
- A tool bound to `weakness_test` answers `weaknesses`, each with `id`,
  `target`, `proven`, `title`, `change` and `steps` (#7380).
