# Emulators

An emulator is an outside tool that runs one ATT&CK technique on one host and
reports what it ran. A tool is an emulator because it is bound as one, never
because of what it calls itself: a person binds a tool as an emulator on its
row under **Settings → Limits & autonomy → Outside tools** (the select beside
its class, set to Emulator), as they bind any tool to a capability. Atomic Red
Team's `atomic_red_team_execute` ships bound as an emulator
(`core/integrations/bindings.yaml`); a person may unbind it there too.

The hosts every emulator may run on are listed under **Settings → Limits &
autonomy → Emulators**. Vigil refuses a call naming any other host before it
leaves, and the refusal names the listed hosts; with no host listed, every call
is refused.

The MITRE analyst holds every tool bound as an emulator, and Vigil scores what it ran in the
run's coverage report (`analyze_coverage` with the run's `run_id`). This page is
the shape a tool answers in for that to work.

## The call

A call that starts work takes:

| Field | Type | |
|---|---|---|
| `technique` | string | An ATT&CK technique id, such as `T1003` or `T1003.001`. Anything else is refused before it leaves. |
| `hostname` | string | The host to run on, as sensors report it. Must be a listed host. |
| `target` | string | Optional. The host a step acts toward, for a step that reaches from `hostname` to another host. Must be a listed host; it may equal `hostname`. |
| `allowed_hosts` | list of strings | Optional. Declare it in your input schema and Vigil sends the listed hosts in it, so the tool can check them too. |

A tool whose work outlasts one call answers with a `handle`. A later call that
reads the rest takes:

| Field | Type | |
|---|---|---|
| `handle` | string | The handle an earlier answer gave. |

A call names a `hostname` or a `handle`; one with neither is refused. Vigil
never reads a handle for the analyst: the analyst calls again.

Vigil sends `hostname` and `target` in their listed spelling. An unlisted
`target` is refused like an unlisted `hostname`, and the refusal names the
listed hosts. A tool receives `target` only when its input schema declares it:
a call that names a `target` to a tool whose schema does not is refused with
that reason, never sent without it, since the step would then act toward no
one. Atomic Red Team declares it and passes the runner `--target <host>` only
when one is given; a runner that does not take the flag should exit non-zero,
and the step reads unknown.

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

Each step is read for seven fields only:

| Field | | |
|---|---|---|
| `technique_id` | string | An ATT&CK technique id. A step imported into an engagement may name an ATLAS technique id instead (`AML.T0051`). |
| `hostname` | string | The host the step ran on. |
| `target` | string | Optional. The host the step acted toward. Read only by a crown jewel's path read (below); it never changes a step's verdict. |
| `started_at`, `ended_at` | ISO 8601 time, or epoch seconds or milliseconds | When it ran. One of the two is enough. |
| `exit` | integer or null | The step's exit code. Null or non-zero leaves the step unknown rather than missed. A step a rule cited stays caught, but the map by layer reads it unknown with that reason unless a layer other than LogLM credits its own technique. |
| `id` | string | Optional. A step reported again under the same id counts once. |

Anything else on a step or an answer — commands, output, logs — is evidence
for the analyst to read and is never scored.

## What the report sets aside

The coverage report scores each step once: by `id`, or else by technique, host,
start and `target`, keeping the latest report; two steps with no id at one time
toward different targets stay two. It sets aside, with a reason and never
scored:

- a step with no `hostname` or no time, or whose `technique_id` is not an
  ATT&CK id;
- a step on a host that is not listed now. These hosts are also named in
  `outside_hosts`, and Vigil writes one audit-trail entry for each answer that
  names one.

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

## Changes

This shape changes only by addition: a field is never removed or given a new
meaning, so a tool that answers in it today keeps working.

- An emulator step may carry `target`, read on a crown jewel's path (#6437).
- An engagement step may carry `subject`, one Entity Key it targets (#5592):
  an AI agent's identity or its MCP server, so an ATLAS step against an agent
  with no host is scored rather than set aside. An emulator's answer is not
  read for it.
