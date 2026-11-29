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

Each step is read for six fields only:

| Field | | |
|---|---|---|
| `technique_id` | string | An ATT&CK technique id. |
| `hostname` | string | The host the step ran on. |
| `started_at`, `ended_at` | ISO 8601 time, or epoch seconds or milliseconds | When it ran. One of the two is enough. |
| `exit` | integer or null | The step's exit code. Null or non-zero leaves the step unknown rather than missed. |
| `id` | string | Optional. A step reported again under the same id counts once. |

Anything else on a step or an answer — commands, output, logs — is evidence
for the analyst to read and is never scored.

## What the report sets aside

The coverage report scores each step once: by `id`, or else by technique, host
and start, keeping the latest report. It sets aside, with a reason and never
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

A step joins on its `hostname` only; `target` is evidence and is never scored.
For a step that acts toward another host, list addresses for both hosts. A
network finding about it usually names the source host's address, which joins
it to the step; the target's addresses join the steps a campaign runs on the
target, and both are on hand for the analyst reading the finding.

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

## Changes

This shape changes only by addition: a field is never removed or given a new
meaning, so a tool that answers in it today keeps working.
