# Medic console: UX requirements

## 1. Purpose and scope

This file holds the UX requirements for Medic in the console, UX-1 to UX-30 (UX-29 was removed and the other numbers were not changed): the Medic fact in the shell status line and the `/medic` screen with its Incidents, Can't see and Content pack tabs. Its readers are the implementers of the screen issues (#2101, #2103, #2105, #2107, #2109) and their reviewers; each of those issues cites the UX rows it builds (section 9), and where this file and the epic's record (#2094) differ, the record wins. It is the Medic console's requirements, not phase-1 PRD scope (`PRD-phase1.md` does not cover Medic).

Medic's own contracts are the source for every state value, record type and field name used here: `services/medic/contracts/decision-record.schema.json` (the records Medic stores), `services/medic/contracts/medic-api.openapi.yaml` (the eight read and feedback operations, each naming its permission in `x-medic-permission`), and `services/medic/contracts/pack-manifest.schema.json`. The console reaches Medic only through the backend's `/api/medic/…` routes, added by #2099, which check `medic.read` or `medic.admin` (`core/auth/permissions.py`; seeded by `infra/database/init/45_medic_permissions.sql`: Admin gets both, Manager gets `medic.read`).

### Overview

Medic shows up in two places. **(1)** A **Medic fact in the shell status line**, for everyone, shows the status word and turns red for Down, Blind, Not recording and Crash-looping. **(2)** A **`/medic` screen**, gated by `medic.read`, is headed by a **status block** (Medic's single worst-wins status) and has three tabs: **Incidents** (a list, then a detail with the "would have" panel, timeline, evidence and feedback), **Can't see** (sensors), and **Content pack**. Every write action needs `medic.admin`: rating, pack import, revert and switching to the bundled pack. Whatever level a fix type is at, Medic tells every holder of `medic.admin`, on the bell and by email where this site has set up mail, when it stops watching and when it is watching again, and about an in-scope incident when it opens and when it clears, including one summary when Medic has just started. While any of those incidents is still open, the bell shows how many. Ratings are invited but never nagged, and the unrated state is always visible, because a missing rating is left out of Medic's evaluation metrics and never counted as "agree". A holder of `medic.admin` can also restart soc-daemon from an open incident whose opened record carries a runbook (section 5). Everything Medic stores is displayed as **text, never HTML** (section 10).

### Design sources

Health stays unlisted at `/health` and gets no Medic card (#2094 record), and `/medic` stays planned for More. Each surface below names the tokens and components it uses, on its own two lines. Tokens come from `tokens/tokens.json`; layout follows `DESIGN.md` §7 (Layout), including its Screen rules (check at 1440 px and 1920 px in a real browser, nothing sideways, prose wraps then stops at two lines, rows stay even, the heading matches the nav label, uniform tab strips, one accent); the visual system is `DESIGN.md` §6 (surfaces, type, controls, Good/Fair/Poor levels, motion). Reuse `EmptyState` (`clients/web/src/shared/ui.tsx`), `LevelBadge` (`clients/web/src/shared/LevelBadge.tsx`) and `InfoTip` (`clients/web/src/shared/InfoTip.tsx`) rather than writing new ones. Times are UTC, 24-hour, as `DESIGN.md` §2 says.

## 2. Surfaces and permissions

| ID | Surface | Who sees it | Content |
|---|---|---|---|
| UX-1 | Status word in the shell status line | Everyone | The status word of section 3. Users without `medic.read` see this word only |
| UX-2 | Shell status line | Everyone (status word only) | `Medic: <state> · <for N min>` |
| UX-3 | (cut, #2094 record) | | |
| UX-4 | `/medic` (More menu, label "Medic") | `medic.read` | The status block of section 3, then tabs: `?tab=incidents` (default) · `cant-see` · `pack` |
| UX-5 | Write actions | `medic.admin` only; buttons are **hidden** without it, and the backend enforces it server-side (#2099) | Rate, comment, import, revert, switch to bundled, run the restart |

The status word for everyone (UX-1, UX-2) comes from the `medic` field that #2101 adds to `ProcessStates` on `GET /api/processes` (`core/platform/process_health.py`; `platform.read`), the read `clients/web/src/shell/statusLine.ts` already folds. Backend off, down or unknown wins; otherwise it is Medic's stored `status_snapshot.state`, at most one poll (60 s) old. There is no second, ungated Medic route; the `medic.read` status route (#2099) feeds the `/medic` status block only. `/medic` is a new screen key, gated through `SCREEN_PERMS` in `clients/web/src/shell/SocConsole.tsx` and listed in `MORE_KEYS`; both entries are added by #2103, in the new folder `clients/web/src/screens/medic/` (new in #2103).

## 3. Status (status block on `/medic`, status line)

```
┌ Medic ─────────────────────────────── [Down] ┐   status word + colour (LevelBadge); the block heads `/medic`
│ Last seen 14:02 (for 6 min) · heartbeat 14:01│   ⓘ InfoTip: how the status was derived
│ Up 3 d 4 h · 2 restarts in 24 h (exit: OOM)  │
│ Store: ok · 212 MB of 1 GiB                  │   store health block
│ Sensors: 11 reporting · 1 Medic can't see ›  │   link → /medic?tab=cant-see
│ Pack medic-core 0.4.1 stable · expires 41 d  │   link → /medic?tab=pack
└──────────────────────────────────────────────┘
```

The status block's lines come from Medic's `Status` (`GET /v1/status` in `services/medic/contracts/medic-api.openapi.yaml`, through the `medic.read` status route #2099): `heartbeat_at`, `uptime_s`, `restarts_24h`, `last_exit.reason`, `store.states`, `store.bytes_used` of `store.cap_bytes`, `sensors.reporting` and `sensors.cant_see`, and `pack` (`id`, `version`, `channel`, `expires_at`). "Last seen" is the backend's `last_seen_at` (`core/platform/medic_last_seen.py`); the `medic.read` status route that returns it to the console is added by #2099. When Medic is Off, Down or Unknown, only the lines the backend knows are shown; the others are left out, never shown as zero.

Tokens: `bg1` `ln0` `bg2` `tx0` `tx2` `good` `fair` `poor` `poor-bg` `fair-bg` `bg3` `ac`
Components: `card` `LevelBadge` `InfoTip` `NotMeasured`. The block is plain code under `clients/web/src/screens/medic/`, extracted only when a second caller exists.

The status word is shown in its level's colour with `LevelBadge` (`variant="pill"`). Today `LevelBadge` can only print Good, Fair or Poor, so it gets an optional `label` prop that replaces the word and keeps the level's colour and glyph. Level per state: Running `good`; Degraded, Starting and Unknown `fair`; Down, Blind, Not recording and Crash-looping `poor`. Off has no level: it is the plain word "Off" in `tx2` on `bg3`, not a pill.

- **UX-6 States and weight.** Nine states, worst first. The backend decides three of them, and they win (`core/platform/medic_status.py`, `MedicStatus`; carried as `ProcessStates.medic`): `off` (the `VIGIL_MEDIC_ENABLED` switch is off), `down` and `unknown`. Otherwise Medic's stored `status_snapshot.state` applies, worst first, as `medic_state` in `services/medic/api/status.py` orders them: `crash_looping`, `not_recording`, `starting`, `blind`, `degraded`, `running`. The words shown are Off, Running, Down, Unknown, Starting, Degraded, Blind, Not recording and Crash-looping. **Blind uses the same red as Down** (`poor`). Off is grey ("Medic is off", `tx2` on `bg3`), not an error. Unknown reads "Unknown: Vigil can't tell (database unavailable)", never "Running". Running uses `good`. State is never conveyed by colour alone: the word is always shown.
- **UX-7 Status line.** Add one fact to the fold in `clients/web/src/shell/statusLine.ts` (`foldStatus`), rated **Poor** for Down, Blind, Not recording and Crash-looping, and **Fair** for Degraded, Starting and Unknown; Running and Off add no fact. The fact reads `ProcessStates.medic` from the `processes` read (`GET /api/processes`, `platform.read`) that the fold already takes (#2101 adds the field). It refreshes on the existing 30 s poll (`setInterval(pollStatus, 30_000)` in `clients/web/src/shell/SocConsole.tsx`), which already polls `processes`, so there is no new request. A `processes` read with no `medic` field adds no fact: that build is not reporting Medic. Keep the last good value while a round runs. A failed `processes` read already folds as null, so there is no separate "Medic: status unavailable" fact.
- **UX-8** (cut, #2094 record)
- **UX-9 Dev mode.** When Medic reports dev mode (`dev_mode: true` in `Status`), show a permanent amber strip at the head of `/medic`: "Dev mode: running the source pack." Until the loader (#2025) lands, Medic reports `dev_mode: true` and `pack: null`, and the console shows what it reports.

Tokens: `fair` `fair-bg` `fair-ln`

## 4. Incidents tab

```
Incidents   [Open ▾] [All lanes ▾] [Unrated ☐]       Rated 7 of 19 routed incidents (37%) ⓘ
┌──────────┬──────┬──────────────────────────────────┬────────┬──────────┬───────────┐
│ State    │ Lane │ What                             │ Opened │ Duration │ Rating    │
├──────────┼──────┼──────────────────────────────────┼────────┼──────────┼───────────┤
│ Firing   │ 2    │ LLM provider key rejected        │ 13:41  │ 27 min   │ Unrated   │
│   └ 2 symptoms suppressed by this ›                                                  │
│ Flapping │ 3    │ Federation source stale (splunk) │ 09:10  │ reopened │ Agree     │
│          │      │                                  │        │ ×3       │           │
│ Held     │ 1    │ Worker queue not draining        │ 13:58  │ upgrade  │ —         │
│          │      │ until 14:13                      │        │          │           │
│ Can't    │ 3    │ Medic can't see: daemon /status  │ 12:30  │ 1 h 38 m │ —         │
│ evaluate │      │                                  │        │          │           │
└──────────┴──────┴──────────────────────────────────┴────────┴──────────┴───────────┘
```

The list is `GET /v1/incidents` (`listIncidents`), one `IncidentSummary` per row, with the `state` (`open`, `resolved`, `all`), `lane`, `subject` and `unrated` filters and cursor pagination (`next_cursor`). An incident here is Medic's record (`incident_id` on `/v1/incidents`), not a Case: `DESIGN.md` §2 reserves Case for the SOC unit of work, and this screen does not use that word.

Tokens: `bg0` `bg1` `bg2` `bg3` `ln0` `ln1` `tx0` `tx1` `tx2` `ac` `poor` `fair`
Components: `TabStrip` `DataTable` `FilterChip` `InfoTip` `NotMeasured` `EmptyState` `tab-strip` `row-stack`. The row is plain code under `clients/web/src/screens/medic/`, extracted only when a second caller exists.

- **UX-10 Row = one incident** (rule × group, `incident_id`). "What" is the rule's pack title (`title`) plus up to 3 `group` values, all as text.
- **UX-11 State words**, from the incident's records and summary: Firing (`state: firing`) · Resolving (`resolving`) · Resolved, with how (`resolved_how`: `cleared`, `rule_retired`, `group_retired`) · **Flapping** · **Held** · **Can't evaluate** (`last_eval: unknown`; never shown as healthy) · Closed quietly (`resolved_how: closed_quietly`, a suppressed symptom that resolved without routing). When `reopen_count` is above 0 the state column says Flapping instead of Firing or Resolving, and Duration says "reopened ×N"; Resolved, Held and Can't evaluate keep their own words. Held has two shapes. An upgrade hold (`held_until` set, the opened record's `held_by_upgrade_until`) reads "Held: upgrade in progress until HH:MM". A suppression child still in its 5-minute routing hold (`state: held` and `held_until` null; `incident_opened.route` is `held`) reads "Held", with no until-time and not the word "upgrade". That hold is not yet the nested row in UX-12 (`state: suppressed`). Watcher incidents (`subject: watcher`) read **"Medic can't see: <sensor>"**.
- **UX-12 Suppression.** A suppressed child (`state: suppressed`, `suppressed_by` its parent) is nested under its parent ("N symptoms suppressed by this", from the parent's `suppressed_children.count`), not listed as its own row or counted as an alarm. If it later routes (an `incident_updated` record with `change: unsuppressed`), it becomes a normal row.
- **UX-13 Unrated is visible.** There's a rating column, an "Unrated" filter (`unrated=true`), and a header showing the response rate over routed, rateable incidents (UX-21): "Rated X of Y" from `counts.rated` and `counts.rateable`. No badges, pop-ups or notifications ask for ratings.
- **UX-14 Freshness.** Poll every 30 s while the tab is visible; keep the last good list. If a fetch fails, show "Last updated N min ago". Paginate with the API's cursor.

## 5. Incident detail

```
◀ Incidents   LLM provider key rejected · lane 2 · Firing 27 min · rule llm.key-rejected r3 · pack 0.4.1
┌ What Medic would have done ───────────────────────────────────────────────┐
│ Observe only (L0): recorded this incident.                                │
│ Recommend (L1): tell the admin: "Rotate the Anthropic key in Settings ›   │
│   LLM providers; the current key is rejected (401)."                      │
│ Autonomous (L2): the same notice. Lane 2 is yours to fix, so nothing runs │
│ Medic told the admins.                                                    │
└───────────────────────────────────────────────────────────────────────────┘
When the opened record's runbook is set, the closing line above is replaced (UX-15)
and a medic.admin sees the restart on a firing or resolving incident:

[ Run fix ]
  Restart soc-daemon. Ingestion stops, and findings accepted but not yet
  stored are dropped. Polled and webhook sources do not resend them. Kafka
  is re-read.

Timeline                                          Evidence (3)
13:39  Condition first true (active since)         ▸ llm-worker log · 13:39:12 · ERROR
13:41  Opened · lane 2 (rule lane)                   "provider returned 401 for key ***"
13:41  Routed                                        redaction v1 · obs 7f3a…
13:44  Symptom "worker queue not draining"         ▸ bifrost routability · key k2 · invalid
       suppressed by this                          ▸ …
13:52  Resolving (condition false)
13:53  Firing again (condition true)
14:05  admin: Agree
┌ Your rating ──────────────────────────────────────────────────────────────┐
│ ( Agree ) ( Fix is wrong ) ( Wrong lane ▾ 1 2 3 ) ( False alarm )         │
│ Comment (optional, 0/500). Stays on this install, redacted before saving  │
│ [                                                              ] [Save]   │
└───────────────────────────────────────────────────────────────────────────┘
```

The detail is `GET /v1/incidents/{incident_id}` (`getIncident`: the summary plus the `incident_opened` record exactly as stored); the timeline's records are `GET /v1/decisions` filtered by `incident_id` (`listDecisions`).

Tokens: `bg1` `bg2` `ln0` `tx0` `tx1` `tx2` `vio` `vio-bg`
Components: `card` `PageHead` `InfoTip`. The "would have" panel, timeline and evidence list are plain code under `clients/web/src/screens/medic/`, extracted only when a second caller exists.

- **UX-15 "Would have" panel.** Show the opened record's `would_have` for L0, L1 and L2 in plain words. L0 is always `record`: "recorded this incident". An action reads: `notify_admin` "tell the admin", then `advice.fix` when the record has advice; `propose_runbook` "propose the runbook"; `run_runbook` "run the runbook"; `prepare_support_bundle` "would have prepared a support bundle". L2's `not_eligible` qualifies its line, and these are the only three values (`services/medic/contracts/lane_ref.py` `would_have`, `decision-record.md` R8). `not_lane1` on lane 2: L2 repeats L1's words and adds "Lane 2 is yours to fix, so nothing runs". Lane 3's L1 and L2 are both `prepare_support_bundle` (L2 carries `not_lane1`): that is the support-bundle sentence above, and it does not add a second "nothing runs". `no_runbook`: L2 would only have notified the admin — "No runbook, so nothing runs." `runtime_untrusted`: "L2 would only have proposed this, because a value came from untrusted input". If the incident has an `incident_updated` record with `change: escalation_simulated`: "Still open after N fix attempts: would have escalated to support (lane unchanged)", where N is that record's `simulated_failures`. When the opened record's `runbook` is null or absent, the last line reads the backend's `told` for this reopen: `opened` ends "Medic told the admins."; `summary` ends "Medic told the admins in its first-start summary."; `none` keeps "Nothing was done. Medic is in observe-only mode." When `runbook` is an object, that `told` line is left out. Each `fix_run` already in the decision list is one line: `who`, then how it ended. A check that did not pass ends with that `checks.result` (`not_open`, `not_firing`, `no_runbook`, `upgrade_window`, `no_container`, `container_restarted`, `rollout`, `fix_running`, `not_compose`, `restart_failed`) and "Nothing ran." A passed check ends with the following `fix_verified` (`cleared` "Cleared.", `not_cleared` "Not cleared.", `not_back` "Did not come back.", `not_verified` with `medic_stopped` "Not verified: Medic stopped."), or "Waiting." when `verify_at` is set and no `fix_verified` follows. The closing sentence is the latest of those endings. A runbook with no attempt yet closes "A click restarts soc-daemon. Nothing has run." There is no "level in force" line.
- **Run fix.** Shown only to `medic.admin`, and only when `summary.state` is `firing` or `resolving` and `runbook` is an object. Hidden otherwise (there is no observe level on the API to hide it for). The button's own text is "Run fix", the words "Restart soc-daemon", and the cost: ingestion stops, and findings accepted but not yet stored are dropped; polled and webhook sources do not resend them; Kafka is re-read. The click POSTs `{}` to `/api/medic/incidents/{id}/fix` (the session is the admin; the client waits past the route's 90s). A 409 `fix_refused` shows `reason` in the words above and restarts nothing; the button stays. After `fix_verified` results `not_cleared` or `not_back`, the button keeps the failure count ("Run fix · N failed"). A person's click is not capped. No dialog and no approval step.
- **UX-16 Timeline** renders every record for the incident in `seq` order: opened (`incident_opened`, plus `active_since` as its own earlier row), routed or held (`route`, or `change: routed`), suppressed or unsuppressed (linked to the other incident), resolving or refiring (with `eval`; **`unknown` reads "Medic couldn't evaluate"**), reopened (flapping), escalation simulated (`change: escalation_simulated`), evidence added (`change: evidence_added`), resolved (`incident_resolved` with `how`), `feedback` records, `fix_run` and `fix_verified`. A `fix_run` reads the same way as an attempt in UX-15: `who`, then "Restarted soc-daemon." when `checks.result` is `passed`, otherwise the refusal. A `fix_verified` reads with the same endings ("Cleared.", "Not cleared.", "Did not come back.", "Not verified: Medic stopped."). Times come from the record's `at`.
- **UX-17 Evidence is text only.** Excerpts (`excerpt.text`) render in a `<pre>` as React text children. **No `Markdown`, no `dangerouslySetInnerHTML`, no auto-linking.** ANSI escapes are stripped for display, and control characters are shown as `\x1b`-style escapes. Each item shows its source (`signal`), time (`t`), level, observation id (`observation_id`) and `redaction_version`, plus `key` and `value` when the item carries them. The evidence item in `services/medic/contracts/decision-record.schema.json` (`$defs.evidence`) has no level field on main; until one is added, the level is left out, and it is never parsed out of `excerpt.text`. Pack advice (`advice.summary`, `advice.fix`) is static pack text, rendered the same way (plain text, line breaks kept).
- **UX-18 Hostile input.** Evidence, advice, group values and comments can hold `<img src=x onerror=alert(1)>`, a Markdown link to a script URL (the string `[x]` immediately followed by `(javascript:alert(1))`), `javascript:` URLs, ANSI colour and cursor codes, 10 KB strings, RTL override characters. Each must render inert, as visible text.

## 6. Feedback

The feedback set is the record's `value`: `agree`, `disagree`, `wrong_lane` (with an optional `suggested_lane`) and `false_alarm`, with an optional comment. It is not "agree, wrong lane, false alarm, comment". Saving is `POST /v1/incidents/{incident_id}/feedback` (`postFeedback`) through #2099, with the console's existing CSRF protection; the incident's `allowed_feedback` lists exactly the values it accepts now.

| Button | Stored as | Shown when | Means |
|---|---|---|---|
| **Agree** | `agree` | always | The diagnosis and proposed action are right |
| **Fix is wrong** | `disagree` | the incident carries fix text (`has_fix`: lane 2, or lane 1 with a runbook) | Real problem, wrong advice |
| **Wrong lane** ▾ 1/2/3 | `wrong_lane` + optional `suggested_lane` | Vigil incidents (`subject: vigil`) | Real problem, wrong owner |
| **False alarm** | `false_alarm` | always | Nothing was wrong |

"Fix is wrong" appears only with fix text, because there is nothing to disagree with on an incident without one. Watcher incidents get Agree and False alarm only.

Tokens: `bg2` `ln1` `tx0` `tx2` `ac` `ac-bg` `poor`
Components: `TextInput` `EmptyState`. The rating control is plain code under `clients/web/src/screens/medic/`, extracted only when a second caller exists.

- **UX-19 One current rating per admin per incident.** Changing it appends a new `feedback` record (records are append-only); the latest one is "your rating" (from the incident's `ratings`, matched to the session by the backend), and earlier ones stay in the timeline, so a mis-click can be corrected and a second admin never silently overrides the first. Ratings are allowed while open or after resolve. The `source` is `live`. **The admin identity comes from the session (#2099), and the request carries no user field.**
- **UX-20 Comment:** optional, ≤ 500 characters with a live counter. The label says it stays on this install and is redacted before saving. After saving, show the **stored (redacted)** text returned in the saved record (`comment.text`), so the admin sees what was kept. Comments are visible to `medic.read`.
- **UX-21 Rateable incidents:** routed Vigil incidents, plus watcher incidents (Agree and False alarm only). **Suppressed symptoms aren't rateable** while suppressed; the parent's rating covers them, so one outage isn't counted twice. "Closed quietly" incidents aren't rateable. Held incidents become rateable once routed. The incident's `rateable` and `allowed_feedback` carry this; a refused rating comes back as `not_rateable` with a `reason` (`suppressed`, `closed_quietly`, `not_routed`, `value_not_offered`).
- **UX-22 Agreement denominator.** Medic's evaluation computes agreement as `agree ÷ (agree + disagree + wrong_lane)` over incidents with fix text. The UI doesn't show the agreement percentage; it shows only the response rate (UX-13), so admins aren't steered.

Tokens: `vio` `vio-bg`

## 7. Can't see, Content pack

### Can't see (`?tab=cant-see`)

The list is `GET /v1/sensors` (`listSensors`), one `Sensor` per row.

Tokens: `bg1` `bg2` `ln0` `tx0` `tx2` `poor` `fair`
Components: `DataTable` `NotMeasured` `EmptyState` `row-stack`

- **UX-24** One row per sensor (its `id`: the sensor's own id, e.g. `docker.logs.soc-daemon` or `kube.logs.soc-daemon`, not only a signal id): Reporting · **Medic can't see** · Off (`state`: `reporting`, `cant_see`, `off`), with since (`since`), last good reading (`last_good_at`), the reason enum (`reason`: `auth_401`, `auth_403`, `unreachable`, `timeout`, `http_5xx`, `parse_error`, `not_found`, `disabled_by_config`, `redis_fault`, `unknown`), and **dropped lines in the last hour** (`dropped_last_hour`). The enum is marked provisional on the contract; `unknown`, and any value the console does not know, reads "Unknown". A sensor that can't be read is never shown as 0 or green: it reads "Unknown" with `NotMeasured` styling, and a null `dropped_last_hour` is not measured, never 0. Link to the watcher incident (`watcher_incident_id`), if one is open.

### Content pack (`?tab=pack`)

The facts are `GET /v1/pack` (`getPack`, `PackState`): `active`, `previous`, `bundled`, `withdrawn`, `suppression_7d` and `fix_types`. Each pack's facts carry its `sha256`.

Tokens: `bg1` `bg2` `ln0` `tx0` `tx2` `fair` `fair-bg` `poor` `poor-bg` `poor-ln`
Components: `card` `InfoTip` `ConfirmDialog` `HoldButton` `EmptyState` `hold-to-confirm`. The pack facts are plain code under `clients/web/src/screens/medic/`, extracted only when a second caller exists.

- **UX-25 Facts:** pack id, version, channel (`pack.channel`: `dev` or `stable`; the schema also allows `beta`), source (`source`: **bundled**, or **imported by <admin> on <date>** from `imported_by` and `activated_at`; on the add-on card a `bundled` source reads **came with the install**, and `admin_import` with a null `imported_by` reads **origin not recorded**), created (`pack.created_at`), **expires in N days** (`pack.expires_at`; amber at ≤ 30, red "Expired, still running" after, when `stale` is true), Vigil range (`vigil.min` to `vigil.max_exclusive`), sha256 (`sha256`). The previous pack (last-known-good) shows the same facts. Neither `PackFacts` nor the manifest has a `pack_diff` field, so the link is left out until one exists, the same way UX-17 leaves out a missing evidence level. #2109 does not invent the field. When a field does exist, that one link opens in a new tab with `rel="noopener noreferrer"`.
- **UX-26 Suppression counts:** "N incidents suppressed by rule X (last 7 d)", one row per suppression entry that fired (`suppression_7d`: `rule`, `suppressed`).
- **UX-27 Actions (`medic.admin`).** The import, revert and switch operations are added under `/v1/pack/` by #2026, and the console calls them through backend routes under the same rules as #2099 (explicit `medic.admin`, CSRF, session identity).
  - **Import pack:** one `medic.pack/v1` `.json` file, sent as is, and the sha256 the admin expects it to have, sent as `sha256`. The file is at most 4 MB (`MAX_PACK_BYTES` in `services/medic/contracts/pack_check.py`), and the console refuses a larger file before upload. The confirm step shows the new version against the active one. A refusal shows the code and the message the checker already returned with it: `S-DIGEST` when the file's sha256 is not the expected one, or a `P-` or `E-` pair from `services/medic/contracts/pack_check.py` and `services/medic/contracts/rule_check.py` (each error is `(code, message)`). There is no second list of reasons. The active pack stays.
  - **Revert to previous pack:** a confirm modal shows both versions and whether the target is stale or out of range (`stale`, `in_vigil_range`). Afterwards, the reverted-from version shows **"Withdrawn on this site"** (`withdrawn`), and re-importing it needs a second confirm (a logged override: a `pack_event` record with `event: override`).
  - **Switch to bundled:** shown only when the active pack is out of Vigil's range after an upgrade (`in_vigil_range: false`, with `bundled` set). Logged: the switch writes a `pack_event` with `event: reverted`.
  - **Add-on supplied with the install (`supplied_addon`, null when none).** Under the add-on card, one note from `status`, set against the slot as it is now: `refused` (the codes, with the console's line for each), `no_base`, `held_back` and `other_line` read as warnings (`mdc-addon-refused`); `older`, `different` and `loads_next_start` read as quiet notes; `same` shows nothing. `removals_unreadable` adds a warning line. **Remove add-on** confirm names what the next start does with the supplied file: it is this version, so it won't come back while Medic's data lasts (a lasting removal also takes the file out of the deployment); or it is another usable, not held-back file, which loads at the next start unless it is taken out of the deployment.
- **UX-31 Fix types (`fix_types`, `FixLevel`).** One card per fix type under the suppression list, from the same pack read. Each shows its `level` (L0 observe: a click is refused; L1 one click; L2 on its own) and, at L2, when and on which rule revision and pack it was raised (`raised_on`). `unreadable: true` says the settings can no longer be read, so the level is L0 until an admin raises it. The track record is `track_record` as Medic counts it from its decision log, so the console counts nothing: the window (`since`, the oldest record the log still holds, or "no records yet" when null), proposed, ran (split into by a person and by Medic), cleared, failed, did not come back, not verified, escalations, and how often Medic lowered it (`lowered_by_medic`), then each `resets[]` entry as "Store reset" or "Early purge" with its time. A null `track_record` reads "Medic could not read its decision log" and shows no zeros. An empty `fix_types` reads "Levels are only available when Vigil runs on Compose".
  - **Raise and lower (`medic.admin`).** Inline in the card, no dialog and no approval step; the click POSTs `{fix_type, level, reason?}` to `/api/medic/fix-level` and the card shows the returned level. **Raise** is one step only (L0 to L1, L1 to L2) and needs a reason (1 to 500 characters). Next to it the card states the loss of a restart: ingestion stops, and findings accepted but not yet stored are dropped; polled and webhook sources do not resend them; Kafka is re-read. At L2 it adds that Medic then restarts soc-daemon on its own. **Lower** goes to any level below the current one and takes no reason. A 409 `fix_refused` shows its `reason` (`no_change`, `persistence_off`, `no_rule`, `observe`) in words and the level stays. The incident pane has no level line.

## 8. Empty, error and loading states

- **UX-30 Empty, error and loading states.** Use `EmptyState` throughout (`loading` and `error` for the live region). **Off:** "Medic is off on this install." Admins also see "Set `VIGIL_MEDIC_ENABLED=true`" (see `docs/medic/enable.md`). **Down or Unknown:** `/medic` still shows the last stored incidents, with a red strip "Medic is down: showing data up to HH:MM". **No incidents:** "No incidents. Medic is watching 11 sensors." (the count is `sensors.reporting`). Never show "All healthy" while any sensor is in "can't see".

Tokens: `poor` `poor-bg` `tx2`
Components: `EmptyState`

## 9. Traceability

Which issue builds each requirement. Each screen issue cites its rows; "not assigned" means no open issue builds it yet.

| Section | Requirement | Built by |
|---|---|---|
| §2 | UX-1 Status word in the status line, for everyone | #2101 (`ProcessStates.medic` and the fold fact) |
| §2 | UX-2 Status line | #2101 |
| §2 | UX-3 (cut, #2094 record) | none |
| §2 | UX-4 `/medic` and its tabs | #2103 (Incidents), #2107 (Can't see), #2109 (Content pack) |
| §2 | UX-5 Write actions for `medic.admin` only | #2105 (rate, comment), #2109 (import, revert, switch), #4420 (run the restart); server side #2099 |
| §3 | UX-6 States and weight | #2101 (state word, `LevelBadge` `label`); #2103 (status block) |
| §3 | UX-7 Status line fact | #2101 (`ProcessStates.medic` and the fold fact) |
| §3 | UX-8 (cut, #2094 record) | none |
| §3 | UX-9 Dev mode strip | #2103 |
| §4 | UX-10 Row = one incident | #2103 |
| §4 | UX-11 State words | #2103 |
| §4 | UX-12 Suppression | #2103 |
| §4 | UX-13 Unrated is visible | #2103 |
| §4 | UX-14 Freshness | #2103 |
| §5 | UX-15 "Would have" panel | #2103; runbook attempts and closing, #4420 |
| §5 | Run fix on the incident pane | #4420 |
| §5 | UX-16 Timeline | #2103; `fix_run` and `fix_verified` words, #4420 |
| §5 | UX-17 Evidence is text only | #2103 (and every screen issue for its own strings) |
| §5 | UX-18 XSS fixtures | #2103, #2105 (comments), #2107 (sensor text), #2109 (pack text and refusal text) |
| §6 | UX-19 One current rating per admin | #2105 |
| §6 | UX-20 Comment | #2105 |
| §6 | UX-21 Rateable incidents | #2105 |
| §6 | UX-22 Agreement denominator | #2105 (shows the response rate only) |
| §7 | UX-24 Can't see | #2107 |
| §7 | UX-25 Pack facts | #2109 |
| §7 | UX-26 Suppression counts | #2109 |
| §7 | UX-27 Pack actions | #2109 (Medic operations: #2026) |
| §8 | UX-30 Empty, error and loading states | #2101 (status part), #2103; each tab's own states: #2107 (Can't see), #2109 (Content pack) |

## 10. Security notes for reviewers

Everything Medic stores came from Vigil's logs, a pack, or an admin, so the console treats all of it as untrusted text. These are requirements for every screen issue, and a reviewer checks each one:

- **Text, never HTML.** Every Medic string (evidence excerpts, pack advice and titles, group values, sensor reasons, pack facts, comments) renders as React text children. Evidence and advice render in a `<pre>`. No `Markdown` (`clients/web/src/shared/Markdown.tsx` is not used on `/medic`), no `dangerouslySetInnerHTML`, no auto-linking (UX-17).
- **Escapes.** ANSI escapes are stripped for display; other control characters are shown as `\x1b`-style escapes, so they can't move the cursor or hide text (UX-17).
- **Hostile input.** Every Medic string a screen shows renders each of these inert, as visible text: `<img src=x onerror=alert(1)>`, a Markdown link to a script URL (the string `[x]` immediately followed by `(javascript:alert(1))`), a `javascript:` URL, ANSI colour and cursor codes, a 10 KB string, and RTL override characters (UX-18).
- **The one external link**, once a `pack_diff` field exists, is that link: new tab, `rel="noopener noreferrer"`. Until then `/medic` has none (UX-25).
- **Identity from the session.** The feedback request carries no user field; the backend sets the admin from the session (UX-19).
- **Hidden and enforced.** Write controls are hidden without `medic.admin`, and the backend refuses them anyway (UX-5).
