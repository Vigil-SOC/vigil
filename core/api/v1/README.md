# The `/api/v1` contract surface

This package is the **versioned, frozen HTTP contract**. A route here is a
promise to external callers — contributors, the platform, other tools — that
its path and response shape stay stable within a major release. Everything
else (the console's own wiring) stays on the unversioned routers under
`services/api/routers/` and `core/<domain>/`. The rules for how the contract
changes are in [`VERSIONING.md`](../../../VERSIONING.md).

## Why a folder, not a decorator

Membership is decided by **where the code lives**, so it is visible and
guardable. The contract snapshot records exactly this package's routes and
shapes; a decorator buried in a mixed file is not a set anything can snapshot or
review as a unit. Putting a route in the contract is then a deliberate act — you
move a file into this folder — not one stray line in a PR about something else,
and a reviewer sees what is promised by reading the tree.

## Collection paths carry no trailing slash

`/api/v1/findings`, not `/api/v1/findings/`. One spelling, and it is the one
this document gives, because the other spelling is not a route: it falls
through to the SPA fallback, which is GET-only, so a `POST` to it answers 405
and a `GET` answers the fallback. Register a collection as `@router.get("")`,
never `@router.get("/")` — the difference is one character and it moves the
frozen path.

## How dual-mounting works

Each contract router is mounted twice: at its versioned path and at its old
path. One set of handlers, two addresses — no duplicated bodies.

    ROUTER_META = RouterMeta(
        prefix="/api/v1/findings",           # versioned home
        legacy_prefixes=("/api/findings",),  # old path keeps working
        ...
    )

Existing callers (the web console's ~314 calls) keep using `/api/findings`
untouched; new/external callers use `/api/v1/findings`. When the legacy mount
goes is set by [`VERSIONING.md`](../../../VERSIONING.md).

Mechanism lives in `core/routing.py` (`legacy_prefixes`) and
`services/api/discovery.py` (mounts each router at `prefix` + every legacy
prefix; a router under `core/api/v1/` is namespaced `v1_<resource>` so it does
not collide with the console router it split from).

## Edits that name what they last saw

`PATCH /api/v1/cases/{case_id}` (and its `/api/cases` mount) takes an optional
`expected`: the values the caller last saw, for any of `title`, `description`,
`status`, `priority` and `assignee`. If one of them no longer holds that value,
the answer is a 409 with `{detail, conflicts: [{field, expected, current}]}` and
nothing is written: no trail entry, no close, no SLA change, no note. Blank and
null count as the same value. A field left out is written as it always was, so
a caller that sends no `expected` sees no change, and two people editing
different fields both land.

`POST /api/v1/cases/{case_id}/close` takes the same `expected`. Either route
also takes `expected.concluded_at`: the `closure.concluded_at` of the conclusion
the caller saw. It moves on every close that determines, an Agree included, so a
second close of a closed case, an Agree and a reopen are all caught; a case
reopened since is reported with `current: "reopened"`. `closed_at` moves only
when a case goes from open to closed. `expected.closed_at` is still accepted and
is compared with that close time, so it catches a reopen but not an Agree. A
closure conflict (`field` is `closed_at` or `concluded_at`), and a status
conflict on a case that is closed now, carry `standing_close` (`closed_by`,
`closed_by_kind`, `closure_category`, `closed_at`, `concluded_at`): who decided
what and when. The console sends
these on Close, Agree, Disagree and Reopen and offers to go ahead anyway, which
resends without `expected`. Demo cases keep no closure record, so there only a
reopen is caught.

`updated_at` cannot do this job. Runs and agents touch a case throughout an
investigation, so a whole-row version would refuse every edit made during a run.
The compare and the write share one transaction with the row locked.

## Deciding internal vs external

A route is **external** (belongs here) if a caller that is not the Vigil
console would rely on it. Ask, in order:

1. Is it a durable record? (finding, case, verdict, approval) -> external
2. Would the platform or an outside script read/write it to do its job? -> external
3. Is it a UI button? (pause SLA, add watcher, post comment, toggle setting) -> internal
4. Is it plumbing or destructive? (config, `reload`, harness write-back, `DELETE /all`) -> internal

Rule 4 beats rule 1 when they disagree, which is why deleting a **case** is not
in the contract. A case is a durable record, so rule 1 says external; but
destroying one is an administrative act on an audit trail, and freezing its
semantics for a 1.x lifetime is a promise about what happens to evidence.
`DELETE /api/cases/{case_id}` therefore stays unversioned, deliberately, and so
does anything else that removes a record rather than changing it. Closing a case
is the external way to end one, and it is frozen.

Tie-breaker when fuzzy: **"If I freeze this shape for a year, will I regret
it?"** Confident it is stable -> freeze. Shape will churn as the feature matures
-> keep it unversioned, or mark it beta in the versioned surface.

Cheat: look at who calls it today. Only `clients/web/` -> probably internal.
The daemon, an integration, or nobody-yet-but-the-platform-will -> external.

## Two dual-mount shapes

**Default — legacy mount.** The v1 router lists its old path in
`legacy_prefixes` and serves both. Used when the console remainder has no route
that could collide with a v1 route across the two mounts. (findings, approvals.)

**Additive — when a `/{param}` route would shadow a retained literal.** A
parameterised route (`GET /{workflow_id}`) and a literal (`GET /custom`) are
only first-match-safe inside *one* router; splitting them across two routers
under the same prefix makes resolution depend on mount order, which no two
routers may do. So the v1 router is **not**
legacy-mounted — it serves only `/api/v1/<resource>` and is the source of
truth — and the console keeps its old routes as thin **delegators** that call
the v1 functions, staying in-router with the literal siblings.

## The per-resource recipe

1. Split the router's routes into contract vs. console by the rule above.
2. Contract routes -> `core/api/v1/<resource>_router.py` with `prefix=/api/v1/<resource>`
   and `legacy_prefixes=("/api/<resource>",)`.
3. Non-contract routes stay in the console router at `/api/<resource>`.
4. Shared request/response schemas are defined in the v1 module; the console
   router imports them back (`services -> core`, the only allowed direction —
   `core -> services` is a layering violation).
5. Verify: discovery lists both `<resource>` and `v1_<resource>`; live OpenAPI
   shows the contract routes at `/api/v1/<resource>` and the full set still at
   `/api/<resource>`.

## Progress

| Resource   | Status        | In / total | Notes                                        |
|------------|---------------|------------|----------------------------------------------|
| findings   | done          | 4 / 8      | 4 console routes stay (wipe, noise mark and clear, intake); enrich was removed |
| approvals  | done          | 5 / 5      | whole router is contract; moved wholesale    |
| cases      | done          | 16 / 39    | record + lifecycle (close/merge) + findings link + evidence + iocs. OUT (ruled): delete-all, delete-case, activities, resolution-steps, chain-of-custody, sla ×4, comments ×4, watchers ×3, tasks ×3, relationships ×2, escalate ×2. |
| workflows  | done          | 2 / 16     | catalog only (list + get); runs are agent-runs, not workflow runs. Additive v1 + console delegates (see below) |
| runs (agent-runs) | done   | 4/3       | whole move of the 3 routes (start/get/directives) + built `GET /api/v1/agent-runs` (`list_runs`, reads workflow_runs filtered to source=agent). Frozen run surface = agent runs, not workflow runs or `/internal/runs` |
| audit      | done          | 4 / 7      | trail reads: entries, export, poll, verify. Console keeps retention (GET, PUT) and erasure. Entry envelope frozen, payload open (`extra="allow"`); export is NDJSON with no response model |
| autonomy   | done          | 5 / 6      | ceiling (GET, PUT, resume) + tool classes (list, set). Console keeps `PUT /workflows/{workflow_id}`; `CeilingResponse.workflows` is an open map |
| agents     | done          | 4 / 4      | operator manifests on `custom_agents` (#4023): list, get, PUT (create or replace, checked by agent-serve's `/plugins/check`), delete. Additive: not legacy-mounted, `/api/agents` is the console's catalogue |
| analytics  | deferred      | —          | RULED: not frozen now (routes exist but shape will churn)     |
| cases/metrics | done       | 6 / 7      | all 7 under `/api/v1/cases/metrics`; 6 frozen, 1 marked `x-vigil-beta` (excluded from the contract snapshot). Frozen: by-priority, by-status, breached, mttr, mttd, summary |
| entity-facts | done        | 1 / 1      | what Vigil holds from Entra, Okta and Falcon (#4743): read only, `findings.read`; restricted-case rows filtered out of rows and counts. Not legacy-mounted: no older path |
| verdicts   | deferred      | build      | no routes exist yet                          |
| learning   | deferred      | build      | no routes exist yet                          |

Doc lists 7 frozen resources; we ship the 5 that exist (plus audit and autonomy, #4018) and note verdicts +
learning as a known gap.

## The contract snapshot

`core/api/v1/contract.snapshot.json` is the committed promise: the paths,
operations and referenced schema shapes of `/api/v1/**`, minus any operation
carrying `x-vigil-beta`. `scripts/generate_api_v1_contract.py` builds it from
the live app (deterministic: stable operation ids, transitive schema closure).
A change to a frozen route or shape is a change to that file, not a silent
edit — to change the contract on purpose, run the generator and commit the
diff. This is narrower than `schema.d.ts` (whole spec, must stay free to move
for the console).

To mark a versioned-but-not-frozen route, pass
`openapi_extra={"x-vigil-beta": True}` on its decorator; it stays under
`/api/v1` and out of the snapshot until its shape settles.
