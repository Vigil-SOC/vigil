---
# Declared daemon intent: what the SOC daemon may do unattended.
#
# Every key here is an existing DaemonConfig knob; there is no key without a
# reader. Observe mode: at startup the daemon logs each key whose declared
# value differs from the effective one (declared, effective, source, and
# whether applying the declared value would tighten or loosen autonomy).
# Nothing is enforced and nothing is written. Check from a shell with
#   python -m services.daemon.intent
# Values below equal the shipped defaults, so a fresh checkout reports none.

triage:
  # Run AI triage on new findings without being asked. (DAEMON_AUTO_TRIAGE)
  auto_triage: true
  # A triage dismissal of a medium-or-lower finding keeps it out of intake only
  # when the 95% Wilson lower bound of people's "not real" determinations for
  # its kind is at least this (0..1); higher is tighter, 0 is off.
  # (DAEMON_TRIAGE_DISMISS_PRECEDENT)
  dismiss_precedent: 0.5

enrich:
  # Enrich findings with threat intel automatically. (DAEMON_AUTO_ENRICH)
  auto_enrich: true

respond:
  # Let the daemon execute response actions on its own. (DAEMON_AUTO_RESPONSE)
  auto_response: true
  # Offer a finding to AutoOps intake at or above this; higher is tighter.
  # (DAEMON_REVIEW_THRESHOLD)
  review_threshold: 0.85
  # Below this, keep monitoring rather than act. (DAEMON_MONITOR_THRESHOLD)
  monitor_threshold: 0.70

act:
  # Unattended reversible outside action. Off until a person raises it.
  # DAEMON_FORCE_APPROVAL and DAEMON_AUTO_RESPONSE can force this off; neither
  # can turn it on. (autonomy.ceiling act_reversible)
  reversible: false
  # Unattended irreversible outside action. Same floor. Not a grant.
  irreversible: false
  # Two-person rule. On, nobody may approve an act proposed by their own account
  # or by a run acting for them. (#2932)
  four_eyes: false
  # Hold a model's act on a declared crown jewel, or on a machine under a declared
  # OT role (OTController, ot-*, SCADA, PLC...), for a person. On is tighter; no
  # env setting moves it, and a declared false waits for a person's accept.
  hold_crown_jewels: true
  # Let Vigil apply a model card itself: same or nearer provider class, no Act
  # workflow dropped, one per function per follow-up window, undone when the
  # follow-up reads worse. Off is tighter; no env setting moves it, and a
  # declared true waits for a person's accept. (autonomy.ceiling)
  auto_model_changes: false
  # Let Vigil apply a procedure card itself: a workflow Phase's repeated read
  # calls made before its agent's first model turn. Whatever this says, Vigil
  # ends a procedure when the workflow, a declared tool or the model changes,
  # and demotes it at the fifth hand-back in its last 20 runs. Ships on; off is
  # tighter, and no env setting moves it. (autonomy.ceiling)
  auto_procedures: true

investigate:
  # Autonomous investigation orchestrator. (ORCHESTRATOR_ENABLED, or the
  # Settings UI, which writes the orchestrator.settings overlay)
  enabled: false
  # Budgets per investigation and per hour; lower is tighter.
  max_cost_per_investigation: 5.0   # USD (ORCHESTRATOR_MAX_COST)
  max_total_hourly_cost: 20.0       # USD (ORCHESTRATOR_MAX_HOURLY_COST)
  max_runtime_per_investigation: 3600  # seconds (ORCHESTRATOR_MAX_RUNTIME)

compare:
  # A daily UTC window "HH:MM-HH:MM" in which Vigil compares models whose
  # replay evidence is missing or old; an end before the start crosses
  # midnight. "" is no window (off). Neither tighter nor looser: a changed
  # value is written on the next poll. (Settings › AI models, which writes the
  # model_comparison.schedule store)
  window: ""

# Which factors a dismissal's or containment's step score counts
# (core/response/step_confidence.py). On is tighter; a declared false waits for
# a person's accept. No env setting moves them. (autonomy.ceiling)
confidence:
  # How people judged earlier alerts of the same kind.
  precedent: true
  # Tool calls the run's estate failed and never served.
  blind_spots: true
  # The run hit its turn cap, cited nothing, or was not grounded.
  run_quality: true
  # Containments only: the detection behind it was shown to catch its technique.
  proven_detection: false
  # The source's own score on the finding.
  detector_score: false
  # Dismissals only: a person dismissed this kind on one of the case's entities before.
  seen_before: false
  # Dismissals and blocked attempts on a case with a rule guide: the guide's
  # questions the run answered with a result it holds.
  rule_guide: false
  # Dismissals and blocked attempts: the results the run rests on name only fields
  # the sensor observed, never text the subject wrote, as many sources as the
  # disposition guard needs. Reads unknown while agent.guarded_reader is off.
  outside_influence: false

# What the agent reads (#7700). guarded_reader on: every run reads tool output
# through the guarded reader, so the deciding model and its judges do not read
# text the subject wrote. On is tighter; a declared false waits for a person's
# accept. No env setting moves it. Ships off for now. (autonomy.ceiling)
agent:
  guarded_reader: false

# Each investigate workflow's own tier, keyed by workflow id. Applied only from
# a declared directory (VIGIL_INTENT_DIR); observe mode ignores this section.
# tier is act or assist; floor is a whole number 1..100, required with act and
# refused with assist. bar, optional under either tier, is the step score
# (0..1) under which a step waits for a person; leaving it out declares no bar.
# max_priority, optional under either tier, is low, medium, high or critical: a
# run may not close a case above it on its own; leaving it out declares no cap.
# Assist, a higher floor, a higher bar and a lower cap are tighter. A workflow
# not listed follows the console as today. For example:
#   workflows:
#     full-investigation: {tier: act, floor: 85, bar: 0.6, max_priority: medium}
#     triage-deep-dive: {tier: assist}
workflows: {}

# Each outside tool's effect class and binding, keyed by server and then the
# server's own tool name, as core/integrations/bindings.yaml keys them. Applied
# only from a declared directory; observe mode ignores this section. class is
# read, read_unverified, reversible or irreversible; binding, optional, is the
# PUT /api/v1/autonomy/tools/{name} binding ({} binds nothing; left out, the
# shipped binding, as null puts it back there); definition_hash
# is required on a remote server's tool and refused on any other. Server vigil
# and Vigil's own tools take no class. A tool not listed follows the console.
# For example:
#   tools:
#     acme:
#       lookup_user:
#         class: read
#         binding: {capability: identity_lookup}
#         definition_hash: 3f1c...   # 64 hex, the tool's definition_hash in Settings
#       disable_user: {class: irreversible, definition_hash: 9ab2...}
tools: {}
---

# Daemon intent

This file records what the Vigil daemon is meant to do without a human in the
loop. The frontmatter above is the machine-readable part; this body is for the
operator and is not parsed.

## Why a file

The knobs above already exist as typed environment variables, as the autonomy
ceiling and other overlays the Settings UI writes to the database, and as
defaults in code. The act flags are that ceiling. An environment variable can
force them off and cannot turn one on. None of those has
a history a reviewer can read: a change to `DAEMON_REVIEW_THRESHOLD` leaves
no trace of who made it or why. This file lives in the repository, so a change
to declared intent is a commit with an author, a message and a review.

## What the daemon does with it

Observe mode only. At startup the daemon reads this file and, for every key
whose declared value differs from the value it is actually running with, logs
one line: the declared value, the effective value, where the effective value
came from (`env`, `db` or `default`), and whether applying the declared value
would `tighten` or `loosen` autonomy. It then runs exactly as it would have
without the file. A missing or unreadable file is one warning.

`python -m services.daemon.intent` prints the same table without starting the
daemon. Override the path with `VIGIL_INTENT_PATH`.

## Enforced: a declared directory

Set `VIGIL_INTENT_DIR` on the daemon to a directory holding an `INTENT.md` like
this one and a `REVISION` file whose first line names the revision (a plain
checkout writes it in a post-merge hook: `git rev-parse HEAD > REVISION`). The
daemon re-reads both every 30 seconds and applies a revision when they change:
keys whose declared value changed and that tighten autonomy are written to the
store each already has (the autonomy ceiling, the orchestrator settings, or
the `intent.applied` row for triage, enrich and respond), and every process
reads them within seconds. A loosening is not written; it is recorded as
pending for a person to accept. A file that does not parse, an unknown key or
a wrong-typed value rejects the whole revision. A poll that brings nothing new
writes nothing, so a setting narrowed from the console stays narrowed until a
commit changes that key. This file at the repo root is never enforced.

Settings → Limits & autonomy → Declared intent, `GET /api/config/intent` and the /mcp
tool `get_intent_report` show each managed key with its file, line and
revision, whether it has drifted (narrowed locally or by an env lock), whether
a loosening is pending, and an env value the declaration overrides. A local
change that narrows a managed key is stored; one that widens it is refused
with 409 naming the file and revision. Setting the declared value back is the
reset. A person with `ai_autonomy.write`, never a service account or API
token, accepts pending loosenings with `POST /api/config/intent/accept`
(`{"revision": ...}`); each store write is audited under their name with the
revision.

The `workflows` section sets each listed investigate workflow's tier, floor,
bar and priority cap (`max_priority`), as Limits & autonomy does. Assist, or a
higher floor or bar or a new or lower cap on an Act workflow, is written on the
next poll; Act, a lower floor, a lower or removed bar, or a higher or removed
cap on an Act entry is pending until
a person accepts it, and the accept stores the investigation model in force
and its 30-day record, as a console raise does. An entry that loosens in any
part waits whole. Under Assist the bar and cap hold nothing, so a declared
Assist entry writes its bar and cap, or none, on the next poll. A console change that would
let a managed workflow act where the declared entry would not is refused with
409; one that narrows it is stored and reported as drift ("narrowed locally"),
and so is Vigil's own lowering of it, the floor drop or a model change
("lowered by Vigil"). Raising it in the console to the declared value is the
reset. An id this install does not have, or one that is not an investigate
workflow, is listed as skipped with its line and the rest of the revision
applies; a missing `tier`, a `floor` that is not a whole number from 1 to 100,
a `floor` on Assist, a `bar` that is not a number from 0 to 1 (`true`, `"0.5"`
and `null` included), a `max_priority` that is not low, medium, high or
critical (`unknown`, a number and `null` included) or any other key in an entry
rejects the revision.

The `tools` section sets each listed outside tool's effect class, binding and,
for a remote server's tool, the definition hash its class was given against:

```yaml
tools:
  acme:                                  # the server (a sources/ name, or a catalogue server)
    lookup_user:                         # its own tool name; Vigil lists it as acme_lookup_user
      class: read
      binding: {capability: identity_lookup}
      definition_hash: 3f1c…             # 64 hex, as Settings › Outside tools shows it
    disable_user:
      class: irreversible
      binding: {}                        # binds nothing; left out, the shipped binding
      definition_hash: 9ab2…
```

The rule is the one the console's tool route applies. A first class or a
looser one, a binding that binds something (or puts back a shipped one that
does), and a definition hash other than the pinned one each loosen, and an
entry that loosens in any part waits whole for a person's accept; a stricter
class or `binding: {}` is written on the next poll as `system`. The accept
writes the class, binding and pin under the person's name with the usual trail
entries. The pin is the declared hash: when the definition the server lists
does not hash to it, the tool is withdrawn on its next listing until the file
or a person classifies it again. A tool of a source not yet accepted is listed
as skipped and applies on the first poll after the source is accepted. From
the console, a change that widens a managed tool (a looser class, a binding to
a capability or carrier the file does not declare) is refused with 409 naming
`INTENT.md` and the line; a stricter class is stored and stands until a commit
changes that entry. A `class` that is not an effect class, a binding the route
would refuse, a missing or malformed `definition_hash` on a remote server's
tool or one on any other, server `vigil`, a Vigil tool's name or any other key
in an entry rejects the revision.

A folder with no `INTENT.md` reads intent as `degraded` (the last applied
revision stays), and an `INTENT.md` whose front matter is empty declares
nothing, so no key is managed.

### Site context: `site/*.md`

Beside `INTENT.md`, a `site/` folder states what Vigil cannot discover about
the site. Each `site/*.md` is Markdown with YAML front matter; the body is
prose for people. Any file may hold any of these lists, and only these keys
(see `core/site.py` for every list):

```yaml
---
zones:
  - name: core                      # unique across all files
    selectors: ["cidr:10.1.0.0/16"]
    description: Payment systems    # optional
    level: 3                        # optional Purdue level: 0, 1, 2, 3, 3.5, 4 or 5
crown_jewels:
  - name: payments-db
    mission: Take card payments
    selectors: ["host:db01.corp.example", "ip:10.1.2.3"]
    zone: core                      # optional; must be a declared zone
    why: Holds card data            # optional
owners:
  - selectors: ["cidr:10.1.0.0/16"]
    team: Payments                  # a Vigil team, matched ignoring case
blind_spots:
  - selectors: ["host:ot-*"]
    what: No EDR on the OT hosts
links:                              # expected links (#6517); they forbid nothing
  - from: zone:office               # zone:<name>, crown_jewel:<name>,
    to: zone:core                   # administrators:<crown jewel> or internet
    service: rdp                    # rdp, ssh, smb, winrm, rpc, vnc, a port, or any
    expected: true                  # optional; false: people say it should not be there
subjects:                           # keys naming one subject (#6581)
  - name: dc01                      # unique across all files
    selectors: ["host:dc01", "host:dc01.corp.example", "ip:10.1.2.4"]
    not: ["ip:10.1.2.99"]           # optional: no stated link joins these
    why: One domain controller      # optional
do_not_share:                       # values that never leave Vigil (#6958)
  - selectors: ["cidr:203.0.113.0/24", "domain:corp.example"]
    why: Our own addresses          # required
---
```

A `do_not_share` item names values that must never leave Vigil. The case
indicator exports (JSON, CSV and STIX) leave out an indicator whose value
matches a selector, and say how many they left out (`withheld`). A value is
tested as itself, its URL's host, its email's domain, and every address and
dotted name in it with each of its parent domains, so `domain:corp.example`
covers `vpn.corp.example` and `http://vpn.corp.example/x`. A match in an
indicator's context, source, tags or threat level empties that field and the
indicator stays. Alerting, Jira, Slack/Teams and lookups are unaffected. A
site proposal that adds, changes or removes one rests only on a person's
answer.

A subject links its selectors to each other as **Entity Links**
([Entity facts](docs/entity-facts.md#entity-links)). Selectors and `not` are
exact Entity Keys: two or more selectors, no `*`, no `cidr:` and no `agent:`,
and no key in both; anything else refuses the revision with file and line. A
`not` key is a split: a link a source states between it and a selector is
reported as refused. A site proposal that adds, changes or removes a subject
rests only on a person's answer.

A link names two ends and a service. `administrators:<crown jewel>` is only a
from end, toward that crown jewel. An end naming nothing declared, a crown
jewel name two items share, a link from an end to itself, or an unknown service
refuses the revision with file and line. The Day 1 Report reads links against
the kept site traffic; see [Site traffic](docs/site-traffic.md#in-the-day-1-report).

A selector is `cidr:<range>` (matches `ip:` keys) or an Entity Key of kind
`ip`, `domain`, `host`, `url`, `email`, `hash`, `arn`, `aws_key`, `gcp_resource`,
`azure_resource`, `workload`, `user` or `process`, normalised as Vigil mints keys, where `*` in the value
matches any run of characters. No other wildcard or regex. No key takes a secret.

The same 30-second poll applies `site/` on its own verdict, in its own
`site.applied` row, with or without `INTENT.md`; its hash covers `site/*.md`
in name order and `REVISION`. An unknown key, a wrong-typed value, any other
selector kind (`edr_group:` included), a crown jewel naming an undeclared zone,
or a revision over 512 KiB or 2000 items refuses the whole site revision with
file and line, and the last good one stays. A site refusal never holds up an
`INTENT.md` change, nor the reverse. A directory with no `site/` declares an
empty site; one that cannot be read keeps the last good revision, `degraded`.
An owner naming no active team reads `unassigned: no team named <name>` until
that team exists, with no new commit. With `VIGIL_INTENT_DIR` unset, the daemon
clears the site at start and leaves the intent row alone.

`GET /api/config/site` and the /mcp tool `get_site_context` (both
`platform.read`, not part of `/api/v1`) show the applied revision, its state,
any refusal, each item with file, line and resolved owner, and the files' text.

A declared crown jewel is left for a person. No model closes a case whose
findings name it, and a run no person started may not add a detection exception
whose `match` value names it or a range holding it, dismiss a finding that names
it, or make a reversible or irreversible outside call with an argument value
naming it (wildcard selectors do not count for outside calls). The act is held
with the crown jewel's name, file, line and revision; people's acts are
unchanged. The limits: a vendor device id is not read; a crown jewel declared
only by name does not match a range, so declare its addresses too; a case whose
findings name no crown jewel is not held; an exception keyed on no host,
address or account is not read.

A machine a declared role names is held the same way when the role's name marks
operational technology: the shipped `OT*` names (`OTController`,
`OTHumanMachineInterface`, `OTEngineeringWorkstation`, `OTSensor`,
`OTActuator`...), an `ot-` or `ot_` prefix, or a name holding `scada` or `plc`.
The role's selectors match as a crown jewel's do, and the act is held with the
role, the matched value, file, line and revision. The declared role is the one
statement that a machine is OT; there is no other flag, and a site that declares
no OT role holds nothing more. An entity link joins only to a crown jewel, not to
an OT role.

An admin turns the hold off with `act.hold_crown_jewels: false`, the Settings
switch beside Four-eyes, or `PUT /api/v1/autonomy`. Turning it off needs
`ai_autonomy.write` and a person, and is refused while stopped or while the
declared directory declares it on; turning it on needs only `ai_autonomy.stop`.

A step score counts only the `confidence.*` factors switched on. There are eight:
`precedent`, `blind_spots` and `run_quality` ship on, and `proven_detection`,
`detector_score`, `seen_before`, `rule_guide` and `outside_influence` ship off.
With all eight off it reads "no factors in force" and holds nothing. Switching a factor off is a
loosening, with the same rule as the hold: `ai_autonomy.write` and a person, not
while stopped or while the declared directory declares it on; switching it on
needs only `ai_autonomy.stop`. The switches sit beside the hold on Settings ›
Limits & autonomy.

`agent.guarded_reader` is the switch for the guarded reader: on, agent runs read
tool output through it, so the deciding model does not read text the subject
wrote (a command line, an email subject, a file name). It is not a step-score
factor, but it is governed as one: it ships off for now, a stored ceiling
without the key reads it off, switching it off is a loosening (`ai_autonomy.write`
and a person, not while stopped or while the declared directory declares it
on), and switching it on needs only `ai_autonomy.stop`. Its switch, "Read tool
output through a guarded reader", sits beside the factors on Settings › Limits &
autonomy. The agent reads the stored value through the `agent_guarded_reader`
view, which shows `vigil_agent` that value and no other setting, once when a
run starts, and journals it on the run: a resumed run keeps the value it started
with. A view it cannot read reads on. It governs every plugin's runs; a plugin's
`quarantine:` only rewords the reader, and cannot turn it off.

### Remote MCP sources: `sources/*.md`

Each `sources/<name>.md` declares one remote MCP server Vigil reaches over
streamable HTTP. The file stem is the name: lowercase letters, digits and
hyphens, never a catalogue server's name or `vigil`. The front matter holds
only these keys; the body is for people, including who owns the source:

```yaml
---
url: https://mcp.example.com/mcp        # https, literal
headers:
  Authorization: "Bearer {{token}}"     # {{field}} names one of credentials
credentials: [token]                    # stored as SOURCE_<NAME>_<FIELD>
---
```

The daemon applies `sources/` in the same poll to `sources.applied`; a file
that does not parse refuses the whole revision with file and line and the last
applied entries stay. A removal or a body edit applies at once. A new source,
or a change to its URL, headers or credential names, is pending until a person
holding `integrations.install` accepts it (`POST /api/config/sources/accept`);
until then it is not connected, and its Integration Health says why.

Once accepted, the backend and the daemon connect to it within about ten
seconds, with no rebuild or restart and with or without the MCP runner, and
it starts switched on. Headers fill their templates at each connect from the
source's credentials (Settings, or the environment, e.g.
`secrets.existingSecret` on Helm); a missing one leaves it unconnected, naming
the field. A pending change or a removal disconnects it and withdraws its
tools. A catalogue server of the same name always wins. Its tools start
unclassified: they ask first and are not offered in chat until a person
classifies them, and their output is input, never instruction. Vigil enforces
no egress for a source; the operator's proxy allowlist or NetworkPolicy does.

With no `VIGIL_INTENT_DIR`, Settings › Integrations adds, changes and removes
sources instead (`PUT` and `DELETE /api/config/sources/{name}`), under the same
rules; adding is the accept, so it needs a person holding
`integrations.install`, and a removal needs `integrations.write`. These console
sources live in the same `sources.applied` row with no directory. **Setting
`VIGIL_INTENT_DIR` later replaces them with the directory's `sources/`**: a
console source the directory does not declare is dropped, with its
acceptance. Export first, or write a `sources/<name>.md` for each one you
keep. While a directory is set, those routes answer 409 naming `sources/`.

### Shipped integrations: `integrations/*.md`

Each `integrations/<id>.md` declares whether one shipped integration is on and
its non-secret settings. The file stem is the integration's id: a descriptor id
(`azure-ad`, `splunk`, ...), an instance id (`wazuh-sandbox`), or a catalogue
server with no descriptor, which takes `enabled` alone. The front matter holds
only these keys; the body is for people:

```yaml
---
enabled: true                 # required: the integration and its MCP servers
fields:                       # optional; replaces its saved settings when present
  tenant_id: 2f4c1e9a-...     # non-secret fields its descriptor names
  client_id: 9b7d03c1-...     # client_secret stays in Settings or the environment
---
```

An instance adds `instance_of: <base>` and is created as one a service account
adds: its base's tool classes and bindings are not copied, so its tools ask
first. A secret field, an unknown field or id, `instance_of` on a non-instance,
the audit feed, a `source-` id, a duplicate key or an anchor refuses the whole
revision with file and line, and the last one stays.

The daemon applies `integrations/` in the same poll to `integrations.applied`.
Only files whose content changed are considered, so a console switch-off stands
until a commit changes that file; a removed file leaves its integration as it
is, no longer managed. A changed file applies unless it moves where a set
credential goes (a destination field such as a URL, host or tenant, or looser
TLS trust; a credential in the environment counts as set). That one waits for
a person holding `integrations.install`, who accepts it in Settings →
Integrations → Declared integrations (`POST /api/config/integrations/accept`);
the accept deletes the stored credentials, each with a trail entry, then
applies. An instance that cannot be created yet (its base not connected) is
skipped and retried every poll.

While a file manages an integration, a Settings save that switches it on while
the file says off, or changes a field the file sets, answers 409 naming the
file and line; so does switching on one of its MCP servers. A switch-off, a row
re-sent unchanged and a secret always save. The backend and the daemon connect a
server the file switches on, and drop one it switches off, within about ten
seconds, with no restart. With
`VIGIL_INTENT_DIR` unset, the daemon clears the row at start and every
integration is the console's again. Custom integrations are not declared here.

## Editing

Change a value here when the intended autonomy changes, and say why in the
commit message. If the effective config disagrees after a restart, the log
tells you which of env, database or default is overriding the declaration.
