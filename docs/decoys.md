# Declared decoys

A site declares where its decoys are in `decoys/*.md` in its declared directory
(`VIGIL_INTENT_DIR`). Vigil then shows, for each crown jewel, whether a
confirmed decoy is on a path to it, and suggests a kind and place for each path
with none. Vigil places nothing and holds no decoy's value: a person or the
site's own decoy tool places it.

## The file

Each file's YAML front matter holds one list, `decoys`:

```markdown
---
decoys:
  - name: payroll-admin-token
    kind: credential
    place: payroll-admins          # a role the site declares
    reported_by: http-push-canary  # a push source, or a rule name
    identified_by: [host:canary-payroll.example.org]
  - name: ot-hmi-honeypot
    kind: ot_device
    place: cidr:10.40.0.0/24       # or a selector
    reported_by: Conpot HMI read   # a SIEM rule name
---
Free text for people.
```

- `name`: unique across all files.
- `kind`: free text. The preferred names are `credential`, `record`,
  `network_service`, `ot_device` and `agent_tool`.
- `place`: a zone, crown jewel, role or declared agent from `site/` by name,
  or a selector (as in `site/`).
- `reported_by`: a push source (`http-push-<label>`) or a rule name, matched
  as the decoy lead list matches them.
- `identified_by` (optional): selectors for the value in a finding that names
  this decoy, such as a token's host. A read is tied to the one decoy whose
  `identified_by` matches the finding's entity keys; a decoy with none takes
  its reporter's reads only when it is that reporter's only decoy.

There is no field for a decoy's value, and an unknown key refuses the file. A
place naming something `site/` does not declare refuses the whole revision with
file and line, and the last applied decoys stay. The daemon applies `decoys/`
after `site/` on every poll, to its own `decoys.applied` row; decoys are never
part of the declared site, so the site agent, recall and hunts never see them.

## Coverage

Workflows → Threat Hunt → Decoy leads shows the coverage, and the
`decoy_coverage` tool on `/mcp` returns the same answer to the same caller.

- Each crown jewel has three paths: its `zone`, what it `depends_on`, and who
  it is `administered_by`. A path shows its confirmed decoys, "None" with a
  suggestion, or "Not declared" when the crown jewel does not declare it.
- Each zone and declared agent shows the same.
- A decoy is **confirmed** by a read tied to it in the last 90 days. A decoy
  whose `reported_by` is not on the decoy lead list is shown as such and is not
  confirmed: its reads start no hunt. A decoy not confirmed covers nothing.

Only readers of the decoy lead list see names, places and suggestions; anyone
else sees counts.

The Day 1 Report's site module reads the same coverage in two checks, counts
only, since report readers are a wider group than decoy readers:
`site.decoy_coverage` (crown jewels with no confirmed decoy on any path; one
with no declared path counts) and `site.decoy_confirmed` (declared decoys not
confirmed). Each fails above zero and is not checked when no decoys are
declared.

## Who can see where the decoys are

Anyone who can read `decoys/` in the declared directory can see where the
decoys are. A site can keep that path restricted in its Git host.
