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
- A decoy is **confirmed** by a read tied to it, or a passed test read, in the
  last 90 days. A failed test confirms nothing. A decoy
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

## Who a decoy read hunts

A decoy read hunts the `agent:` key that read the decoy, else the `user` key it
was read as, else the **source** address it came from (`src_ips`/`src_ip`, as
`ip:` keys). A destination address is never the subject, nor is a key the tied
decoy's own `identified_by` matches: that key is the decoy, not its reader. So
a network or OT decoy that reports only an address starts a restricted hunt on
the host at that address (worked example:
[OpenCanary](examples/opencanary.md)), and a second read from it while that
hunt's coverage lasts joins its Case, as for an agent or an account.

## Test reads

A test read confirms a decoy end to end without starting a hunt. In the
Declared decoys list, a reader of the decoy lead list picks a decoy, names the
key that will read it (one `agent:`, `user:` or `ip:` key) and a window: one
hour by default, at most 24 hours. The `schedule_decoy_test` tool on `/mcp` does
the same with a person's own token.

- A read of that decoy, tied to it, that reached Vigil inside the window and
  would hunt the named key, starts no hunt and opens no Case. Name the key the
  read would hunt: its agent, else its account, else its source address. Its intake row is
  decided with the reason "test read", the test is recorded as passed, and the
  decoy is confirmed for 90 days.
- A read by any other key inside the window is an ordinary decoy lead.
- A window that ends with no read is recorded as failed the next time the tests
  are read.
- Only a person may schedule a test: a token with no person behind it (an
  agent's run, a service account) is refused, because a test hides its named
  reader's reads for the window. The tests are kept in one row, `decoys.tests`,
  the newest five per decoy; the coverage shows each decoy's latest result to
  decoy readers only.

## Yield for each decoy

Under "What each entry yielded", each decoy lead entry lists the declared
decoys it reports, with the reads tied to each: leads opened and joined, how
their hunts ended, outcomes a person later changed, and reads that started no
hunt with the reason (test reads among them). A decoy is **noisy** when three
or more of its leads came from the same subject key and every one was
disproven. Reads that could not be tied to a decoy count only under the entry,
as before. A caller who may not read every Case a decoy's leads opened sees
`not_shown_to_you` for it, as for the entry.

## Who can see where the decoys are

Anyone who can read `decoys/` in the declared directory can see where the
decoys are. A site can keep that path restricted in its Git host.
