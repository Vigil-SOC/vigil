# A crown jewel's weak points

The coverage map's crown jewel view (`GET /api/detection-rules/coverage?crown_jewel=<name>`, the MCP tool `get_detection_coverage`, the agents' coverage tool, and Detection engineering → Coverage → By layer → Crown jewel) carries `weak_points`: one list per crown jewel of what to close first on the routes Vigil has evidence for. It is read each time the view is read, from reads that already exist. Nothing is stored, scored, alerted or opened, and nothing is started.

## What it reads

The routes are the crown jewel, its declared `administered_by` entries and its declared `depends_on` entries. No other link is inferred.

| Kind | Read from |
|---|---|
| **Silent sensor or declared blind spot** | The newest Day 1 record that ran the site module, labelled with its date. An entry is silent when it was not heard from within 7 days, or never heard from in that record. A declared blind spot is the module's own "a declared blind spot covers it". Any other entry it could not evaluate (an account, for example) reads not checked, with the module's reason. |
| **Known-exploited flaw** | The KEV store's rows for each source that is served, matched to an entry only through its `host:` selectors. Ransomware use comes first, then the newest added. The date is the source's last complete read. It needs `findings.read`; without it the kind reads "needs findings.read", with no count. The agents' tool includes it. |
| **Tested and not caught** | The view's own administrator path rows: missed, partly caught, alert seen but technique not matched, and seen at tactic level, in the map's words. |
| **Not tested in the last 30 days, or not checked** | The same rows that read not checked, with their reasons. They show as a count that opens into its items, and are never read as missed. |

A dependency gets the sensor and flaw kinds only, because no test reaches it.

Every other item on a silent entry, and every path result whose target (the crown jewel) is silent, reads "unverified: sensor silent".

Each item carries its evidence and source, its date, its owners, and one next step. A crown jewel's owners are the ones the site view resolves. An administrator's or dependency's owners come from its Day 1 item, so they read "owners not read" when that record could not read teams, and "no owner" when none overlaps it. The next step is either a hunt on the entry, which the console opens in the existing hunt start, or the view's own `test_next` item for that path, including `needs_person`.

The list also returns:

- **strengths**: tested and caught or prevented, with hosts and date ("stale, retest" when the result is older than the map's age limit), and heard from, with the entry and the Day 1 record's date;
- **sources**: when each source was last read;
- **not_checked**: each thing it could not read, with the reason and, where there is one, the date it was last read. This includes no Day 1 record ("never read"), a switched-off site module, a KEV source that is not set up or not served, an entry not in the newest record, and anything the path read could not read;
- the fixed line: internet exposure, privileged accounts, MFA and backups are not read by this list.

When nothing is found, it reads "none found on the routes Vigil checks", followed by what was not checked. No item says "safe", "protected", "proven" or "no path".

The list is not available on a kept Day 1 record: `crown_jewel` with `record_id` is refused, as before.

## Why the order is fixed

The order is not a setting. A list that each site reorders cannot be compared between sites or explained in one sentence. A sensor that is silent comes first because it makes everything else on that entry unverified. A known-exploited flaw comes next because it is a way in that exists now. A tested path that was not caught is a gap that was shown. What was not tested is last, and is a count, because it is a gap that has not been shown yet.

## What it does not cover

- **Traffic.** Undeclared admin access, and blind spots in zones that reach the crown jewel, read "not checked yet: traffic is not read".
- **Identities.** Paths through sessions, group rights or password resets.
- **Which machine in a zone** reached the crown jewel.
- **Hosts Vigil has no evidence for.**
- **Paths through dependencies.** A dependency is checked for its own sensor and flaws only.
- **How long an item has been open**, or what changed since a person last looked.
- **Decoys.** Decoy coverage stays on its own panel and in the Day 1 Report.
