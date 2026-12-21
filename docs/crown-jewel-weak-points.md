# A crown jewel's weak points

The coverage map's crown jewel view (`GET /api/detection-rules/coverage?crown_jewel=<name>`, the MCP tool `get_detection_coverage`, the agents' coverage tool, and Detection engineering → Coverage → By layer → Crown jewel) carries `weak_points`: one list per crown jewel of what to close first on the routes Vigil has evidence for. It is read each time the view is read, from reads that already exist. Nothing is stored, scored, alerted or opened, and nothing is started.

## What it reads

The routes are the crown jewel, its declared `administered_by` entries, its declared `depends_on` entries, and the declared zones that the Day 1 site module's traffic section saw reaching it over admin-type access ([site traffic](site-traffic.md)). A second hop is a zone, never a machine. No other link is inferred.

The kinds come in this fixed order:

| Kind | Read from |
|---|---|
| **1. Combined: a silent sensor or known-exploited flaw on the crown jewel, with undeclared admin access to it** | The crown jewel's own silent sensor (never heard from, or not heard from within 7 days, on the Day 1 record) or a known-exploited flaw on one of its `host:` selectors, together with any undeclared admin line to it. One item replaces the items it combines and names each one. Its next step is a hunt on the crown jewel. It says that Vigil cannot tell which of the crown jewel's hosts the access reached. A flaw only forms a combination for a reader with `findings.read`; the silent sensor forms one for every reader. |
| **2. New undeclared admin access** | An admin-type line to the crown jewel that no administrator or expected link declares, which the traffic section reads as new (not seen on any earlier kept day) or as "first seen, but earlier days were not all read". Its date is the line's first day. The administrator's own line is declared, so never listed. The traffic section's first report has nothing to compare with, so nothing is new on a site's first day. |
| **3. Silent sensor or declared blind spot** | The newest Day 1 record that ran the site module, labelled with its date. An entry is silent when it was not heard from within 7 days, or never heard from in that record. A declared blind spot is the module's own "a declared blind spot covers it". Any other entry it could not evaluate (an account, for example) reads not checked, with the module's reason. |
| **4. Known-exploited flaw** | The KEV store's rows for each source that is served, matched to an entry only through its `host:` selectors. Ransomware use comes first, then the newest added. The date is the source's last complete read. It needs `findings.read`; without it the kind reads "needs findings.read", with no count. The agents' tool includes it. |
| **5. Failing cloud control** | Each tool bound to `failing_controls` with a `controls` part ([entity facts](entity-facts.md#the-controls-part)), read live each time the list is read, for each selector of a kind it reads (AWS Security Hub reads `arn:`, Google Security Command Center `gcp_resource:`) on the crown jewel, its `administered_by` entries and its `depends_on` entries. Each tool's items carry its own label; two tools on one resource are never merged. A literal selector reads that resource exactly. One whose only `*` is its last character reads every resource whose name starts with the text before it, from a tool whose part says `prefix: true`; any other tool reads it not checked, naming the tool. Any other pattern reads not checked, naming the pattern. AWS Security Hub reads findings that are failed, active and in workflow NEW or NOTIFIED (suppressed findings are the customer's accepted risk and are left out). One item per tool, resource and control, carrying the control ID, title, severity, the tool's remediation link, the resource, the selector it came from, and the tool's unverified line where it has one ("unverified: not yet run against a real AWS account" for Security Hub, "unverified: not yet run against a real Google Cloud organization" for Security Command Center). Its next step is the open case of the stored alert for that failure (the row's `alert_id`), when one arrived and was not marked noise; a case the reader cannot read is withheld. Otherwise it has no next step and says the failure never arrived in Vigil as an alert (collection reads only new findings, so standing failures land here), or, when its alert is stored but marked noise or on no open case, says that. A tool whose rows carry no alert ID says its findings are not matched to alerts. A tool not set up or switched on is no source and gives no item; when none is set up, not checked names the integrations that would fill this. A tool that is skipped after a failed read, past Vigil's call limit, or refusing the read reads not checked with the reason; so does a read that left a further page or more controls out. It needs `findings.read`, as kind 4 does. |
| **6. Tested and not caught** | The view's own administrator path rows: missed, partly caught, alert seen but technique not matched, and seen at tactic level, in the map's words. |
| **7. Standing undeclared admin access** | Every other undeclared admin line to the crown jewel, with the section's "not compared" or "nothing earlier to compare with" where it says so. Its next step is to declare the access at the crown jewel's file and line, or a hunt in the from zone. |
| **8. Declared blind spot in a second-hop zone** | A declared blind spot on the zone end of an admin line to the crown jewel, in any state. One on the crown jewel itself is kind 3. They show as a count that opens into its items. |
| **9. Not tested in the last 30 days, or not checked** | The same rows that read not checked, with their reasons. They show as a count that opens into its items, and are never read as missed. |

Within a kind: the crown jewel, then administrators, then dependencies, then zones, then the newest evidence. Failing cloud controls are read at one moment, so within a route they go by severity, worst first, then a resource that an open Finding from another source names (not marked noise, and not linked only to closed cases) ahead of one that none names. Another source is any Finding that is not one of the tool's own alerts for those rows and did not come from the data source those stored alerts came from.

Kinds 1, 2, 7 and 8 read only the `traffic` section of the same Day 1 record the sensor kind reads, so both carry one date. The list reads no traffic store and calls no source. Each traffic item shows the from end, the service, each source's days and first and last seen, whether the sources may overlap, and the line's reason where it has one (for example "direction not known"). Counts are never added across sources. No machine is named, because the record keeps none. A hunt in a zone opens the hunt start with that zone picked.

When the record has no traffic section, the section reads not checked, no source read a day in its window, or the site module is switched off, kinds 1, 2, 7 and 8 read "not checked since <date>" with the reason, and the crown jewel's silent sensor and flaw stand alone. When the section left link lines out, the list says this crown jewel's lines could be among them.

A dependency gets the sensor, flaw and failing cloud control kinds only, because no test reaches it.

Every other item on a silent entry except a failing cloud control (a posture tool reports it, no sensor does), and every path result whose target (the crown jewel) is silent, reads "unverified: sensor silent".

Each item carries its evidence and source, its date, its owners, and one next step (a failing cloud control with no alert has none). A crown jewel's owners are the ones the site view resolves. An administrator's or dependency's owners come from its Day 1 item, so they read "owners not read" when that record could not read teams, and "no owner" when none overlaps it. The next step is either a hunt on the entry, which the console opens in the existing hunt start, or the view's own `test_next` item for that path, including `needs_person`.

The list also returns:

- **strengths**: tested and caught or prevented, with hosts and date ("stale, retest" when the result is older than the map's age limit), and heard from, with the entry and the Day 1 record's date;
- **sources**: when each source was last read, including one line per tool bound to `failing_controls` (read now, not set up, or why not) and each site traffic source and how many days of its window it read;
- **not_checked**: each thing it could not read, with the reason and, where there is one, the date it was last read. This includes no Day 1 record ("never read"), a switched-off site module, a KEV source that is not set up or not served, an entry not in the newest record, and anything the path read could not read;
- the fixed line: internet exposure, privileged accounts, MFA and backups are not read by this list.

When nothing is found, it reads "none found on the routes Vigil checks", followed by what was not checked. No item says "safe", "protected", "proven" or "no path".

The list is not available on a kept Day 1 record: `crown_jewel` with `record_id` is refused, as before.

## Why the order is fixed

The order is not a setting. A list that each site reorders cannot be compared between sites or explained in one sentence. A silent sensor or flaw on the crown jewel together with access nobody declared comes first, because it is a way in that nobody would see. New undeclared access comes next, because it changed since the last kept day. A sensor that is silent comes before the rest because it makes everything else on that entry unverified. A known-exploited flaw comes next because it is a way in that exists now. A failing cloud control follows: it is a weakness that exists now, on the crown jewel or what it rests on, but one that a control standard names rather than one attackers are known to use. A tested path that was not caught is a gap that was shown. Standing undeclared access has been there on earlier days, so it is more often a declaration that is missing. A blind spot in a zone that reaches the crown jewel and what was not tested are counts, because they are gaps that have not been shown yet.

## What it does not cover

- **Identities.** Paths through sessions, group rights or password resets.
- **Which machine in a zone** reached the crown jewel, or which of the crown jewel's hosts it reached. The Day 1 record keeps zones and counts, never machine names.
- **Hosts Vigil has no evidence for.**
- **Paths through dependencies.** A dependency is checked for its own sensor, flaws and failing cloud controls only.
- **How long an item has been open**, or what changed since a person last looked.
- **Decoys.** Decoy coverage stays on its own panel and in the Day 1 Report.
