# Hidden identities

A person whose role does not hold `entities.clear` (the Junior Analyst and Case Contributor presets, or any role you build without it) sees pseudonyms in place of real identities. This page says what that does, what it does not do, and how to change every pseudonym. The seats and routes are described in the epic behind them, #6988.

## What is hidden, and what stays clear

Hidden in every reply the console and the REST API send to such a person:

- user names, account names (including `DOMAIN\user`), host names, email addresses (the local part) and internal IP addresses, shown as pseudonyms such as `USER-3FJ8P2LA`, `HOST-91C2VW0E` and `IP-7KQ2M9XD`;
- the user name in a profile path (`C:\Users\<name>\`, `/home/<name>/`, `/Users/<name>/`; the built-in Public, Default, All Users and Shared profiles stay), shown as that user's pseudonym with the rest of the path kept;
- account SIDs (`S-1-5-21-…`, as `SID-…`; well-known ones such as `S-1-5-18` stay) and MAC addresses in colon, hyphen or dotted form (as `MAC-…`, one pseudonym whatever the spelling);
- in an AWS ARN, the 12-digit account (`ACCT-…`), the IAM user name and an assumed role's session name (role names and the rest of the ARN stay), and an Azure subscription GUID in a resource ID (`SUB-…`);
- an E.164 phone number (`+14155550123`) in a field named for a phone or mobile (`PHONE-…`), and the same number elsewhere in that reply. A number written alone in prose is not found;
- an identity enrichment's display, first and last names, login, user principal name, manager and job title;
- the raw source event of a finding, which is replaced whole.

Kept clear: everything else, including severities, states, timestamps, rule and technique names, public IP addresses (unless **Hide external IPs too** is on), domains, URLs, file hashes and the text people write that names none of the values above. The same value gets the same pseudonym everywhere (a user's linked identities share one), so a person can still see that "the same user" appears in two findings.

Agents are not covered: they work with real values, and what they write into a case is hidden when a hidden-identity person reads it.

## What a reply tells an integration

Every reply the reply edge hides or refuses carries the header `X-Vigil-Identities-Hidden: true`, so an integration (a service account whose role hides identities) can tell it received pseudonyms. An administrator's reply does not carry it. The header applies only to replies that pass through the reply edge: chat streaming and `/mcp` hide their values their own way and do not send it. Settings > Team & access marks hidden service accounts too.

## Promises and limits

- **Structured fields are a boundary.** A value in a field Vigil knows names an identity is always replaced. If a reply cannot be checked, it is refused, never sent as it was.
- **Prose is best effort.** A name written in free text is found when it matches a value Vigil already knows from the same reply (or the case's alerts). A name Vigil has never seen in a field can slip through in a note or a title.
- **Attributes can single someone out.** In a small population a job title's absence, a site or a time of day may identify a person with no name shown. Pseudonyms do not make a small team anonymous.
- **Insider cases belong in restricted cases.** If a hidden-identity person might be the subject of a case, restrict it so they cannot read it. Hiding does not stop someone from recognising a colleague.
- **The operating system keeps what it showed.** A desktop or browser notification shown before hiding was turned on stays in the OS notification history with the text it had. Clear it on those machines.
- **Search is off for them.** A search by a real value would confirm it, so free-text search is refused on routes that hide identities.
- **Dev mode makes everyone an Admin.** With `DEV_MODE=true` every request runs as an admin, so nothing is hidden. Do not use it where hiding matters.

## Triage, Needs you and the lists beside them

A hidden-identity person can read Triage, Needs you and the approvals lists (`GET /api/triage`, `/api/approvals`, `/api/approvals/needs-you`, `/api/approvals/{id}`), the ATT&CK drill-down, the Timeline's range and a finding's feed links, with values as pseudonyms. A title or target that names a host is hidden by what Vigil knows from the row's alerts, its run's tool results and its case. Approving, rejecting, undoing, marking a step dealt with or answering a review stay refused, and so do a triage row's model calls and a run's coverage evidence. The people picker (`GET /api/users/people`) lists Vigil's operators by name, clear.

## Runs

A hidden-identity person with `automation.read` (the Junior Analyst preset holds it; roles copied from the preset before this keep what they had, so add it to them) can open an agent run: its record, steps, results, and call, frame and replay reads, with identities hidden against the run's own tool results and the values of the case it started from. They can write a note to a run, or give a reason when they stop one they started; a pseudonym they type there is turned into the real value before the run reads it, and one that names nothing on the run (or more than one thing) refuses the text. Approving a checkpoint still needs `ai_decisions.approve`. The detection proposals a hunt led to stay refused to them.

## Hiding every IP

**Settings > System > Hidden identities > Hide external IPs too** is off by default. On, every address a hidden-identity person would otherwise read is a pseudonym: `internal · IP-…` or `external · IP-…`, with no zone or role words. Loopback, link-local, unspecified and multicast stay readable. The card's **How addresses read** panel counts the newest 500 findings' addresses as internal by the built-in rule, internal by a declared `cidr:` zone, or external, and lists the ten most frequent external ones. IPv6 ranges and public ranges the organisation owns read as external until they are declared as a `cidr:` zone in Site context.

## Wall displays

An admin can mark a role as a **wall display** (Settings > System > Team & access > Roles). Its replies always hide every address, as with **Hide external IPs too**, whatever that setting is. Its holders' sign-in has no idle limit and lasts up to 24 hours, with MFA still asked at sign-in; this is a stated exception, because a wall can't re-authenticate when idle, and no other role gets it. Only a role holding read permissions (every permission ends `.read`, so no `entities.clear`) can be marked, and the save refuses either way round. Saved views open for a display, except one holding free-text search, which is refused to hidden readers.

## Exporting a case's IOCs

The case page's **Indicators of Compromise** card exports JSON, CSV or STIX (`GET /api/v1/cases/{case_id}/iocs/export`). A hidden-identity person's export always hides identities. A person who holds `entities.clear` gets real values, and each such export adds one `case.ioc.export` entry to the audit trail (the case and the format, never a value). Ticking **Hide identities** (`hide_identities=true`) hides them for a holder too, and writes no entry.

A hidden export's pseudonyms are made for that export alone: the same case exported twice reads differently, so two reports can't be matched on a pseudonym. In JSON and CSV every address is a pseudonym, external ones too. In STIX, external addresses, domains and URL hosts stay readable, and an indicator naming an internal address, a person, a host or an email is left out and counted in `skipped`, since a pseudonym is not a STIX pattern. The reply's `identities` says `hidden` or `clear`. A wall display's STIX export hides every address, so external IP indicators are left out too.

## Exporting findings and the timeline

The Findings toolbar's **Export** downloads a CSV built on the server (`GET /api/v1/findings/export`) with the table's columns and the filters on screen: severity, source, excluded IPs, date range, subnet, search and the Time or Source sort. A hidden-identity person's file always hides identities; a holder of `entities.clear` gets real values, or a hidden file by ticking **Hide identities**. A hidden file's pseudonyms are made for that file alone. Search and subnet would confirm a real value, so a hidden file refuses `search`, and a caller without `entities.clear` is refused `subnet`; the console says so. A file with real values adds one `finding.export` entry to the audit trail (the filters and the row count, never a value; a search or subnet is recorded only as used). The server's `search` matches IDs, descriptions and entity context, which differs from the console's search box over displayed columns.

The Timeline's export (`GET /api/timeline/export`) writes `id, severity, technique, kind, timestamp`: it names nobody, so it has no hiding and no audit entry. Both exports stop at 5,000 rows and the reply says when it did.

## Changing every pseudonym

A pseudonym is computed from a value and the `pseudonym` key in the key ring. Nothing is stored under it, and there is no way to turn a pseudonym back into a value.

**Settings > System > Hidden identities > Change every pseudonym** (a person who holds `platform.write`, after "Confirm it's you") makes a new key and retires the old one at once. Every value gets a new pseudonym. This breaks "the same user again" across everything people have seen: a pseudonym someone wrote down, or an integration stored, no longer matches. Replicas may briefly show different pseudonyms while the change settles. The card shows when pseudonyms last changed; a restore that creates a new key ring also changes them, and the date follows.

The host command `python -m core.auth.key_ring rotate pseudonym` does the same, and both write `auth.key_rotated` to the audit trail with the purpose and version, never a value. See [Compromise recovery](compromise-recovery.md) for when to rotate.

## Rolling back

Rolling back to a release before hiding shows real values to every hidden-identity person. See [Upgrading](upgrading.md#hidden-identities-and-rolling-back).
