# Hidden identities

A person whose role does not hold `entities.clear` (the Junior Analyst and Case Contributor presets, or any role you build without it) sees pseudonyms in place of real identities. This page says what that does, what it does not do, and how to change every pseudonym. The seats and routes are described in the epic behind them, #6988.

## What is hidden, and what stays clear

Hidden in every reply the console and the REST API send to such a person:

- user names, account names (including `DOMAIN\user`), host names, email addresses (the local part) and internal IP addresses, shown as pseudonyms such as `USER-3FJ8P2LA`, `HOST-91C2VW0E` and `IP-7KQ2M9XD`;
- an identity enrichment's display, first and last names, login, user principal name, manager and job title;
- the raw source event of a finding, which is replaced whole.

Kept clear: everything else, including severities, states, timestamps, rule and technique names, public IP addresses, domains, URLs, file hashes and the text people write that names none of the values above. The same value gets the same pseudonym everywhere (a user's linked identities share one), so a person can still see that "the same user" appears in two findings.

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

## Changing every pseudonym

A pseudonym is computed from a value and the `pseudonym` key in the key ring. Nothing is stored under it, and there is no way to turn a pseudonym back into a value.

**Settings > System > Hidden identities > Change every pseudonym** (a person who holds `platform.write`, after "Confirm it's you") makes a new key and retires the old one at once. Every value gets a new pseudonym. This breaks "the same user again" across everything people have seen: a pseudonym someone wrote down, or an integration stored, no longer matches. Replicas may briefly show different pseudonyms while the change settles. The card shows when pseudonyms last changed; a restore that creates a new key ring also changes them, and the date follows.

The host command `python -m core.auth.key_ring rotate pseudonym` does the same, and both write `auth.key_rotated` to the audit trail with the purpose and version, never a value. See [Compromise recovery](compromise-recovery.md) for when to rotate.

## Rolling back

Rolling back to a release before hiding shows real values to every hidden-identity person. See [Upgrading](upgrading.md#hidden-identities-and-rolling-back).
