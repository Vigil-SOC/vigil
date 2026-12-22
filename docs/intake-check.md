# Intake check

Every hour, Vigil asks each covered alert source for the IDs of every alert it holds for a settled UTC hour, and checks that each one became a finding in Vigil. An alert that did not is collected again and recorded as **recovered**; one Vigil still cannot store is recorded as **missed**, by ID. Settings › Alert collection shows the result as an **Intake check** line under each source's last poll, and opening the line lists the checked hours with their IDs.

The check is read-only toward the source. It never moves the collection cursor, changes the source's settings, Integration Health or its poll errors, and it does not mark anything as seen.

## What is checked

- **Sources:** CrowdStrike Falcon endpoint alerts (`product:'epp'`), for the base integration and each instance, each on its own. A source is checked while it is collecting: its integration is configured and switched on, its switch on Alert collection is on, and Alert collection is on. A CrowdStrike source that is not collecting keeps its last result, or reads "not checked yet". Sources of other kinds show "Intake check: not checked for this source".
- **Hours:** whole UTC hours, by the alert's `created_timestamp`, half-open: an alert created at exactly 14:00:00 belongs to 14:00–15:00. An hour is first checked 15 minutes after it closes, then again on every hourly run until 24 hours after it closed.
- **Coverage start:** the first hour checked for a source. A source with no checked hours gets only the newest settled hour, so enabling a source backfills nothing. From then on, every hour from the oldest kept hour onward is checked.

## What counts as received

An alert is received when Vigil has a finding for it under that source (the source's `data_source` and the alert's full composite ID), or when the source's dedup set already marks it. An alert with the same ID under another instance does not count.

Received does not depend on triage: an alert folded into a case, held, dismissed or closed was still received.

An alert that was not received and is below the source's severity floor (**Only alerts at or above**) counts as **filtered**, not missed.

## Recovery

Each alert that was not received and is not filtered is fetched from the source and put through the same processor as a polled alert.

- One that is stored is **recovered**. The hour reads **Recovered** and keeps the IDs, and it keeps that state on later rechecks, so the record of the miss survives once the finding exists.
- One that is not stored, or whose details the source does not return, is **missed**. Vigil tries it again on every hourly run until 24 hours after its hour closed. After that the hour stays **Missed**.

Recovery creates the finding only. Nothing is replayed through the poller, and the cursor does not move.

## Each hour's state

| State | Meaning |
|---|---|
| Verified | Every alert the source listed was received or filtered. An hour with no alerts is verified once the source's list was read in full. |
| Recovered | Vigil found alerts missing and stored them. Counted as verified. |
| Missed | At least one alert is still not stored after Vigil tried. Its ID is listed. |
| Could not check | The source's list could not be read in full, or the details of the alerts Vigil had not received could not be read. No counts are kept. |

Each hour has the counts **listed** (alerts the source holds for the hour), **stored**, **filtered**, **recovered** and **missed**, the severity floor in force, and when it was checked. Up to 100 missed and 100 recovered IDs are kept per hour; the counts stay exact. A count that was not measured shows "—", never 0.

### Could not check

| Reason | On screen | Meaning |
|---|---|---|
| `auth_failed` | the source refused Vigil’s credentials | The source answered 401 or 403. Check the integration's credentials and read scopes. |
| `rate_limited` | the source rate-limited the check | The source answered 429. |
| `listing_incomplete` | the source’s alert list was incomplete | The distinct IDs read did not number exactly the total the source reported, so the list cannot prove completeness. |
| `upstream_error` | the source answered with an error | Any other failure. Only the reason is kept, never the error text. |

An hour that could not be checked is tried again on each run until 24 hours after it closed.

## The intake line

| Line | When |
|---|---|
| **Verified** through 13:00 UTC · checked 13:20 UTC | Every hour up to the last run's newest is verified or recovered. A recovered hour adds "1 recovered 12:00–13:00 UTC". |
| **1 missed** 13:00–14:00 UTC · verified through 13:00 UTC | The newest hour that is not verified is missed. |
| **Could not check** 13:00–14:00 UTC · verified through 13:00 UTC | The newest hour that is not verified could not be checked; the reason is beneath. |
| **Not verified** · checked 13:20 UTC | Verified through stops before the last run's newest hour, but the newest hour that is not verified was recovered: an older hour is missed, could not be checked, or has no check. Open the line to see which. |
| **Check overdue** · last checked 10:20 UTC | No check has run for more than 2 hours while the source's switch on Alert collection and Alert collection itself are on. The verified-through time beneath is as of that check, and a missed newest hour stays on the line. A source switched off there shows its last result with no overdue warning. |
| Intake check: not checked yet | The source is covered, but no hour has been checked. |
| Intake check: not checked for this source | The intake check does not cover the source. |

**Verified through** is the end of the unbroken run of verified or recovered hours from the oldest kept hour. It stops at the first missed hour, the first hour that could not be checked, or the first hour with no check. A later good hour does not move it past an earlier bad one.

The line reads only the intake check. A healthy poll never turns it green, and it does not change the **Last poll** badge.

Open the line to see the kept hours, newest first, with their counts and IDs.

## Finding a missed alert

A missed hour gives its UTC range and the composite IDs. In the Falcon console, open the endpoint alerts, filter to that created time range and look up those IDs. Keep the alert in the Falcon queue while it is missed: Vigil tries again every hour until 24 hours after the hour closed. Do not move the collection cursor or edit the database to bring it in.

## Retention

One row per source and hour is kept in `intake_checks` for 7 days. The hourly run takes an advisory lock, so replicas take turns, and checks sources side by side within a 15-minute budget; hours past the budget wait for the next run.

## What verified does not mean

- It covers the alerts the source listed for the hour under the source's scope (Falcon endpoint alerts). An alert the source never listed, or one deleted upstream before the check, is not seen.
- It is not endpoint coverage: a machine without a sensor raises no alert to check.
- It says the alert was received, not that it was triaged, investigated or closed.
- Hours before the coverage start, and hours older than 7 days, are not claimed.

## API

Both read routes need `integrations.read`.

- `GET /api/federation/sources`: each row's `intake_check` holds `checked_at`, `verified_through`, `overdue` and `latest_unverified` (the newest hour that is not verified, without its IDs). It is null for a source the check does not cover.
- `GET /api/federation/sources/{id}/intake-checks`: `{source_id, covered, checks}`, the kept hours newest first with `missed_ids` and `recovered_ids`.
