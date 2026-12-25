# Practice data

Vigil gets better at a site by learning from the site's own data. Practice data ships with Vigil so a person can try it, and teaches Vigil nothing. The console says so wherever practice data is offered and while it is stored:

> Practice data that ships with Vigil. Vigil does not learn from it. Vigil learns from your own alerts, uploads, cases and decisions.

## The rule, both ways

**Vigil learns from** everything the site supplies, however it arrives and however old it is: alerts from a connected source, files, captures and past tickets that people upload or import (historic data uploaded to prepare Vigil for the site included), and the decisions people make on real cases.

**Vigil does not learn from** practice data. Vigil still triages it, opens cases, investigates and proposes acts, so you can watch it work. Nothing a later run, score or report reads as experience of the site is left behind.

A case is practice when it holds at least one alert and every alert on it is practice. A case that also holds a real alert is real: the real alert is evidence about the site. The test is read live, so merging a real alert into a practice case makes it real.

The one definition lives in `core/ingestion/sample_alerts.py` (`PRACTICE_SOURCES`, `is_practice_source`, `practice_case_sql`); every place below uses it.

## What practice data is

- **Sample alerts.** "Watch Vigil work" on Home or in Settings → Data stores a few alerts from an example office or plant, marked `vigil-sample`. They are shown with a **Practice** chip on Triage rows, where an alert opens, on the Cases list and on the case page.
- **Demo mode.** "Look around" fills every screen with a generated set served from memory. A run a person starts in demo mode is practice. Its banner says the data is demo data and that Vigil does not learn from it.
- **The self-test probe.** The daemon's own test finding, marked `probe`.

## Every place Vigil learns, and how practice stays out

- **Memory and recall.** A practice case or a practice run writes no sighting, verdict, gap, coverage row or entity link. Its investigation is only marked as processed, so it is not offered again (`core/memory/distil.py`, `core/memory/case_distil.py`).
- **Notes and holds.** A decision on an act for a practice case writes no note on the target and holds nothing on a real machine or account (`core/response/reversals.py`).
- **Step confidence.** Past results on practice alerts are not counted (`core/response/step_confidence.py`).
- **The agreement tally and autonomy.** Closes of practice cases do not move the agreement record that decides how much Vigil does without asking (`core/reporting/analytics_service.py`, `core/reporting/production_agreement.py`).
- **Supervisory feedback.** Practice runs give no feedback, follow-up or failure counts (`core/supervisory/`).
- **Detection gaps.** A practice alert is not a rule alerting on the site, so it never fills or suggests a gap, a tuning or an exception (`core/detections/gaps.py`, `core/detections/inventory/`).
- **Learning episodes.** Practice is not in the learning episodes list or its export (`core/memory/learning_episodes.py`).
- **Reports.** The production and proof reports leave practice out (`core/reporting/`).

## Acts on practice data are shown, not carried out

An act Vigil proposes on a practice case can be approved or rejected like any other. It is recorded, never run: no outside tool is called, the console says "not carried out: practice data", and the decision teaches nothing. A sample alert can use a name the site also uses, so practice never causes an act at the site.

## What the clear removes

**Clear the example** (Settings → Data, or the banner) needs access to delete cases, and is audited. In one transaction it removes:

- every `vigil-sample` alert, and each case that holds only them. A case that also holds any other alert keeps it and loses only the sample link: a real alert, and also a probe finding, so a case of sample alerts and a probe shows **Practice** but outlives the clear. A restricted case you cannot read is kept whole and counted as kept;
- what practice left in memory, including rows a version before this rule wrote: the sightings, verdicts, gaps, coverage rows and distil markers of the cleared cases and of hunts run on them or in demo mode, any verdict whose every source is practice, and approval rows whose every case is cleared.

Then, as a separate step, it clears the example site when it is the one applied.

Settings shows how many memory rows a clear would remove before you clear, and the clear reports how many went. The card offers the clear while any are left, even with no sample alert stored.

What it cannot trace: hunt rows and reversal notes from before this rule whose case was already cleared by an earlier clear. Nothing links them back to a practice case any more, so they are left. A cleared hunt keeps a zeroed marker so it is not derived again as real.

A live investigation on a sample case stops the clear until it is killed or finishes. The clear does not touch probe findings.

## What still counts practice work

Spend, budgets and model-call metrics count practice runs like any other: the model calls were made and paid for.
