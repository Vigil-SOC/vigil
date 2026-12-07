"""
Claude API Tool Schemas
Defines all tools available to Claude via function calling
"""

# The recall tool's signature is declared with the rest of the recall contract
# (#729) rather than transcribed here: a schema that drifts from the handler's
# arguments fails as "no history", which reads as an entity nobody has looked at.
from core.cases.case_status import CASE_STATUSES
from core.memory.recall_contract import RECALL_PARAMETERS, RECALL_TOOL
from core.skills.skill_library import READ_SKILL_TOOL

# Customer-specific exceptions per copy (#3794): kept apart from the rule body.
# The same citation instruction as detection_rule_exception and the lint strings.
_CITE = (
    "Cite finding_ids of this copy's judged-false alerts when it has any "
    "(one that matches is enough, and every cited id must be this copy's, "
    "judged false, and matched by the exception); when it has none the "
    "exception can still be added; a handed-off copy and a Sigma exception "
    "are not checked; a person can add one either way."
)
_EXCEPTION_ITEMS = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "match": {
                "type": "object",
                "description": "{field: value} in this copy's own field names; every pair must equal. A CIDR value matches an address inside it.",
            },
            "note": {"type": "string", "description": "Why it is expected. Required."},
            "finding_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Finding ids of this copy's judged-false alerts that this exception matches.",
            },
        },
        "required": ["match", "note"],
    },
}
_EXCEPTIONS_SCHEMA = {
    "type": "object",
    "description": "Customer-specific exceptions per copy, stored apart from the rule body instead of a `not filter_*` naming a host, address or account (lint refuses those). Keys are the copies being saved. Vigil's runner drops hits an exception matches; the replay counts a ruled-out event a sigma exception matches as excluded (a proven event one matches refuses the save). Adds no rule version; an exception already on the copy with the same match is kept as is. "
    + _CITE,
    "properties": {
        "splunk": _EXCEPTION_ITEMS,
        "elastic": _EXCEPTION_ITEMS,
        "sigma": _EXCEPTION_ITEMS,
    },
}

# Security-Detections Tools (Core functionality)
SECURITY_DETECTION_TOOLS = [
    {
        "name": "analyze_coverage",
        "description": "Analyze detection coverage for MITRE ATT&CK techniques, or report per-technique layer verdicts for a sanctioned run. Pass techniques for catalog counts (Sigma / Splunk / Elastic / KQL), with by_tool: active rules per tool ('repo' and 'overlay' with lint_failing: their rules keyed to one environment, which count as no coverage anywhere, and held: new repo rules or versions the import check holds from coverage until their data is found in a SIEM Vigil reads or a person approves them; or a SIEM: 'elastic' for Kibana, 'splunk' for Splunk saved searches, 'wazuh') and, for a SIEM, its Runs, Sees, Quiet, Accurate, Noisy, Silent and Caught pass / fail / unknown / unchecked counts (Sees: is the data the rule reads arriving; Quiet: does the rule stay under its SIEM's alerts-per-day threshold; Accurate: are at least 10% of its 20+ judged alerts real; Noisy: did today's alerts jump far above the rule's own daily mean; Silent: did a rule that fired regularly stop firing; Caught: did this version alert on a real attack step from a compose run (scored within the hour of the run, the step's hostname recorded) or a proven incident in 30 days, on a technique it declares; fail when a later emulated step of the same technique on the same host, whose runner exited 0, missed, and pass again on a later catch; its unchecked count is the untested rules), and never_firing: its rules with no alert in 30 days; repo_deployed: per SIEM, the repo rules' linked copies counted by state (pass / fail / unknown / unchecked / disabled) and the repo rules with no copy there ('not deployed'); detections: the first five rules, each with its checks and stage (an overlay rule's current rollout stage: shadow, live or off; null for any other rule); loglm: LogLM findings stored in the last 30 days predicted on the technique ({days, count, newest: up to five finding ids, newest first, leaving out any on a Case you can't read}); earlier_hunts: up to ten concluded hunts that tested the technique, newest first ({origin_run_id, concluded_at, outcomes: [{hypothesis, outcome}]}), leaving out runs you can't read. Kibana, Wazuh and Splunk rules get Sees (a Wazuh rule's data source is its decoder, read from the Wazuh indexer behind elastic-siem; a Splunk saved search's is its index/sourcetype or data model). Kibana, Wazuh and Splunk rules get Quiet (a Wazuh rule's alerts counted on wazuh-alerts-* on the Wazuh indexer behind elastic-siem; a Splunk saved search's are its notables under Enterprise Security, else its triggered alerts, else its scheduled runs that fired an action other than Splunk's data-output ones (summary index, lookup, telemetry), so an untracked alert counts too); Kibana, Wazuh and Splunk rules also get Accurate and Caught (a Splunk notable is traced to its saved search by search_name and the app and owner in its orig_sid). Kibana, Wazuh and Splunk rules get Noisy, Silent and never_firing (a Wazuh rule below level 3 with no alerts, or a Splunk scheduled report (not tracked, not a correlation search, no action but data-output ones such as outputtelemetry or summary_index), cannot alert, so it passes both and is not counted as never-firing; a Wazuh rule below level 3 that has alerts is judged on them). Pass run_id or an action-trace steps list for the run report: reconstruct on read, group by technique_id, verdicts rule | loglm | both | missed | unknown. Each step reads rule (caught; its rules names each version a cited rule-origin Finding resolves to: rule_id, version, name), loglm (flagged by LogLM only, which never counts as caught), missed, or unknown with its reason: a step no rule caught is unknown, never missed, when its runner reported an error or a null or non-zero exit, or when it ended under 30 minutes ago (alerts may still be arriving). A technique whose steps are all unknown reads unknown. Do not mix the two. Pass by_layer (with scope, or techniques) for the map by detection layer instead: rows are layers (each SIEM with rules, each alert source that labels techniques, loglm when LogLM findings are in the window) and a combined row; each technique's cell per layer is validated, partial, present (not validated), no_detection or not_checked (with its reason), with marks tested_missed, not_observable, shadow and tactic_level (some credited step rests only on a cited alert or LogLM finding naming one of the technique's tactics, not the technique) and its evidence (declaring rules and their checks, each rule's caught, caught_at and stale: a pass older than caught_max_days, judged against the age in force when read, kept records too; the newest emulation run: hosts and steps caught of steps run). Evidence is the compose emulation runs finished in the last 30 days plus your own run as it stands though unfinished (in_progress; a step that ended under 30 minutes ago reads unknown). Each technique row's unknown gives the steps scored unknown in the newest run that tried it, each with its host and reason; an unknown step counts toward nothing and is not a miss. emulation.set_aside gives, per run, what its emulators reported that was never scored and why, and handles still unfinished. emulation.paths gives each run's path, whatever the scope: steps in order of start with the layers crediting each (unknown steps in place), depth (scored steps before the first credited one), first_layers, seconds_to_first (first step's start to the earliest crediting finding) and the uncredited steps; seen false when no layer credited any. Measures: validated per layer and combined; lift, per layer, the techniques the combined row validates that it would not with that layer left out, and validated_only_by naming them; validated_on_tactic_labels (per row, the validated techniques marked tactic_level); loglm_lift (equals lift's loglm) and loglm_lift_on_tactic_labels (how many of those rest on tactic labels alone); validated by one layer; present never validated; not observable. Each layer row carries judged_real (its findings in the window, judged, real, not_real; unknown under 20 judged); unlabelled lists sources with findings and no labels. A run on a Case you can't read counts, its id withheld. The rules of credit are in the answer's source. Kept results are Day 1 records (ids from the Day 1 Report); compare_to, record_id and history each imply by_layer. record_id reads that record's kept map (scope all plus the techniques emulated in its window; narrow with techniques) instead of the live one. compare_to, an older record id, adds comparison: each cell against the newer side (the live map, or record_id), moves named improved, regressed, newly_scored (the older side lacked it or could not check it) or no_longer_scored, with counts and unchanged / not_compared. history adds each technique's state per layer in the 10 newest records with a by-layer map, lists lined up with records (newest first, each with record_id and recorded_at; null where a record lacks the cell). Nothing about a comparison is stored. The by-layer evidence also holds each red team engagement that ended in the window, read from its stored verdicts and named by engagement_id (never a run id); its paths are one per campaign, and a step with no technique counts toward depth but credits nothing (cited, not credited: no technique). Pass engagement_id for one engagement's result instead: the engagement, its steps counted by verdict with a page of them, unknown_by_reason, what was set aside and why, what each layer raised in its window, by_layer (the map over that engagement's techniques alone) and paths (one per campaign: depth, first_layers, seconds_to_first, uncredited); with compare_to another engagement id it adds comparison: the cells against that engagement's, scopes_equal with a line saying whether the scope selectors match, and both engagements' path figures side by side.",
        "input_schema": {
            "type": "object",
            "properties": {
                "techniques": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of MITRE technique IDs (e.g., ['T1059.001', 'T1071.001']). Catalog path, or with by_layer exactly those techniques; omit when reporting a run.",
                },
                "run_id": {
                    "type": "string",
                    "description": "Agent run id. Asks the agent layer for journaled execute traces, then reconstructs. Report path, not catalog counts.",
                },
                "steps": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Action-trace steps (same shape as reconstruct_run). Report path without a ledger.",
                },
                "by_layer": {
                    "type": "boolean",
                    "description": "The map by detection layer, not catalog counts or a run report. Takes scope or techniques; your own run is read in without passing it.",
                },
                "scope": {
                    "type": "string",
                    "enum": ["all", "emulated", "intel"],
                    "description": "By-layer path: all (the map's techniques), emulated (those emulated in the window) or intel (those the connected threat intelligence names). Implies by_layer; techniques, when given, wins.",
                },
                "compare_to": {
                    "type": "string",
                    "description": "By-layer path: an older Day 1 record id to compare the map against, cell by cell. With engagement_id: another engagement's id to compare against.",
                },
                "record_id": {
                    "type": "string",
                    "description": "By-layer path: a Day 1 record id whose kept map is the newer side instead of the live read. Use techniques to narrow it, not scope.",
                },
                "history": {
                    "type": "boolean",
                    "description": "By-layer path: add each technique's state per layer in the 10 newest kept Day 1 records.",
                },
                "engagement_id": {
                    "type": "string",
                    "description": "A red team engagement's id: its result (by-layer map over its own techniques, paths per campaign, what was set aside or not scored). With compare_to, compare_to names another engagement to read it against.",
                },
            },
        },
    },
    {
        "name": "search_detections",
        "description": "Search the detection rules of every configured repo (Sigma, Splunk, Elastic, KQL), Vigil's own overlay of drafted rules, and the rules Kibana's detection engine, Splunk's scheduled and correlation saved searches and the Wazuh manager run, using keywords. Each hit carries its tool ('overlay', 'repo', 'elastic', 'splunk' or 'wazuh'), its status ('active', or 'disabled' for a Kibana rule or Splunk saved search switched off or a Wazuh rule excluded in ossec.conf) and checks.runs: whether the SIEM runs it ({result: pass|fail|unknown, reason, checked_at}; reason holds the SIEM's own error), and checks.sees: whether the data it reads is arriving ({result, reason, data_source, checked_at}; for Kibana, fail names the index with no events in 7d or the required fields missing from its mapping, unknown for ES|QL, ML or an unreadable source; for Wazuh, data_source is the rule's decoder ('wazuh decoder sshd'), fail means the Wazuh archive is on and no event was decoded as it in 7d, unknown when only alerts are kept and none came from it or when the indexer is not read; for Splunk, data_source is 'index=X sourcetype=Y' or 'datamodel DM.Dataset' read from the search's first clause after macro expansion, fail means no events there in 7d, unknown for a lookup, | rest, subsearch, eventtype, real-time search, undefined macro or a data model not accelerated), and checks.quiet: whether its alert volume stays under the SIEM's quiet_max_alerts_per_day ({result, reason, count, days, checked_at}; count is its alerts over the last days, from its version's first sight and at most 30; fail when count / days is over the threshold, e.g. 'fail: 4,210 alerts in 30 d (140/day), over 50/day'; unknown 'version too new' under 24 h, 'not counted this sync', or the search error), checks.accurate: the share of the alerts of this version judged real ({result, reason, real, judged, analyst, agent, expected, too_broad, data, other, not_given, false_person, false_agent, case_close, checked_at}; each alert's latest analyst verdict wins over the agent's, from noise marks and closed Cases; fewer than 20 judged is unknown, under 10% real is fail; reason e.g. 'fail: 3 of 42 real (analyst 9, agent 33)'; expected, too_broad, data, other and not_given count only the judged-false alerts and add up to judged minus real; false_person and false_agent split those by who gave them; case_close is how many a case close won), checks.noisy ({result, reason, checked_at}; fail when today's alerts (UTC day so far) reach noisy_min_alerts and noisy_multiple times the rule's daily mean over the 29 days before) and checks.silent ({result, reason, days_fired, checked_at}; fail when the rule had no alert in the last silent_days after firing on at least silent_min_active_days of the days before in 30; a rule that rarely fires is never silent; days_fired 0 means it never fired in 30 days); noisy and silent are unknown when the rule has been in the inventory under 7 d, was not counted, or the search failed; and checks.caught: whether this version alerted on a real attack step ({result: pass, reason, checked_at}; a cited Kibana, Wazuh or Splunk alert of this version correlated with a finished compose run's step or a proven hunt or Case Verdict in the last 30 days, on a technique the rule declares, compared at parent level; reason e.g. 'pass: caught in Case 412 (proven, analyst), T1059.001, 2026-10-30'). A pass from a compose run also carries technique, hostname, run_id and at, and its reason reads e.g. 'pass: caught in emulation <run id> (compose run on <host>), T1059.001, 2026-11-24'; an emulation's pass is scored within the hour of the run. Caught fails only when a later emulated step of the same technique (parent level) on the same host, whose runner exited 0, missed ('fail: missed in emulation <run id> (...)'): the change row keeps the earlier pass, so it opens a flag, and a later catch passes again. No checks.caught means untested, not failed. Each hit also carries caught_at (checks.caught's at) and stale: true when that result is a pass older than the rollout limits' caught_max_days (Settings → Limits & autonomy), so it no longer counts as fresh proof; stale is shown beside the pass, not a filter or a failed check. Filter tool='elastic', 'splunk' or 'wazuh' with runs='fail' to answer which of that SIEM's rules don't run and why, sees='fail' for which are starved of data, accurate='fail' for which mostly fire on nothing, caught='untested' for which no attack run or proven incident has shown alerting, or quiet='fail' for which would flood analysts (a Splunk search's alerts are its notables under Enterprise Security, else its triggered alerts, else its scheduled runs that fired an action other than Splunk's data-output ones). A loaded Wazuh rule's Runs is pass ('loaded by the manager'); Kibana, Wazuh and Splunk rules get Noisy and Silent (a Wazuh rule below level 3 with no alerts passes both, as it cannot alert, and one with alerts is judged on them; a Splunk scheduled report (not tracked, not a correlation search, no action but data-output ones such as outputtelemetry or summary_index) reads both pass, 'a scheduled report; it does not alert'). A Kibana or Splunk copy linked to a repo rule also carries checks.drift ({result, reason, checked_at}): fail when the copy was disabled, removed or edited in the SIEM while its repo rule stayed the same (the reason names the versions and when each was first seen), pass when it matches, the repo is ahead, or the repo rule is not active. A repo or overlay hit carries deployed: per SIEM, the copies linked to it (each with its state: pass / fail / unknown / unchecked / disabled, its runs, its quiet check or null, its accurate and its caught) or 'not deployed'. A SIEM hit carries origin: its link to a repo or overlay rule (origin_rule_id, kind same_id | known_name | agent | declined, by, reason, at) or null. An overlay hit also carries stage (its current rollout stage: shadow, live or off; null for a Sigma copy) and stages (every stage row, oldest first: version, stage, proof, actor, reason, at). Each hit has flagged: true when its latest Runs, Sees, Quiet, Accurate, Noisy, Silent, drift or Caught change went pass -> fail (it broke or drifted and has not recovered); filter flagged=true for those. When exactly one rule matches, its hit carries recent_changes: its last 10 recorded check changes (check runs|sees|quiet|accurate|noisy|silent|caught|drift|status, old -> new, changed_at, version, reason), newest first. Pass rule_id to return that one rule plus judged_false, a page of its judged-false determinations (offset, limit at most 25, total, returned, has_more, next_offset). Each entry is finding_id, text (a noise mark's noise_reason, or a false-positive close's false_positive_reason when set, otherwise closure_notes), person (true when a person gave it) and cause (expected, too_broad, data, other, or null). Without rule_id the result stays a list and that page is not built. A new repo or local rule, or a new version of one, carries checks.import ({result, reason, checked_at}): pending until the daemon's next sync judges it, passed (a SIEM Vigil reads holds every field a Sigma rule reads, an Elastic rule's index and required fields are mapped, or Vigil reads that Splunk or Wazuh), flagged (absent_fields names, per SIEM, the fields it lacks; a KQL rule, a Sigma correlation, an Elastic machine learning rule or a rule failing lint is flagged too), failed (a SIEM read errored; judged again next sync), approved (by, at, reason: a person said it counts) or unchecked (the check is switched off). Its hit says held: true while it is pending, flagged or failed: listed, but no coverage anywhere. Filter held=true for those; a person approves one through /mcp approve_detection_rule.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query - keywords or phrases (e.g., 'powershell base64', 'lateral movement', 'mimikatz'). Empty matches every rule the filters keep.",
                },
                "source_type": {
                    "type": "string",
                    "enum": ["sigma", "splunk", "elastic", "kql", "wazuh"],
                    "description": "Optional: Filter by detection format. 'elastic' covers repo tomls and Kibana rules alike; 'splunk' covers repo ESCU rules and Splunk saved searches. Omit to search all formats.",
                },
                "tool": {
                    "type": "string",
                    "enum": ["overlay", "repo", "elastic", "splunk", "wazuh"],
                    "description": "Optional: Filter by where the rule was read: Vigil's overlay, a configured repo, Kibana's detection engine, Splunk's saved searches, or the Wazuh manager.",
                },
                "runs": {
                    "type": "string",
                    "enum": ["pass", "fail", "unknown"],
                    "description": "Optional: Keep rules whose latest version has this Runs result. Only SIEM rules have one.",
                },
                "stage": {
                    "type": "string",
                    "enum": ["shadow", "live", "off"],
                    "description": "Optional: Keep rules whose current rollout stage is this. Only overlay rules have one.",
                },
                "sees": {
                    "type": "string",
                    "enum": ["pass", "fail", "unknown"],
                    "description": "Optional: Keep rules whose latest version has this Sees result. Only SIEM rules have one.",
                },
                "quiet": {
                    "type": "string",
                    "enum": ["pass", "fail", "unknown"],
                    "description": "Optional: Keep rules whose latest version has this Quiet result; fail is a rule averaging more alerts per day than its SIEM's threshold. Kibana, Wazuh and Splunk rules have one.",
                },
                "accurate": {
                    "type": "string",
                    "enum": ["pass", "fail", "unknown"],
                    "description": "Optional: Keep rules whose latest version has this Accurate result. Kibana, Wazuh and Splunk rules have one.",
                },
                "caught": {
                    "type": "string",
                    "enum": ["pass", "fail", "untested"],
                    "description": "Optional: 'pass' keeps rules whose latest version alerted on a real attack step (a compose run or proven incident); 'fail' keeps those a later emulation of the technique they caught, on the same host, missed; 'untested' keeps those with no Caught result. Kibana, Wazuh and Splunk rules get one.",
                },
                "flagged": {
                    "type": "boolean",
                    "description": "Optional: true keeps rules whose Runs, Sees, Quiet, Accurate or drift went pass -> fail and have not recovered; false keeps the rest.",
                },
                "held": {
                    "type": "boolean",
                    "description": "Optional: true keeps repo rules the import check holds from coverage (checks.import pending, flagged or failed); false keeps the rest.",
                },
                "rule_id": {
                    "type": "integer",
                    "description": "Optional: return this one rule and a page of its judged-false determinations, instead of a list. A hit's rule_id.",
                },
                "offset": {
                    "type": "integer",
                    "description": "Optional: where the judged-false page starts, with rule_id. Ignored on a list.",
                    "default": 0,
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of rules to return (default: 20). With rule_id, the judged-false page size, at most 25.",
                    "default": 20,
                },
            },
            "required": [],
        },
    },
    {
        "name": "link_detection_rule",
        "description": "Record which repo rule a SIEM rule (a copy in Kibana or Splunk) came from. The inventory sync links a copy by itself only when certain: same_id (a Kibana rule with a repo Elastic rule's rule_id) or known_name (a Splunk search named 'ESCU - <name> - Rule' and the one repo Splunk rule named <name>); use this for the rest, after finding the candidates with search_detections. action 'link' sets the copy's origin; 'decline' records that the copy is not from that repo rule, so the sync never links it; 'unlink' clears a link or decline, handing the copy back to the sync. Every call is written to the audit log with you as the actor and your reason. Rule ids are search_detections' rule_id.",
        "input_schema": {
            "type": "object",
            "properties": {
                "copy_rule_id": {
                    "type": "integer",
                    "description": "rule_id of the SIEM rule (a hit whose tool is 'elastic').",
                },
                "action": {
                    "type": "string",
                    "enum": ["link", "unlink", "decline"],
                },
                "origin_rule_id": {
                    "type": "integer",
                    "description": "rule_id of the repo rule (tool 'repo' or 'overlay'). Required to link or decline; optional to unlink.",
                },
                "reason": {
                    "type": "string",
                    "description": "Why. Required, and written to the audit log.",
                },
            },
            "required": ["copy_rule_id", "action", "reason"],
        },
    },
    {
        "name": "identify_gaps",
        "description": "Compare the ATT&CK techniques seen on stored alerts with the detection rules actually loaded, and list techniques no rule declares. covered_on_paper_only lists techniques whose SIEM rules (Kibana, Splunk and Wazuh) each fail Runs or Sees (each technique row has siem_runs and siem_sees). blind_spots lists each data source (Kibana index patterns, a Wazuh decoder, or a Splunk 'index=X sourcetype=Y' / 'datamodel DM.Dataset') with no events in 7d or missing fields, and the active SIEM rules it starves, each with its reason. Reads stored data only and writes nothing. Read answer and unknown first: alerts that name a tactic and no technique cannot prove a gap, and answer is unknown when the data cannot say. Kibana, Wazuh and Splunk rules get a Sees check. runs_rules_missed lists proven hunts and closed Cases (Verdicts from the last since_days) whose hosts, IPs and users drew no rule alert in their window (LogLM-only counts as missed), grouped by technique. Each group has its runs, how many a person confirmed, the active rules declaring the technique, and ruled_out: disproven / false_positive runs on it that a draft rule must not catch. It also lists emulations: a compose run whose emulated step on the technique no rule caught (its runner exited 0; LogLM-only counts as missed) is a run with investigation_kind 'emulation' and its run id, and counts as confirmed, since the step is known to have run. Only groups with 2+ runs or 1+ confirmed are listed; the rest are counted. A run with no host, IP or user, or whose Findings read was cut off, is in its unknown, never missed, as is an emulated technique whose steps are all unknown (runner error, a null or non-zero exit, or ended under 30 minutes ago), with the reason. rule_health lists the open flags: SIEM rules (and Vigil's Elastic and Splunk overlay copies, whose Runs is Vigil's own run of the query and whose Sees covers a copy at stage shadow or live that no SIEM copy has taken over) whose latest Runs, Sees, Quiet, Accurate, Noisy, Silent, drift or Caught change went pass -> fail (a check that never passed is no flag; Quiet fails when the rule goes over its alerts-per-day threshold; Accurate when under 10% of its 20+ judged alerts are real; Noisy (Kibana, Wazuh and Splunk rules) when today's alerts jump far above its own daily mean; Silent (likewise) when a rule that fired regularly has had no alert for a week; drift fails when a linked Kibana or Splunk copy was disabled, removed or edited in the SIEM while its repo rule stayed the same, and stays flagged on a removed copy; Caught fails when a later emulation of the technique a version caught, on the same host, missed), each with rule_id, name, tool, status, check, old, new, since, version and reason; a flag clears when that check passes again. opened and cleared count flags opened and cleared in the last 7 days. rule_health is not scoped by context.",
        "input_schema": {
            "type": "object",
            "properties": {
                "context": {
                    "type": "string",
                    "description": "A case id, an ATT&CK label to match on stored alerts (e.g. 'T1021', 'lateral movement'), or empty for every stored alert. A threat name such as 'APT29' is not mapped to techniques: pass the techniques it uses as techniques. For runs_rules_missed a case id gives that Case's run and a label its technique.",
                },
                "since_days": {
                    "type": "integer",
                    "description": "How many days of hunt and Case Verdicts and emulation runs runs_rules_missed reads (default: 30).",
                    "default": 30,
                },
                "techniques": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "ATT&CK or MITRE ATLAS technique ids (T1059, AML.T0051) from any source, e.g. the attack patterns (x_mitre_id) a threat intel intrusion set uses or a report names. Each is listed in techniques_checked.rows with its bucket: proven (an active SIEM rule passes both Runs and Sees on the same rule), siem_unproven (SIEM rules exist, none passes both), repo_only (only repo or overlay rules declare it) or none. related_rules counts rules on its parent or subtechniques; they never make it proven. techniques_checked.gaps lists every active technique that is not proven. A well-formed id that is not an active technique in the pinned ATT&CK or ATLAS release (made up, revoked or deprecated) is in techniques_checked.unknown with a reason (a revoked id names its replacement); it is never a gap and is not counted in by_bucket or answer. Ids that are not technique ids are in rejected and the report's unknown.",
                },
            },
            "required": [],
        },
    },
    {
        "name": "emulate_next",
        "description": "List the ATT&CK techniques on the coverage map in the order to emulate next: no_rule (no active rule declares it), then unproven (an active rule declares it, no SIEM copy passes Runs and Sees), then proven techniques no rule has caught, then caught techniques whose every caught rule's pass is older than caught_max_days (the rollout limit, in the answer), then the rest; most stored alerts first within each. Each row has technique, name, tactic, state, rules (active rules declaring it, counted once across copies), caught (active rules whose latest version alerted on a real attack step), caught_stale (true when every caught rule's pass is past caught_max_days; still caught, not a state) and caught_at (the newest pass). summary counts each state, the techniques with any caught rule and those caught_stale. It makes no claim about which tests the Atomic Red Team runner holds: check that before planning an emulation. Reads stored data only and writes nothing.",
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "get_coverage_stats",
        "description": "Get overall detection coverage statistics including total detections, techniques covered, and breakdown by source format. Use this for high-level coverage overview.",
        "input_schema": {
            "type": "object",
            "properties": {
                "source_type": {
                    "type": "string",
                    "enum": ["sigma", "splunk", "elastic", "kql", "wazuh"],
                    "description": "Optional: Get stats for specific source format only",
                }
            },
        },
    },
    {
        "name": "detection_metrics",
        "description": "Report the rollout's success metrics from what Vigil already stores; nothing is searched. gap_to_shadow: per technique an analyst-proven hunt or Case no rule alerted on (last 90 days), hours until the first overlay rule declaring it (parent level), whose Sigma form passed replay against proven events, entered shadow (target under 24 h; time waiting for a person is included). shadow_to_live: per overlay copy and version, hours from its first shadow row to its first live row, who promoted it (system is Vigil on the exit criteria) and why, plus the copies still in shadow. live_health: rules running in a SIEM or as a live overlay copy Vigil runs, counted once across their copies; passing when every copy passes Runs and Sees (target 90%), per tool, and the Blind spots (data sources an active rule fails Sees on). first_week: rules found silent, with no data or never firing in the 7 days after Vigil first read a SIEM rule, and the day each kind was first found (Silent waits until a rule is 7 days old). search_budget: each SIEM integration's searches in the last hour against max_searches_per_hour, and throttle errors Vigil's own searches met in 30 days (target zero). Each section carries source (where its numbers come from) and unknown (what the stored data cannot say).",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_detection_count",
        "description": "Get count of detection rules, optionally filtered by source format.",
        "input_schema": {
            "type": "object",
            "properties": {
                "source_type": {
                    "type": "string",
                    "enum": ["sigma", "splunk", "elastic", "kql", "wazuh"],
                    "description": "Optional: Count for specific source format",
                }
            },
        },
    },
    {
        "name": "lint_detections",
        "description": "Lint Sigma detection rules for match keys tied to a specific IP, hostname, user, or subnet. Returns rewrite guidance to make the rule behavioural. Pass rule_yaml for one rule. Sync lints every imported repo and local rule the same way (checks.lint on the rule) without blocking it; one failing lint is not counted as coverage. For a rule already in a source, read checks.lint from search_detections instead.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_yaml": {
                    "type": "string",
                    "description": "Sigma rule YAML to lint.",
                },
            },
            "required": ["rule_yaml"],
        },
    },
    {
        "name": "check_detection_candidate",
        "description": "Lint a candidate Sigma rule and replay its single-event detection against events the caller already has: named selections, conditions with and/or/not, brackets, 1 of/all of, null and keyword selections, the modifiers contains, startswith, endswith, all and re, case-insensitive with * and ? wildcards. Aggregations (| count()), correlation rules and unknown modifiers return replay.evaluated false with the reason. Pass ruled_out_events too: the draft must stay quiet on them. Returns lint, replay, and candidate; candidate is set only when lint passed, a proven event matched and no ruled-out event matched. Does not query Findings or a SIEM and does not write a rule.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_yaml": {
                    "type": "string",
                    "description": "Sigma rule YAML to lint and replay.",
                },
                "events": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Proven events for the missed step, fetched from the SIEM for its window. Field names are matched to event keys as written.",
                },
                "ruled_out_events": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Events from runs whose explanation was ruled out. The candidate fails if the rule matches any of them.",
                },
                "technique_id": {
                    "type": "string",
                    "description": "Technique id of the missed step this candidate answers.",
                },
                "hostname": {
                    "type": "string",
                    "description": "Hostname of the missed step.",
                },
                "started_at": {
                    "type": "string",
                    "description": "Window start of the missed step.",
                },
                "ended_at": {
                    "type": "string",
                    "description": "Window end of the missed step.",
                },
            },
            "required": [
                "rule_yaml",
                "events",
                "technique_id",
                "hostname",
                "started_at",
                "ended_at",
            ],
        },
    },
    {
        "name": "save_detection_rule",
        "description": "Save one drafted or changed detection rule into Vigil's overlay (a local rule source Vigil owns), then sync it into the rule inventory. Pass a Splunk copy (ESCU-style YAML with search), an Elastic copy (detection-rules TOML with a [rule] table), a Wazuh copy (one <rule> in Wazuh XML), or any of them together, plus an optional Sigma form. Each copy is written as its own file. Mark the technique on every copy so it reads back: an ATT&CK id as mitre_attack_id (Splunk), [[rule.threat]] technique id (Elastic) and attack.tNNNN (Sigma); an ATLAS id such as AML.T0051 as mitre_attack_id: [AML.T0051] (Splunk), a [[rule.threat]] technique id = \"AML.T0051\" or the tag \"Mitre Atlas: AML.T0051\" (Elastic), and atlas.aml.t0051 with no attack. tag (Sigma). A copy that does not parse, or that fails lint, refuses the whole save and writes nothing: the Sigma form and each Splunk search and Elastic query are linted for a literal IP, CIDR, environment host (.corp, .local, .internal, .lan), single host named on a host field (host=dc01, host.name == \"WS-FIN-07\") or named person account, even under not (a whole private range such as 10.0.0.0/8 is not one environment and passes). One bare host only left out (host.name != \"WS-FIN-07\", NOT host=dc01, a Sigma not-filter on a host field) passes with a warning: move it to an exception. Pass proven_events (and ruled_out_events) to have the Sigma form replayed on them first: the save is refused, with the replay in the error, unless the Sigma form is given, can be replayed, matches a proven event and matches no ruled-out event. The result is stored as checks.replay on the Sigma copy's version (result not_run when no events are passed). Events you pass prove nothing to the rollout: to prove the rule, pass proven_event_ids, the attack events' ids exactly as your SIEM search returned them. Vigil reads those events from the SIEM itself and refuses the save unless the Sigma form matches one of them (what else it matches in the window that no Case claims, less what a sigma exception matches, is recorded with samples, not refused: shadow's hit ceiling judges noise), and unless each Splunk and Elastic copy, run in its SIEM as shadow runs it, returns one of them. Each copy's result is its checks.replay (source siem). A Splunk or Elastic copy goes live from shadow only once it passed this (or, as a live version, alerted on a proven attack); without it, it stays in shadow until it is saved again with proven_event_ids. A Wazuh copy's values (<field>, <match>, <regex>, <srcip>, <hostname>, <user>...) are linted the same way, its techniques are read from <mitre>, and its id must be in Wazuh's custom range 100000-120000 and not one the Wazuh manager already loaded (omit it and the lowest free one is set); it enters shadow, where Vigil searches wazuh-archives-* for it (a rule it cannot translate faithfully, or an archive that is off, reads \"can't validate\" and never promotes itself), and takes no exceptions. A copy keeps the id it carries (ESCU id, Elastic rule_id, Sigma id, Wazuh rule id): pass an existing rule's id to change that rule (a logic change is a new version); omit it for a new rule. Returns each saved copy's rule_id, id, version and stage: a new Splunk or Elastic rule or version enters shadow (nobody sees its alerts); a Sigma copy has no stage. Vigil runs the Elastic copy itself, so its [rule] language must be eql, esql or lucene (kuery is refused) and an eql or lucene copy needs an index. Pass exceptions to keep an expected host, address or account out of the rule body. When a save answers a gap the daily gaps run handed your run, Vigil then lints the Sigma form and replays it on the attack events of the hunts and Cases behind that gap, and returns each result in gap_replays (hits out of attack_rows, false_positives, unproven_because): if it missed the attack, revise the rule and save it again. Writes no SIEM.",
        "input_schema": {
            "type": "object",
            "properties": {
                "splunk_yaml": {
                    "type": "string",
                    "description": "Splunk copy: ESCU-style YAML with name, search and optionally id, mitre_attack_id, description.",
                },
                "elastic_toml": {
                    "type": "string",
                    "description": "Elastic copy: detection-rules TOML with a [rule] table (name, query, type, language, optionally rule_id).",
                },
                "sigma_yaml": {
                    "type": "string",
                    "description": "Optional Sigma form of the same rule, with a detection block; linted before saving. Required when events are passed.",
                },
                "wazuh_xml": {
                    "type": "string",
                    "description": "Wazuh copy: one <rule> element (optionally inside a <group>) with level, description, the match conditions, optionally id (100000-120000) and <mitre><id>.",
                },
                "proven_events": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Proven events the rule must catch, fetched from the SIEM for the missed step's window. The Sigma form must match at least one. A pre-check only: pass proven_event_ids to prove the rule.",
                },
                "proven_event_ids": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "description": 'The attack events\' ids per SIEM, as the SIEM search returned them: {"splunk": ["<_bkt>:<_cd>" or "<_cd>"], "elastic": ["<_id>"]}. Vigil reads them from the SIEM and proves the Sigma form and each Splunk and Elastic copy on them. Needs the Sigma form.',
                },
                "attack_started_at": {
                    "type": "string",
                    "description": "ISO time at or before the earliest named event. Default: 30 days ago. The window may span 365 days.",
                },
                "attack_ended_at": {
                    "type": "string",
                    "description": "ISO time at or after the latest named event. Default: now.",
                },
                "ruled_out_events": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Events from runs whose explanation was ruled out. The Sigma form must match none of them, except those a sigma exception matches.",
                },
                "exceptions": _EXCEPTIONS_SCHEMA,
            },
            "required": [],
        },
    },
    {
        "name": "detection_rule_exception",
        "description": "Add a customer-specific exception to one of Vigil's overlay copies (search_detections tool 'overlay'), or remove one. An exception keeps an expected host, address or account out of the rule's query: Vigil's runner drops the hits whose fields equal every pair of match (a CIDR value matches an address inside it; a /0 such as 0.0.0.0/0 is refused, as it would match every event) before they are counted or become findings, and counts its matches per day in the version's checks.exceptions; checks.exceptions_seen records what they dropped together from the last run that fetched rows (rows, matched): matched equal to rows means the copy raised nothing that run. Field names are the copy's own: ECS paths for the Elastic copy, Splunk field names for the Splunk copy, Sigma fields for the Sigma form. Each exception covers one copy. Adding or removing one makes no new rule version and does not restart shadow. Exceptions are listed in the deploy pull request's description and stop applying once the SIEM's own copy runs the rule. Every addition and removal is recorded with you as the actor; a removed exception is kept with who removed it, when and why. "
        + _CITE,
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["add", "remove"]},
                "rule_id": {
                    "type": "integer",
                    "description": "The overlay copy's rule_id. Required to add.",
                },
                "match": {
                    "type": "object",
                    "description": "{field: value}; every pair must equal the hit's field. Required to add.",
                },
                "note": {
                    "type": "string",
                    "description": "Why these hits are expected here. Required to add.",
                },
                "exception_id": {
                    "type": "integer",
                    "description": "The exception to remove. Required to remove.",
                },
                "reason": {
                    "type": "string",
                    "description": "Why it is removed. Required to remove.",
                },
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Finding ids of this copy's judged-false alerts that this exception matches. Required when the copy has any; omit when it has none.",
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "reconstruct_run",
        "description": "Reconstruct a red-run action trace into per-step detection verdicts. Correlates each step to ingested Findings by host, entity, and time. Verdict is rule, loglm, both, or missed. Cite matching Finding ids. Unknown keys on a step are ignored.",
        "input_schema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Action-trace steps. Join keys are host/entity/time (hostname, src_ip, user, started_at/ended_at or timestamp). Unknown keys are ignored.",
                }
            },
            "required": ["steps"],
        },
    },
]

# DeepTempo Findings Tools (Already implemented in backend)
DEEPTEMPO_FINDING_TOOLS = [
    {
        "name": "list_findings",
        "description": "List security findings with server-side pagination and compact summaries. Each summary names the hosts, users and indicators the finding carries; use get_finding for the finding's triage and a sample of its source records. Supports filtering by severity, data_source, state, and pagination via offset/limit. Each summary carries the finding's terminal state (e.g. waiting, working, resolved_auto, dismissed). Findings on an analyst-excluded IP are left out of the counts and results; excluded_ip_findings, when present, says how many were left out.",
        "input_schema": {
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Filter by severity level",
                },
                "data_source": {
                    "type": "string",
                    "description": "Filter by data source (e.g., 'sysmon', 'cloudtrail')",
                },
                "state": {
                    "type": "string",
                    "enum": ["open", "dismissed", "resolved"],
                    "description": "Filter by the finding's derived state: open (not dismissed and in no closed case), dismissed, or resolved (in a closed case). Omit for all.",
                },
                "cluster_id": {
                    "type": "string",
                    "description": "Filter by cluster id",
                },
                "min_anomaly_score": {
                    "type": "number",
                    "description": "Minimum anomaly score, inclusive",
                },
                "sort_by": {
                    "type": "string",
                    "enum": ["timestamp", "anomaly_score", "severity"],
                    "description": "Column to sort by",
                    "default": "timestamp",
                },
                "sort_order": {
                    "type": "string",
                    "enum": ["asc", "desc"],
                    "description": "Sort direction",
                    "default": "desc",
                },
                "offset": {
                    "type": "integer",
                    "description": "Pagination offset (0-based)",
                    "default": 0,
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of findings to return (at most 25; a page can stop short so it fits, so read returned and next_offset)",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 25,
                },
            },
        },
    },
    {
        "name": "search_findings",
        "description": 'Search findings by text query across finding IDs, descriptions, and entity context. Returns counts over every match (total, by_severity, by_data_source, by_state as open/dismissed/resolved, and the top 10 by_source_ip / by_destination_ip, with *_omitted giving how many more addresses were left out), then one page of compact summaries, each naming the hosts, users and indicators the finding carries. Answer count questions ("how many findings involve X, by severity?") from those counts in one call with a low limit; do not page through results to count them. Use get_finding for the triage and a sample of the source records behind a specific result. Findings on an analyst-excluded IP are left out of the counts and results; excluded_ip_findings, when present, says how many were left out.',
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": 'Text search across finding IDs, descriptions and entity context. Terms split on whitespace or commas; a finding must match every term (e.g. "10.0.0.1 10.0.0.2" finds findings naming both hosts).',
                },
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Filter by severity level",
                },
                "data_source": {
                    "type": "string",
                    "description": "Filter by data source",
                },
                "state": {
                    "type": "string",
                    "enum": ["open", "dismissed", "resolved"],
                    "description": "Filter by the finding's derived state: open (not dismissed and in no closed case), dismissed, or resolved (in a closed case). Omit for all.",
                },
                "sort_by": {
                    "type": "string",
                    "enum": ["timestamp", "anomaly_score", "severity"],
                    "default": "anomaly_score",
                },
                "sort_order": {
                    "type": "string",
                    "enum": ["asc", "desc"],
                    "default": "desc",
                },
                "offset": {"type": "integer", "default": 0},
                "limit": {
                    "type": "integer",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 25,
                    "description": "Page size, at most 25. A page can stop short so it fits; returned, has_more and next_offset describe what came back.",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_findings_stats",
        "description": "Get aggregate statistics about all findings without returning individual finding data. Returns counts by severity, data source and state (open, dismissed, resolved). Takes no filters: for counts over a subset, use search_findings. Use this to get an overview before drilling into specific findings. Findings on an analyst-excluded IP are left out of the counts and results; excluded_ip_findings, when present, says how many were left out.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_finding",
        "description": "Get detailed information about a specific finding by ID. Returns the finding's title, severity, data source, scores and predicted techniques first, then the daemon's stored triage under triage (severity, confidence, category, recommended_action, reasoning) when there is one, then entity_context with every entity it names. The raw source record under entity_context.source_evidence is a page of up to 5 of its records; records_shown says which records these are, of how many, and when more remain the next_offset to pass as records_offset to read the next page. Page on until it says none remain when the deciding record may be among those not shown. For a NetFlow finding entity_context.netflow_digest counts every flow by host pair. A null confidence in mitre_predictions means the source named the technique and gave no confidence: it is unknown, not 0. detection_rule names the inventory rule and version that fired it (rule_id, name, version, query, first_seen, checks such as runs), or resolved false with the reason it is unknown; only Kibana rules resolve today.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id": {
                    "type": "string",
                    "description": "The finding ID (e.g., 'f-20260209-001')",
                },
                "records_offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Index of the first entity_context.source_evidence.records entry to return, default 0. Pass the next_offset that records_shown names to read the next page.",
                },
            },
            "required": ["finding_id"],
        },
    },
    {
        "name": "dismiss_finding",
        "description": "Dismiss a finding as noise. This is the finding's terminal state: it reads Dropped and leaves the Overview feed. Recorded with you as the actor and the reason you give. noise_cause is optional and records which kind of fix the false positive is.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id": {
                    "type": "string",
                    "description": "The finding ID to dismiss",
                },
                "reason": {
                    "type": "string",
                    "description": "Why this finding is noise. Required.",
                },
                "noise_cause": {
                    "type": "string",
                    "enum": ["expected", "too_broad", "data", "other"],
                    "description": "Which kind of fix this is. Optional. Omit it to record no cause.",
                },
            },
            "required": ["finding_id", "reason"],
        },
    },
    {
        "name": "list_cases",
        "description": "List investigation cases with optional filters, a page of compact rows (id, title, status, priority, owner, team, tags, times, finding_count). Returns active and closed cases. Page on next_offset while has_more; a page can stop short of limit to stay small. Read a case in full with read_case_shell.",
        "input_schema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": list(CASE_STATUSES),
                    "description": "Filter by case status",
                },
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Filter by severity (cases store this as priority)",
                },
                "priority": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Filter by priority",
                },
                "limit": {"type": "integer", "default": 50, "maximum": 100},
                "offset": {"type": "integer", "default": 0, "minimum": 0},
            },
        },
    },
    {
        "name": "read_case_shell",
        "description": (
            "Run one bash command over a case's files, read-only, and get its "
            "exit code, stdout and stderr. The working directory holds the case "
            "record (case.json), every finding on it in full (findings/<id>.json, "
            "findings/index.tsv), tasks.json, escalations.json, flows.json, each "
            "evidence item as extracted text with evidence/index.json (a "
            "document condensed before a hunt read it is here as the original), "
            "and the history of the entities its findings name "
            "(entities/history.json). README.txt lists it. Use ls, cat, head, "
            "sed -n, grep -n, wc, sort, awk and jq; pipe within one command. "
            "Only scratch/ is writable and nothing outlives the call; there is "
            "no network. stdout is cut at 8,000 bytes and stderr at 2,000; "
            "truncated is true when either was cut, and stdout_bytes is the "
            "full length stdout had. Narrow the command and run it again, or "
            "read another part with tail -c +N, head -c N or sed -n 'A,Bp'."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {
                    "type": "string",
                    "description": (
                        "The case whose files to read. Defaults to this run's "
                        "case; needed only to read a different case."
                    ),
                },
                "command": {
                    "type": "string",
                    "description": "One bash command, run with the case's files as its working directory.",
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "create_case",
        "description": "Create a new investigation case. Use this to organize related findings into a case for tracking and investigation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Case title/summary"},
                "description": {
                    "type": "string",
                    "description": "Detailed case description",
                },
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Case severity. Used as priority when priority is omitted.",
                },
                "priority": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Case priority. Wins over severity when both are set.",
                },
                "status": {
                    "type": "string",
                    "enum": list(CASE_STATUSES),
                    "description": "Initial status",
                    "default": "new",
                },
                "assignee": {"type": "string", "description": "Assignee"},
                "tags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Tags applied after the case is created",
                },
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional: Initial findings to add to case",
                },
            },
            "required": ["title"],
        },
    },
    {
        "name": "add_finding_to_case",
        "description": "Add a finding to an existing case.",
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "finding_id": {"type": "string"},
            },
            "required": ["case_id", "finding_id"],
        },
    },
    {
        "name": "update_case",
        "description": "Update an existing case's title, description, status, or priority.",
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "The case ID to update"},
                "title": {"type": "string", "description": "New title"},
                "description": {
                    "type": "string",
                    "description": "New description or executive summary",
                },
                "status": {
                    "type": "string",
                    "enum": list(CASE_STATUSES),
                },
                "priority": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                },
                "assignee": {"type": "string", "description": "Assignee"},
                "add_note": {
                    "type": "string",
                    "description": "Note appended to the case",
                },
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "restrict_case",
        "description": (
            "Restrict an open case so only its readers can open it. Readers are "
            "usernames or principal ids, taken as the whole list; leave readers out "
            "for the default list (the owner, the task assignees, and the person "
            "you act for). An empty list is refused."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "The case ID"},
                "readers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Usernames or principal ids allowed to read the case",
                },
                "reader_teams": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Refused: a person names teams in the console",
                },
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "change_case_readers",
        "description": (
            "Remove readers or reader teams from a restricted case. The list may "
            "not end empty. Adding readers or teams, or lifting a restriction, "
            "widens who can read the case: only a person can do that, in the "
            "console, and it is refused here."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "The case ID"},
                "remove": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Usernames or principal ids to remove",
                },
                "add": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Refused: a person adds readers in the console",
                },
                "remove_teams": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Team ids to remove",
                },
                "add_teams": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Refused: a person adds teams in the console",
                },
            },
            "required": ["case_id"],
        },
    },
    {
        "name": "add_resolution_step",
        "description": "Add a resolution step to a case documenting a containment, eradication, or recovery action taken or recommended.",
        "input_schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "The case ID"},
                "description": {
                    "type": "string",
                    "description": "What needs to be done or was done",
                },
                "action_taken": {
                    "type": "string",
                    "description": "The specific action taken or recommended",
                },
                "result": {
                    "type": "string",
                    "description": "Outcome or expected outcome of the action",
                },
            },
            "required": ["case_id", "description", "action_taken"],
        },
    },
    {
        "name": "list_completed_hunts",
        "description": (
            "Return completed threat-hunt runs that finished in an "
            "assessment window. Each hunt is the existing hunt projection: "
            "hypotheses (with provenance), evidence provenance, verdict, "
            "checkpoint resolutions (approver identity), and timestamps. "
            "Hunts whose projection is not yet available are omitted."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "start": {
                    "type": "string",
                    "description": "Window start (ISO-8601 timestamp)",
                },
                "end": {
                    "type": "string",
                    "description": "Window end (ISO-8601 timestamp)",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of completed hunts to return",
                    "default": 200,
                },
            },
            "required": ["start", "end"],
        },
    },
    {
        "name": "list_learning_episodes",
        "description": (
            "What Vigil learned in a window: one episode per concluded hunt or "
            "case, read from distilled memory, and a finished compose run whose "
            "projection has an execute trace. Each carries kind, "
            "investigation_id, origin_run_id (null for a case), concluded_at, "
            "and a payload of the verdicts (with source stances) and gaps that "
            "investigation recorded. An investigation that concluded nothing is "
            "still an episode. Read-only."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "start": {
                    "type": "string",
                    "description": "Window start (ISO-8601 timestamp or date)",
                },
                "end": {
                    "type": "string",
                    "description": "Window end (ISO-8601 timestamp or date, inclusive)",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of episodes to return, newest first",
                    "default": 200,
                },
            },
            "required": ["start", "end"],
        },
    },
    {
        "name": "export_learning_episodes",
        "description": (
            "Write a chosen set of learning episodes to a JSONL file in the "
            "exports directory, one episode per line, selected by "
            "{kind, investigation_id} pairs from list_learning_episodes. A "
            "finished compose run with an execute trace is included as kind "
            "emulation. By default entity values are redacted to their type "
            "(ip:*), and host, ip, user, and command are dropped from missed "
            "emulation steps; pass identified=true to keep them. An empty "
            "selection writes no file."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "episodes": {
                    "type": "array",
                    "description": "Episodes to export, as returned by list_learning_episodes",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": ["hunt", "case", "emulation"],
                            },
                            "investigation_id": {"type": "string"},
                        },
                        "required": ["kind", "investigation_id"],
                    },
                },
                "identified": {
                    "type": "boolean",
                    "description": "Keep entity values instead of redacting them to their type",
                    "default": False,
                },
                "name": {
                    "type": "string",
                    "description": "File stem under the exports directory; defaults to a timestamped name",
                },
            },
            "required": ["episodes"],
        },
    },
    {
        "name": "replay_hunt",
        "description": (
            "Replay a completed threat hunt: for each decision the hunt lead "
            "took, the digest it was shown is rebuilt from the ledger and "
            "compared with the one recorded (rebuilt, recorded, mismatch), "
            "alongside what memory recalled for the hunt. Answers a bounded "
            "summary, not the digests: pass step (or from_step and to_step) "
            "for the steps you need, or decision_id for one decision; with "
            "none it answers the latest few steps. What a run is doing now, "
            "or why it stopped, is in the case brief, not here."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": "string",
                    "description": "Workflow run id of the hunt (a uuid)",
                },
                "decision_id": {
                    "type": "string",
                    "description": "Replay only this decision",
                },
                "step": {
                    "type": "integer",
                    "description": "Replay only this step (iteration)",
                },
                "from_step": {
                    "type": "integer",
                    "description": "First step of a range",
                },
                "to_step": {
                    "type": "integer",
                    "description": "Last step of a range",
                },
            },
            "required": ["run_id"],
        },
    },
]

# Attack Layer Tools
ATTACK_LAYER_TOOLS = [
    {
        "name": "get_technique_rollup",
        "description": "Get rollup statistics for MITRE techniques showing finding counts and severity distribution. min_confidence applies only to techniques with a confidence: at 0 an occurrence with no confidence is counted, above 0 it is excluded and counted in excluded_occurrences on the response.",
        "input_schema": {
            "type": "object",
            "properties": {
                "min_confidence": {
                    "type": "number",
                    "description": "Minimum technique confidence to count",
                    "default": 0.0,
                },
                "time_range": {
                    "type": "string",
                    "enum": ["24h", "7d", "30d", "all"],
                    "description": "Window over finding timestamps",
                    "default": "all",
                },
            },
        },
    },
]

# Approval Tools
APPROVAL_TOOLS = [
    {
        "name": "list_pending_approvals",
        "description": "List pending actions awaiting approval. Returns actions that require analyst approval before execution (e.g., host isolation, IP blocking).",
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of pending actions to return",
                    "default": 50,
                }
            },
        },
    },
    {
        "name": "get_approval_action",
        "description": "Get detailed information about a specific pending action by ID.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action_id": {
                    "type": "string",
                    "description": "The action ID (e.g., 'action-20260209-001')",
                }
            },
            "required": ["action_id"],
        },
    },
    {
        "name": "approve_action",
        "description": "Does not approve. Leaves the action as it is and tells the caller to confirm it in Approvals.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action_id": {
                    "type": "string",
                    "description": "The action ID to approve",
                },
            },
            "required": ["action_id"],
        },
    },
    {
        "name": "reject_action",
        "description": "Reject a pending action. The action will not be executed and will be marked as rejected.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action_id": {
                    "type": "string",
                    "description": "The action ID to reject",
                },
                "reason": {"type": "string", "description": "Reason for rejection"},
            },
            "required": ["action_id", "reason"],
        },
    },
    {
        "name": "get_approval_stats",
        "description": "Get statistics about approval actions including total, pending, approved, rejected, and executed counts.",
        "input_schema": {"type": "object", "properties": {}},
    },
]

# The local indicator database the threat-feed poller fills. Present whether or
# not a deployment carries an external intel integration, which is why it is here
# rather than left to MCP.
THREAT_INTEL_TOOLS = [
    {
        "name": "lookup_indicators",
        "description": (
            "Look up observables in Vigil's threat-indicator database, populated "
            "from the configured threat feeds. Returns one row per value asked "
            "about, with known=false for any the feeds do not carry -- an "
            "indicator no feed knows is a finding about the indicator."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "indicator_type": {
                    "type": "string",
                    "description": "What kind of observable these are",
                    "enum": ["ip", "domain", "url", "md5", "sha1", "sha256"],
                    "default": "ip",
                },
                "values": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "The observables to look up, in one batch",
                },
                # The handler has always taken a single value; declared so the
                # argument check does not refuse it (#5684).
                "value": {
                    "type": "string",
                    "description": "One observable, when values is not given",
                },
            },
            "required": [],
        },
    },
    {
        "name": "propose_feed_hunts",
        "description": (
            "Which recently fed threat indicators has nobody hunted? Reads the "
            "newest rows of Vigil's threat-indicator database and runs each "
            "through the same coverage check as `check_hunt_coverage`. Returns "
            "one entry per uncovered indicator with its Entity Key, the feed row "
            "(type, value, source, last_seen) and a `proposal` body for "
            "POST /api/workflows/threat-hunt/execute; indicators already "
            "`running` or `concluded` are counted and omitted. Read-only: this "
            "never starts a hunt."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": (
                        "How many of the most recent indicators to classify "
                        "(capped at 200)"
                    ),
                    "default": 200,
                },
            },
        },
    },
]

# Episodic memory (#732). Reading it is a backend tool rather than an MCP server
# because the rows are Vigil's own: a deployment that has run a hunt has memory
# to read, and one that has not gets empty lists.
MEMORY_TOOLS = [
    {
        "name": RECALL_TOOL,
        "description": (
            "Recall what past investigations saw and concluded about an entity. "
            "Returns the Sightings (what was observed, per investigation and "
            "source), the Verdicts (what was concluded, with the stance of each "
            "corroborating source) and the Declared Gaps (questions nobody "
            "gathered evidence for) for each Entity Key given as `type:value`. "
            "An entity nobody has investigated returns empty lists, which is an "
            "answer and not an error. Results are capped per key and overall; "
            "`dropped` says what was left out and `ranking` says on what basis. "
            "Pass your own role in `caller_kind` and `caller_id`: every read is "
            "logged for audit, and one that does not say who asked is logged as "
            "`unknown`."
        ),
        "input_schema": RECALL_PARAMETERS,
    },
    {
        "name": "check_hunt_coverage",
        "description": (
            "Before proposing a hunt from a threat report, ask whether one already "
            "covers it. Pass the report text (STIX bundle or plain text) and/or "
            "already-extracted Entity Keys (`type:value`) and ATT&CK technique ids. "
            "Answers `running` (a hunt is on it now; extend that run via "
            "POST /api/agent-runs/{run_id}/directives kind `extend`), `uncovered` "
            "(at least one key or technique is due for a hunt) or `concluded` "
            "(every one is covered by a recent hunt or Case). `coverage` lists, "
            "per key, its entries (outcome, method, trust, concluded_by, "
            "concluded_at, investigation and run ids) and `due_at`, null when due "
            "now. The last two statuses include a `proposal` body for "
            "POST /api/workflows/threat-hunt/execute. Matched (covered) and "
            "unmatched (due) keys and techniques are listed. Read-only: this "
            "never starts a hunt."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "report": {
                    "type": "string",
                    "description": "The report: a STIX 2.x bundle or plain text",
                },
                "entity_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Entity Keys already extracted, as `type:value`",
                },
                "techniques": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "ATT&CK technique ids already extracted (T1566)",
                },
            },
        },
    },
]

# Agent skills (#925). One static tool for every skill rather than one per
# skill: the library is a set of documents, and the prompt lists which exist.
SKILL_TOOLS = [
    {
        "name": READ_SKILL_TOOL,
        "description": (
            "Read a skill from the library listed in <available_skills>. Without "
            "`file` this returns the skill's SKILL.md body: the procedure to follow. "
            "A body may point at supporting files (references/, assets/); pass one "
            "as `file`, a path relative to the skill directory, to read it. Text "
            "only, nothing is executed, and a path outside the skill is refused."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Skill name exactly as listed in <available_skills>",
                },
                "file": {
                    "type": "string",
                    "description": (
                        "Optional file inside the skill directory, e.g. "
                        "references/checklist.md. Omit for the SKILL.md body."
                    ),
                },
            },
            "required": ["name"],
        },
    },
]

# The site proposal (#5229): the whole site/ folder for a person to download and
# commit. core/site_proposal.py checks it; not on /mcp.
SITE_TOOLS = [
    {
        "name": "save_site_proposal",
        "description": (
            "Save a proposed site/ folder (zones, roles, crown_jewels, owners, "
            "blind_spots in each file's YAML front matter, as get_site_context "
            "shows the applied one) as the one open site proposal, replacing any "
            "earlier one. A person downloads it and commits it; nothing is applied "
            "here. Pass the full folder in files, every file, not only the changed "
            "ones. Vigil parses it as it parses an applied revision and refuses a "
            "file it would refuse, naming file and line. Every item the folder "
            "adds, changes or removes against the applied revision needs one "
            "provenance entry naming it by list (kind) and by its name (zones, "
            "roles, crown_jewels), team (owners) or what (blind_spots): either "
            "ref, the "
            "ref of a successful tool call earlier in this conversation that shows "
            "it, or answer, the person's own words in this conversation, quoted. "
            "A zone or a role may rest on either; a crown jewel (its depends_on "
            "and administered_by included), owner or blind spot only on a "
            "person's answer, never on a call. An item unchanged from the open "
            "proposal keeps the provenance it was saved with. Put anything only a "
            "person can settle in questions."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": {
                                "type": "string",
                                "description": "site/<name>.md",
                            },
                            "text": {
                                "type": "string",
                                "description": "The whole file: YAML front matter between --- lines, then any prose",
                            },
                        },
                        "required": ["file", "text"],
                    },
                    "description": "Every file of the proposed site/ folder.",
                },
                "provenance": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": [
                                    "zones",
                                    "roles",
                                    "crown_jewels",
                                    "owners",
                                    "blind_spots",
                                ],
                            },
                            "item": {
                                "type": "string",
                                "description": "The item's name (zones, roles, crown_jewels), team (owners) or what (blind_spots)",
                            },
                            "ref": {
                                "type": "string",
                                "description": "A successful call of this conversation, by ref",
                            },
                            "answer": {
                                "type": "string",
                                "description": "The person's answer, quoted as they gave it",
                            },
                        },
                        "required": ["kind", "item"],
                    },
                    "description": "One entry per item added, changed or removed: ref or answer, not both.",
                },
                "questions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Questions for people that the folder leaves open.",
                },
            },
            "required": ["files"],
        },
    },
]

# Combine all tools
ALL_TOOLS = (
    SECURITY_DETECTION_TOOLS
    + DEEPTEMPO_FINDING_TOOLS
    + ATTACK_LAYER_TOOLS
    + THREAT_INTEL_TOOLS
    + APPROVAL_TOOLS
    + MEMORY_TOOLS
    + SKILL_TOOLS
    + SITE_TOOLS
)

# Chat's door to the connected MCP integrations (#1959). Declared in place of
# every integration's own schemas, which outgrew what a provider will take, and
# kept out of ALL_TOOLS: hunts curate their integrations in playbook_resolver.
FIND_INTEGRATION_TOOLS = "find_integration_tools"
CALL_INTEGRATION_TOOL = "call_integration_tool"

INTEGRATION_TOOLS = [
    {
        "name": FIND_INTEGRATION_TOOLS,
        "description": (
            "Search the tools of the connected integrations (the servers named in "
            "the system prompt) by keyword. Returns at most 8 matches, each with "
            "its full name, description and input schema. Call this before "
            "call_integration_tool, and pass a matching tool's name to it."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "What the tool should do, e.g. 'sigma rules for T1059' or 'ip reputation'",
                },
                "server": {
                    "type": "string",
                    "description": "Optional integration server name to search within, e.g. splunk-selfhosted",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": CALL_INTEGRATION_TOOL,
        "description": (
            "Run one connected integration tool that find_integration_tools "
            "returned. Pass its exact name and arguments matching its input schema."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "The tool's full name as find_integration_tools returned it",
                },
                "arguments": {
                    "type": "object",
                    "description": "The tool's arguments, shaped by its input schema",
                },
            },
            "required": ["name"],
        },
    },
]
