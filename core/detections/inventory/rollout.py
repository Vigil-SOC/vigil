"""Rollout: Vigil runs its overlay copies and moves them shadow -> live -> back.

Each daemon sync tick, before ``sync_repos`` (so Sees spends only what is left),
every active overlay copy whose current stage (its latest stage row) is shadow
or live is run over a window that runs ``LAG`` behind now: from where its last
successful run stopped (or an hour before that) up to now - LAG, so an event
stamped earlier but indexed late still lands in a window not yet searched, and
is counted once. An Elastic copy runs against the elastic-siem Elasticsearch:
EQL through ``_eql/search``, ES|QL through ``_query``, Lucene through
``_search``. A Splunk copy runs its SPL (the ESCU YAML's ``search``) against the
splunk integration; its hit count is the result rows (an index Vigil's Splunk
user cannot search is Splunk Sees' unknown). A copy whose checks['sees'] reads
unknown because Vigil's user cannot read its index (Splunk's "cannot search
index=…", Elastic's "lacks read on …") is held: not searched, nothing spent,
Runs unknown with Sees' reason, its stage and last successful run left as they
are, so it resumes over the gap once Sees reads again. Each run
spends one search of its SIEM's budget (key ``overlay:<rule id>``), least
recently run first; once the hour's budget is spent the rest wait. A copy an
active SIEM copy linked to it now runs (``handed_off``) is neither searched nor
spent for, its stage is left as is, and its Runs is dropped (a NULL row closes
its flag).

A run writes checks['runs'] on the latest version (result, reason, last
successful run, consecutive failures, per-day pass/fail), recording a changed
result through ``_record_changes`` so ``rule_health`` flags a broken copy. Its
hits add to checks['shadow'] or checks['live'] per-day counts; a shadow copy
also keeps a small sample, a live copy's hits become findings for the caller to
queue. A run fetches at most ``MAX_DOCS`` documents (its count is the full
total: Elastic's tracked hits, Splunk's job ``resultCount``): a live copy past
that in one run is over the daily hit limit and reverts in the same tick.

A copy's active exceptions (``core/detections/exceptions.py``) drop the fetched
documents they match before any of that: a dropped document is not in the
day's hit count and becomes no finding, and checks['exceptions'] counts each
exception's matches per day, and after a run that fetched rows, its fields
none of them carried (``seen``: a transforming search's rows lack its input
fields, so an exception on one cannot match them, #3907) and how many it
dropped; checks['exceptions_seen'] keeps what they dropped together, so a copy
whose exceptions drop every row it fetches shows as silenced (#3994). A handed-off copy is not run, so its exceptions
are not applied; alerts the SIEM itself raises are never filtered.

The sweep (after ``sync_repos``) then writes a stage row (actor 'system', proof
holding the numbers) for each move that is due: shadow -> live after a quiet,
passing week with checks['sees'] pass and checks['lint'] pass, once the
version was shown to fire (``shown_to_fire``: a save-time run in its SIEM caught
the named attack events, or checks['caught'] pass, or for a Wazuh copy a hit in
its archive searches; a quiet week alone may be a rule that matches nothing, and
its checks['kept'] does not read fail: its own exceptions drop none of the whole
events kept from its save proof, ``proof_events``, #6769) (at most
the stored promotion cap a day across all rules (``rollout_limits``;
its shadow days and hit ceiling are stored there too and read on every sweep); a copy with no lint result yet waits
for the sync that lints it), live -> shadow when half its findings are judged
not real (``accurate.verdicts``: the latest analyst determination wins), a loud
day or a Sees fail (its data stopped), shadow -> off after
``OFF_AFTER_FAILURES`` failed runs in a row, shadow or live -> off when
checks['lint'] reads fail (sync never got to turn it off). No stage row is
written while Stop is set, or while the ceiling cannot be read. After those rows
commit, each live copy whose format (elastic or splunk) has a git source marked
``deploy_target`` and whose version passed lint and has no PR recorded gets one,
opened by fixed code over the GitHub REST API
(github.com, or GitHub Enterprise Server at ``<host>/api/v3``): branch
``vigil/rule-<id>-v<version>``, the overlay TOML or ESCU YAML file exactly as
stored under the target's subdirectory, its active exceptions listed in the
description. A branch or PR an earlier attempt left is reused. Once a version's
PR is open, Vigil closes each still-open PR it opened for an earlier version of
the same rule (its ``vigil/rule-<id>-v<n>`` branch, never a merged PR or one
Vigil didn't open), with a "Superseded by" comment, and records that on the old
version. The outcome (PR url, the file already on the default branch, or an
error) lands in checks['deploy']; a failed one is retried next sweep. None is
opened while Stop is set.

A rule that leaves live (a person's Revert, Vigil's own move back to shadow, or
Vigil turning it off) takes its deploy PR with it: the sweep closes each PR
recorded open on any of its versions, with a comment naming where the rule went,
who moved it and why (its current stage row), and records that on the version as
``withdrawn``. A merged PR, or one already closed (a person's answer), is left
as it is and recorded so. When that version goes live again its PR is reopened,
not replaced: same branch, same file, and the review thread with Vigil's close
comment stays in one place. A failed close is retried next sweep; none is closed
while Stop is set.

The sweep also proposes switching off a Splunk or Elastic copy in shadow or
live, not held, whose listing row reads no_evidence with a stored miss inside
the proof age, or a live one another running rule covers (its overlaps: the
copy inside the other, or on ``same`` the one with the lower share judged real;
the kept rule can fire and declares every technique, and no finding of the
proposed one was judged real in the proof age) (#6785). Under Assist, or for a
copy declaring a crown-jewel path technique while the crown-jewel hold is on,
it is a ``switch_off_rule`` approval request; otherwise Vigil writes the off
row itself (actor 'system', the evidence as proof, no hold). At most
``SWITCH_OFF_PER_DAY`` a day, asked and applied together.

While Stop is set (or the ceiling cannot be read) no copy is run: no search,
no checks written, no findings. Its last successful run stays put, so the stopped
period is searched on the first run after Stop lifts.

A Defender copy (``kql`` under ``defender/``) runs its KQL, exactly as stored,
through Graph's ``runHuntingQuery`` with its window as ``Timespan``, spending
microsoft-defender's budget; a 403 or any other failure is a failed run with its
reason. Its rows' ids are ``DeviceId:ReportId:Timestamp`` (a digest of the row
when the query projects them away). It is never linted, so the sweep never
promotes it, and it is never deployed.
A Sentinel copy (``kql`` under ``sentinel/``) runs the same way on the workspace's
Log Analytics (its window as ``timespan``, azure-sentinel's budget), never on
Defender. A ``kql`` copy outside both folders is unrunnable.
Nothing is written to Elasticsearch, Kibana, Splunk, Defender or Sentinel.

A runtime copy (``falco`` or ``tetragon``, #7551) is run by its sensor, never by
Vigil: it is never searched, spends no budget, gets no Runs or Sees check and is
never proposed for switch-off. Its deploy PR opens while its stage is shadow or
live (with a deploy target for its format and a lint pass), and is withdrawn once
it leaves both (switched off, a proposal moved back to draft or rejected), by the
same branch, reopen, supersede and withdraw code as a live SIEM copy's.

Its rollout reads its sensor's findings (#7568): each sweep counts, per UTC day,
the findings stored since its stage began that resolve to its version
(``catalog.resolve_findings``, emulated ones left out) into checks['shadow'] or
checks['live'] days (``_count_sensor``). While it is in shadow the daemon stores
its findings but never triages them nor sends them to cases. It moves live after
``shadow_days`` with no day above the hit ceiling and a lint pass, once it is
proven by emulation (checks['caught'] pass) or a person accepted it unproven with
a written reason (``accepted_unproven`` on its proposal's record, version by
version). Under Assist that promotion is asked, as every promotion is. A live
runtime copy goes back to shadow on a loud day, or when half the findings that
resolve to its version since it went live are judged not real. While it is
unproven its listing says why (``unproven``): no emulator bound, no host listed
for emulation, or no emulated step has caught it yet.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from sqlalchemy import (
    and_,
    bindparam,
    case,
    cast,
    exists,
    func,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import aliased

from core.detections import exceptions, github_auth, github_rest, reconstruction
from core.detections.inventory import (
    accurate,
    catalog,
    kibana,
    readers,
    sees,
    splunk,
    wazuh,
    wazuh_sandbox,
    wazuh_sees,
    wazuh_shadow,
)
from core.detections.inventory.catalog import REPO_PREFIX
from core.detections.inventory.record import RUNTIME_LANGUAGES
from core.detections.inventory.rollout_limits import DEFAULTS as DEFAULT_LIMITS
from core.detections.inventory.rollout_limits import RolloutLimits, read_limits
from core.findings.source_evidence import rule_guide
from core.integrations._base import search_budget
from core.integrations._base.ids import EXTERNAL_ID_MAX, fit_id
from core.integrations.elastic.descriptor import ELASTIC
from core.integrations.splunk.adapter import _SEVERITY_MAP as _SPLUNK_SEVERITY
from core.integrations.splunk.adapter import _one as _splunk_one
from core.integrations.splunk.descriptor import SPLUNK, splunk_missing
from core.integrations.wazuh.client import WazuhError
from core.storage.connection import get_db_manager
from core.storage.models import (
    DetectionRule,
    DetectionRuleStage,
    DetectionRuleVersion,
    Finding,
)

logger = logging.getLogger(__name__)

INTEGRATION = ELASTIC.id
LANGUAGES = ("eql", "esql", "lucene")
# Staged copies Vigil runs live; the Wazuh manager runs a live Wazuh copy.
VIGIL_RUNS = ("splunk", "elastic")
# How often the sweep reads a waiting live Wazuh copy's deploy PR state (#4120).
PR_WATCH_EVERY = timedelta(hours=1)
FIRST_WINDOW = timedelta(hours=1)
LAG = reconstruction.LAG  # how late an event may be indexed and still be seen
MAX_DOCS = 100  # documents fetched per run; the count is the full total, not capped
SAMPLE = 3
SAMPLE_CHARS = 500
KEEP_DAYS = 14
REVERT_MIN_FINDINGS = 10
REVERT_NOISE_SHARE = 0.5
OFF_AFTER_FAILURES = 3
# Links under which a SIEM copy runs an overlay rule in its place.
HANDOFF_LINKS = ("same_id", "known_name", "agent")
WAZUH = "wazuh"
KQL = "kql"
DEFENDER = "microsoft-defender"
DEFENDER_FOLDER = "defender/"  # the only record that a kql copy targets Defender
SENTINEL = "azure-sentinel"
SENTINEL_FOLDER = "sentinel/"  # ... and that one targets Sentinel
# Why a kql copy in neither folder never runs: each KQL step says the same.
# Runtime copies: their sensor or edge runs them.
RUNTIME = RUNTIME_LANGUAGES
# Why a runtime copy in shadow is not proven by emulation, first that holds.
NO_EMULATOR = "no emulator is bound"
NO_HOST = "no host is listed for emulation (listed: none)"
NO_STEP = "no emulated step on its technique has caught it yet"
KQL_ELSEWHERE = (
    "a kql copy runs only from the overlay's defender/ (Defender XDR) or sentinel/ "
    "(Microsoft Sentinel)"
)
DEFENDER_CALL_S = 60.0
# What a Wazuh deploy says while Vigil cannot run Wazuh rules in shadow.
UNTESTED = "not shadow-tested: Vigil has not validated this Wazuh copy in shadow"
NO_STAGE_AT = datetime.fromtimestamp(0, timezone.utc)
# Why a shadow copy not yet shown to fire stays there, as the listing says (#4212).
UNPROVEN = {
    "splunk": "in shadow until it is saved with SIEM-proven events",
    "elastic": "in shadow until it is saved with SIEM-proven events",
    WAZUH: "in shadow until a shadow run sees it hit",
    **{language: NO_STEP for language in RUNTIME},
}
NOT_PROVEN = "not proven"


def _budget_key(rule_id: int) -> str:
    # The prefix keeps it apart from Sees' "<indices>|<field>" keys.
    return f"overlay:{rule_id}"


@dataclass
class Copy:
    rule_id: int
    version: int
    name: str
    language: str  # "elastic", "splunk", "wazuh", "kql" (Defender or Sentinel), "falco" or "tetragon"
    stage: str  # "" for a Wazuh copy: Vigil runs none in shadow yet
    stage_at: datetime  # NO_STAGE_AT with no stage
    checks: Dict[str, Any]
    rule: Dict[str, Any]
    key: str = ""  # its rule_id, the overlay rule's native_key
    toml: str = ""  # the overlay file exactly as stored
    path: Optional[str] = None
    held: bool = False  # a person reverted it: shadow until a person releases it
    accepted: Optional[Dict[str, Any]] = None  # runtime: a person's accepted_unproven


@dataclass
class RolloutReport:
    source: str = "overlay:rollout"
    copies: int = 0
    searched: int = 0
    deferred: int = 0
    handed_off: int = 0  # copies a linked SIEM copy runs instead
    written: int = 0
    moves: List[str] = field(default_factory=list)
    held: int = 0  # due moves not written: Stop set or the ceiling unread
    asked: List[str] = field(default_factory=list)  # promotions put to a person
    deploys: List[str] = field(default_factory=list)  # "<rule> v<n>: <PR url | error>"
    findings: List[Dict[str, Any]] = field(default_factory=list, repr=False)
    error: Optional[str] = None
    skipped: List[str] = field(default_factory=list)


def _toml_rule(content: Mapping[str, Any]) -> Dict[str, Any]:
    try:
        rule = tomllib.loads(str(content.get("_content") or "")).get("rule")
    except tomllib.TOMLDecodeError:
        return {}
    return rule if isinstance(rule, dict) else {}


def _rule_of(language: str, content: Mapping[str, Any]) -> Dict[str, Any]:
    # A Splunk copy's content is its ESCU YAML as JSON; an Elastic one's is its TOML;
    # a Wazuh one's XML is read by wazuh_shadow from Copy.toml; a Defender one's
    # content is its KQL YAML as JSON.
    if language == "wazuh":
        return {}
    return dict(content) if language in ("splunk", KQL) else _toml_rule(content)


def _copies() -> List[Copy]:
    """Active overlay copies at their latest version, with their current stage."""
    s = DetectionRuleStage
    current = (
        select(s.rule_id, s.stage, s.at)
        .distinct(s.rule_id)
        .order_by(s.rule_id, s.at.desc(), s.id.desc())
        .subquery()
    )
    # A person's hold: the latest row with a 'hold' key, whatever rows follow it.
    hold = (
        select(s.rule_id, s.proof["hold"].astext.label("hold"))
        .where(s.proof.has_key("hold"))
        .distinct(s.rule_id)
        .order_by(s.rule_id, s.at.desc(), s.id.desc())
        .subquery()
    )
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.latest_version,
                DetectionRule.name,
                DetectionRule.language,
                current.c.stage,
                current.c.at,
                hold.c.hold,
                DetectionRuleVersion.checks,
                DetectionRuleVersion.content,
                DetectionRule.native_key,
                DetectionRule.path,
            )
            .join(
                DetectionRuleVersion,
                and_(
                    DetectionRuleVersion.rule_id == DetectionRule.id,
                    DetectionRuleVersion.version == DetectionRule.latest_version,
                ),
            )
            .outerjoin(current, current.c.rule_id == DetectionRule.id)
            .outerjoin(hold, hold.c.rule_id == DetectionRule.id)
            .where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                DetectionRule.language.in_(("elastic", "splunk", WAZUH, KQL, *RUNTIME)),
                DetectionRule.status == "active",
                # A Splunk or Elastic copy always has a stage; a Wazuh one has none.
                or_(current.c.stage.isnot(None), DetectionRule.language == WAZUH),
            )
            .order_by(DetectionRule.id)
        ).all()
    return [
        Copy(
            rid,
            ver,
            name,
            lang,
            stage or "",
            at or NO_STAGE_AT,
            checks or {},
            _rule_of(lang, content or {}),
            key,
            str((content or {}).get("_content") or ""),
            path,
            hold == "true",
        )
        for rid, ver, name, lang, stage, at, hold, checks, content, key, path in rows
    ]


def _elastic_config() -> Optional[Dict[str, Any]]:
    """elastic-siem's resolved config, read as ``sync._sync_elastic`` reads it."""
    from core.config import load_integrations_config
    from core.integrations._base.config import missing, resolve

    integrations = load_integrations_config()
    if not integrations["configured"]:
        return None
    if INTEGRATION not in integrations["enabled_integrations"]:
        return None
    config = resolve(ELASTIC)
    return None if missing(config, "elasticsearch_url") else config


def splunk_instance(rule: Mapping[str, Any]) -> Optional[str]:
    """The Splunk instance id a Splunk copy names in its YAML, or None for base."""
    raw = rule.get("instance")
    if raw is None:
        return None
    val = str(raw).strip()
    return val or None


def _splunk_instance_config(
    instance: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """(config, error) for a named Splunk instance; never falls back to base."""
    from core.config import load_integrations_config
    from core.integrations import integration_bridge_service
    from core.integrations._base.config import resolve

    integrations = load_integrations_config()
    if not integrations["configured"]:
        return None, f"Splunk instance {instance!r} is not configured"
    mapped = integration_bridge_service.instances(integrations["integrations"])
    if mapped.get(instance) != SPLUNK.id:
        return None, f"Splunk instance {instance!r} is not configured"
    if instance not in integrations["enabled_integrations"]:
        return None, f"Splunk instance {instance!r} is disabled"
    config = resolve(SPLUNK, instance)
    if absent := splunk_missing(config):
        return (
            None,
            f"Splunk instance {instance!r} is missing its login ({', '.join(absent)})",
        )
    return config, None


def _splunk_config(instance: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """splunk's (or a named Splunk instance's) resolved config."""
    if instance:
        return _splunk_instance_config(instance)[0]
    from core.config import load_integrations_config
    from core.integrations._base.config import resolve

    integrations = load_integrations_config()
    if not integrations["configured"]:
        return None
    if SPLUNK.id not in integrations["enabled_integrations"]:
        return None
    config = resolve(SPLUNK)
    return None if splunk_missing(config) else config


def handed_off(rule_ids: List[int]) -> Set[int]:
    """Of these overlay rule ids, those an active SIEM copy runs instead.

    That is a Splunk saved search (for a Splunk copy), a Kibana rule (for an
    Elastic one) or a Wazuh manager rule (for a Wazuh one, by its id) linked by
    the sync (same_id / known_name) or an agent to the
    overlay rule, or to an active repo rule of its language carrying its key
    (rule_id). A Splunk copy also matches a repo rule by name, since ESCU links
    by name (known_name); an Elastic copy matches by rule_id only. A Wazuh
    manager rule takes a Wazuh copy over only when it is loaded from Vigil's own
    file for it (vigil_<id>.xml): a customer's file with that id is another rule.
    """
    if not rule_ids:
        return set()
    o, r, s, v = (
        aliased(DetectionRule),
        aliased(DetectionRule),
        aliased(DetectionRule),
        aliased(DetectionRuleVersion),
    )
    vigil_file = func.concat("vigil_", o.native_key, ".xml")
    same_rule = (
        select(r.id)
        .where(
            r.source.startswith(REPO_PREFIX),
            r.status == "active",
            r.language == o.language,
            or_(
                r.native_key == o.native_key,
                and_(o.language == "splunk", r.name == o.name),
            ),
        )
        .correlate(o)
    )
    linked = exists().where(
        s.source
        == case(
            (o.language == "splunk", splunk.SOURCE),
            (o.language == WAZUH, wazuh.SOURCE),
            else_=kibana.SOURCE,
        ),
        s.status == "active",
        s.link_kind.in_(HANDOFF_LINKS),
        or_(s.origin_rule_id == o.id, s.origin_rule_id.in_(same_rule)),
        # Vigil's own file by its exact name, alone or after a directory, as
        # sync.vigil_wazuh_file reads it (no LIKE: "_" would match any one char).
        or_(
            o.language != WAZUH,
            func.regexp_replace(s.path, "^.*/", "") == vigil_file,
        ),
    )
    with get_db_manager().session_scope() as session:
        ids = session.scalars(
            select(o.id)
            .outerjoin(
                v,
                and_(v.rule_id == o.id, v.version == o.latest_version),
            )
            .where(
                o.id.in_(list(rule_ids)),
                # A Splunk copy naming an instance is never handed off to base Splunk.
                ~and_(
                    o.language == "splunk",
                    func.coalesce(func.btrim(v.content["instance"].astext), "") != "",
                ),
                linked,
            )
        ).all()
    return set(ids)


def runnable(rule: Mapping[str, Any]) -> Optional[str]:
    """Why the runner cannot run this Elastic [rule] table, or None when it can."""
    language = rule.get("language")
    if language not in LANGUAGES:
        return (
            f"language {language!r} is not run: write EQL (eql), ES|QL (esql) "
            "or Lucene (lucene)"
        )
    if language != "esql" and not _index(rule):
        return f'an {language} rule needs an index: add index = ["<pattern>"] to [rule]'
    return None


def _index(rule: Mapping[str, Any]) -> str:
    index = rule.get("index") or []
    if isinstance(index, str):
        index = [index]
    return ",".join(p for p in index if isinstance(p, str) and p)


async def _query(
    service: Any, copy: Copy, start: datetime, end: datetime
) -> Tuple[int, List[Dict[str, Any]]]:
    rule = copy.rule
    ts = rule.get("timestamp_override") or "@timestamp"
    window = {ts: {"gte": start.isoformat(), "lt": end.isoformat()}}
    query = str(rule.get("query") or "")
    language = rule["language"]
    if language == "eql":
        return await service.eql_search(_index(rule), query, window, MAX_DOCS)
    if language == "esql":
        return await service.esql_query(query, window)
    return await service.lucene_search(_index(rule), query, window, MAX_DOCS)


async def _splunk_query(
    service: Any, copy: Copy, start: datetime, end: datetime
) -> Tuple[int, List[Dict[str, Any]]]:
    # Epoch ends, not "now": the next run starts where this one ended.
    found = await asyncio.to_thread(
        service.search,
        str(copy.rule.get("search") or ""),
        earliest_time=f"{start.timestamp():.3f}",
        latest_time=f"{end.timestamp():.3f}",
        max_count=MAX_DOCS,
        # Every field, so an exception on one the SPL doesn't name can match.
        all_fields=True,
    )
    # result_count, not event_count: that is events scanned, wrong for
    # transforming SPL. Rows past MAX_DOCS are counted but not fetched.
    rows = found.results[:MAX_DOCS]
    total = max(found.result_count or 0, len(rows))
    return total, [_splunk_doc(row) for row in rows]


def _digest(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:20]


def _splunk_doc(row: Mapping[str, Any]) -> Dict[str, Any]:
    """A result row in the shape of an Elasticsearch hit."""
    if row.get("_cd"):
        # _cd is per bucket; _bkt (index~id~guid) makes it unique across indexes.
        hit_id = ":".join(str(row[k]) for k in ("_bkt", "_cd") if row.get(k))
    elif row.get("_raw") is not None:
        hit_id = _digest([row.get("_raw"), row.get("_time")])
    else:
        hit_id = _digest(row)
    return {"_id": hit_id, "_index": row.get("index"), "_source": dict(row)}


def _doc_id(doc: Mapping[str, Any]) -> str:
    if doc.get("_id"):
        return str(doc["_id"])
    # ES|QL rows carry no _id unless the query asks for METADATA _id.
    return _digest(doc.get("_source"))


def _sample(doc: Mapping[str, Any]) -> Dict[str, Any]:
    source = json.dumps(doc.get("_source"), default=str)
    return {
        "_id": _doc_id(doc),
        "_index": doc.get("_index"),
        "_source": source[:SAMPLE_CHARS],
    }


def _trimmed(days: Dict[str, Any], today: str) -> Dict[str, Any]:
    cutoff = (
        (datetime.fromisoformat(today) - timedelta(days=KEEP_DAYS - 1))
        .date()
        .isoformat()
    )
    return {d: v for d, v in sorted(days.items()) if d >= cutoff}


def _window(copy: Copy, now: datetime) -> Tuple[datetime, datetime]:
    """[start, end) a run searches: from the last window's end to now - LAG."""
    end = now - LAG
    since = (copy.checks.get("runs") or {}).get("last_success")
    start = datetime.fromisoformat(since) if since else end - FIRST_WINDOW
    return start, max(start, end)  # never moves back over a searched window


def _ran(
    checks: Dict[str, Any],
    stage: str,
    end: datetime,
    outcome: Tuple[Optional[int], List[Dict], Optional[str]],
    searched_to: datetime,
    excepted: Optional[Tuple[Dict[str, int], Dict[str, List[str]], int]] = None,
    sampled: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """``checks`` after one run: Runs, and on a pass the stage's per-day hits,
    each exception's per-day matches and, when the run fetched rows, how many
    it dropped and which of its fields none of them carried (``seen``), and
    what they dropped together (``exceptions_seen``): all of a run's rows
    dropped means the copy raised nothing (#3994). A count from the Wazuh
    sandbox's sample carries the sample (``runs.sampled``, #4099)."""
    total, docs, error = outcome
    day = end.date().isoformat()
    runs = dict(checks.get("runs") or {})
    days = dict(runs.get("days") or {})
    tally = dict(days.get(day) or {"pass": 0, "fail": 0})
    if error:
        runs.update(
            result="fail", reason=error, failures=int(runs.get("failures") or 0) + 1
        )
        tally["fail"] += 1
    else:
        runs.update(result="pass", reason=None, failures=0)
        runs["last_success"] = searched_to.isoformat()  # the next window's start
        tally["pass"] += 1
    days[day] = tally
    runs.update(days=_trimmed(days, day), checked_at=end.isoformat())
    if sampled and not error:
        runs["sampled"] = sampled
    elif not error:
        runs.pop("sampled", None)
    out = {**checks, "runs": runs}
    if not error:
        block = dict(checks.get(stage) or {})
        hits = dict(block.get("days") or {})
        hits[day] = int(hits.get(day) or 0) + int(total or 0)
        block["days"] = _trimmed(hits, day)
        # Kept past KEEP_DAYS: when a run last saw a hit, and since when that is counted.
        block.setdefault("last_hit_counted_since", end.isoformat())
        if total:
            block["last_hit_at"] = end.isoformat()
        if stage == "shadow" and docs:
            block["sample"] = [_sample(d) for d in docs[:SAMPLE]]
        out[stage] = block
        if excepted:
            matched, absent, rows = excepted
            counts = dict(checks.get("exceptions") or {})
            for eid, n in matched.items():
                entry = dict(counts.get(eid) or {})
                per_day = dict(entry.get("days") or {})
                per_day[day] = int(per_day.get(day) or 0) + n
                entry["days"] = _trimmed(per_day, day)
                if rows:  # a run with no rows teaches nothing: keep the last one's
                    entry["seen"] = {
                        "rows": rows,
                        "matched": n,
                        "missing": absent.get(eid) or [],
                        "at": end.isoformat(),
                    }
                counts[eid] = entry
            out["exceptions"] = counts
            if rows:
                out["exceptions_seen"] = {
                    "rows": rows,
                    "matched": sum(matched.values()),
                    "ids": [int(e) for e in matched],
                    "at": end.isoformat(),
                }
    return out


# The few fields triage keys on: ECS paths, else Splunk CIM names.
_ENTITY_FIELDS = (
    ("hostnames", ("host", "name"), ("dest", "host")),
    ("usernames", ("user", "name"), ("user",)),
    ("src_ips", ("source", "ip"), ("src_ip", "src")),
    ("dest_ips", ("destination", "ip"), ("dest_ip",)),
)
# The same, as Advanced Hunting's columns name them.
_DEFENDER_ENTITY_FIELDS = {
    "hostnames": ("DeviceName",),
    "usernames": ("AccountName", "InitiatingProcessAccountName"),
    "src_ips": ("LocalIP",),
    "dest_ips": ("RemoteIP",),
}


def _entities(source: Mapping[str, Any], language: str) -> Dict[str, List[str]]:
    """The few fields triage keys on, when the hit has them."""

    def get(*path: str) -> Any:
        value: Any = source
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        return value if value is not None else source.get(".".join(path))

    out: Dict[str, List[str]] = {}
    for key, path, cim in _ENTITY_FIELDS:
        if language == "splunk":
            value = next((source[f] for f in cim if source.get(f)), None)
        elif language == KQL:
            names = _DEFENDER_ENTITY_FIELDS[key]
            value = next((source[f] for f in names if source.get(f)), None)
        else:
            value = get(*path)
        # A multivalue field arrives as a list: keep each usable value (#7441).
        values = value if isinstance(value, (list, tuple)) else [value]
        kept = [str(v) for v in values if isinstance(v, (str, int)) and v != ""]
        if kept:
            out[key] = kept
    return out


def _data_source(copy: Copy) -> str:
    if copy.language == "splunk":
        return splunk_instance(copy.rule) or copy.language
    if copy.language != KQL:
        return copy.language
    sentinel = (copy.path or "").startswith(SENTINEL_FOLDER)
    return "azure_sentinel" if sentinel else "microsoft_defender"


def _finding(copy: Copy, doc: Mapping[str, Any], end: datetime) -> Dict[str, Any]:
    hit_id = _doc_id(doc)
    digest = hashlib.sha256(f"{copy.rule_id}:{hit_id}".encode()).hexdigest()[:32]
    source = doc.get("_source") if isinstance(doc.get("_source"), dict) else {}
    if copy.language == "splunk":
        ts = "_time"
    elif copy.language == KQL:
        ts = "Timestamp"
    else:
        ts = copy.rule.get("timestamp_override") or "@timestamp"
    stamp = source.get(ts) if isinstance(source.get(ts), str) else end.isoformat()
    severity = str(copy.rule.get("severity") or "medium").lower()
    if copy.language == "splunk":
        # Match Splunk alert collection: let a row's own grade override the rule's.
        for key in ("urgency", "severity"):
            raw = _splunk_one(source.get(key))
            if isinstance(raw, str) and (mapped := _SPLUNK_SEVERITY.get(raw.lower())):
                severity = mapped
                break
    # An Elastic copy's TOML note/false_positives; a Splunk ESCU's known_false_positives.
    guide = rule_guide(
        copy.rule.get("note"),
        copy.rule.get("false_positives") or copy.rule.get("known_false_positives"),
    )
    return {
        "finding_id": f"overlay-{digest}",
        "external_id": fit_id("", f"overlay:{copy.rule_id}:{hit_id}", EXTERNAL_ID_MAX),
        "data_source": _data_source(copy),
        "timestamp": stamp,
        "severity": severity,
        "title": str(copy.rule.get("name") or copy.name),
        "description": str(copy.rule.get("description") or "")[:500],
        "entity_context": {
            **_entities(source, copy.language),
            "detection_rule": {"rule_id": copy.rule_id, "version": copy.version},
            **({"rule_guide": guide} if guide else {}),
        },
        "raw_data": dict(doc),  # becomes source_evidence.records
    }


Query = Callable[[Any, Copy, datetime, datetime], Awaitable[Tuple[int, List[Dict]]]]


async def _run_all(
    integration: str,
    service: Any,
    query: Query,
    copies: List[Copy],
    per_hour: int,
    now: datetime,
    report: RolloutReport,
) -> Dict[int, Tuple[Optional[int], List[Dict], Optional[str]]]:
    """(total, docs, error) by rule id, for the copies ``integration``'s budget reached."""
    results: Dict[int, Tuple[Optional[int], List[Dict], Optional[str]]] = {}
    last = search_budget.last_spent(
        integration, [_budget_key(c.rule_id) for c in copies]
    )
    never = datetime.min.replace(tzinfo=timezone.utc)
    order = sorted(copies, key=lambda c: last.get(_budget_key(c.rule_id), never))
    for n, copy in enumerate(order):
        if not search_budget.spend(integration, per_hour, _budget_key(copy.rule_id)):
            report.deferred += len(order) - n
            break
        report.searched += 1
        try:
            total, docs = await query(service, copy, *_window(copy, now))
            results[copy.rule_id] = (total, docs, None)
        except Exception as exc:  # noqa: BLE001 -- the run fails with its message
            results[copy.rule_id] = (None, [], str(exc)[:500] or type(exc).__name__)
    return results


async def _run_elastic(
    config: Mapping[str, Any],
    copies: List[Copy],
    per_hour: int,
    now: datetime,
    report: RolloutReport,
) -> Dict[int, Tuple[Optional[int], List[Dict], Optional[str]]]:
    service = kibana.service_of(config)
    try:
        return await _run_all(
            INTEGRATION, service, _query, copies, per_hour, now, report
        )
    finally:
        await service.close()


def _write_runs(
    copies: List[Copy],
    results: Dict[int, tuple],
    now: datetime,
    excepted: Optional[Dict[int, tuple]] = None,
    sampled: Optional[Dict[int, Dict[str, Any]]] = None,
) -> int:
    """Merge each run into its version's checks; record changed Runs results."""
    from core.detections.inventory.sync import _change, _last_results, _record_changes

    if not results:
        return 0
    stamp = now.isoformat()
    by_id = {c.rule_id: c for c in copies}
    with get_db_manager().session_scope() as session:
        last = _last_results(session, readers.OVERLAY_SOURCE)
        rows = session.execute(
            select(
                DetectionRuleVersion.rule_id,
                DetectionRuleVersion.version,
                DetectionRuleVersion.checks,
            ).where(
                DetectionRuleVersion.rule_id.in_(list(results)),
                DetectionRuleVersion.version.in_(list({c.version for c in copies})),
            )
        ).all()
        changed, changes = [], []
        for rid, ver, checks in rows:
            copy = by_id[rid]
            if ver != copy.version:
                continue
            new = _ran(
                checks or {},
                copy.stage,
                now,
                results[rid],
                _window(copy, now)[1],
                (excepted or {}).get(rid),
                (sampled or {}).get(rid),
            )
            runs = new["runs"]
            before = last.get((rid, "runs"))
            if before != (runs["result"], runs["reason"]):
                changes.append(
                    _change(
                        rid,
                        ver,
                        "runs",
                        before[0] if before else None,
                        runs["result"],
                        runs["reason"],
                    )
                )
            changed.append({"rid": rid, "ver": ver, "new_checks": new})
        if changed:
            session.connection().execute(
                update(DetectionRuleVersion)
                .where(
                    DetectionRuleVersion.rule_id == bindparam("rid"),
                    DetectionRuleVersion.version == bindparam("ver"),
                )
                .values(checks=bindparam("new_checks")),
                changed,
            )
        _record_changes(session, changes, stamp)
    return len(changed)


def _hand_off(copies: List[Copy], now: datetime) -> None:
    """Copies their SIEM runs now stop carrying Runs: a NULL row closes their flag."""
    from core.detections.inventory.sync import (
        _dropped,
        _last_results,
        _record_changes,
        _write_checks,
    )

    if not copies:
        return
    with get_db_manager().session_scope() as session:
        last = _last_results(session, readers.OVERLAY_SOURCE)
        changes, checked = [], []
        for c in copies:
            rows, checks = _dropped(
                c.rule_id,
                c.version,
                c.checks,
                ("runs",),
                last,
                "run by Splunk" if c.language == "splunk" else "run by Kibana",
            )
            changes += rows
            if checks != c.checks:
                checked.append((c.rule_id, c.version, checks))
        _write_checks(session, checked)
        _record_changes(session, changes, now.isoformat())


def _held(copies: List[Copy]) -> List[Tuple[Copy, str]]:
    """Copies Sees says sit on an index Vigil's user can't read, with its reason."""
    return [
        (c, str(sees_.get("reason") or "Vigil's user cannot read its index"))
        for c in copies
        if (sees_ := c.checks.get("sees") or {}).get("unreadable")
        and sees_.get("result") == "unknown"
    ]


def _write_unrunnable(copies: List[Tuple[Copy, str]], now: datetime) -> int:
    """checks['runs'] unknown for copies the runner cannot run, once per reason.

    Its other fields stay: last_success is where a held copy resumes."""
    results = {
        (c.rule_id, c.version): {
            **(c.checks.get("runs") or {}),
            "result": "unknown",
            "reason": why,
        }
        for c, why in copies
        if (c.checks.get("runs") or {}).get("reason") != why
    }
    return (
        sees.write_check("runs", results, source=readers.OVERLAY_SOURCE)
        if results
        else 0
    )


def _sensor_resolved(
    session: Any, since: datetime, copies: List[Copy]
) -> Dict[Tuple[int, int], List[str]]:
    """Ids of the findings stored since ``since`` (naive UTC) that resolve to each
    copy's (rule id, version), through the one resolver; emulated ones left out.
    Only findings naming one of their keys (a Tetragon one's name after its
    namespace) are read, so other sensor rules' alerts are never resolved."""
    keys = {(c.rule_id, c.version) for c in copies}
    names = {n for c in copies for n in (c.key, c.key.rsplit("/", 1)[-1]) if n}
    if not keys or not names:
        return {}
    found = accurate._findings(
        session,
        Finding.entity_context[catalog.SENSOR_RULE]["name"].astext.in_(names),
        Finding.emulation.is_(None),
        Finding.created_at >= since,
        sources=None,
    )
    out: Dict[Tuple[int, int], List[str]] = {}
    for fid, rule in catalog.resolve_findings(session, found, full=False).items():
        key = (rule.get("rule_id"), rule.get("version"))
        if rule.get("resolved") and key in keys:
            out.setdefault(key, []).append(fid)
    return out


def _naive(at: datetime) -> datetime:
    return at.astimezone(timezone.utc).replace(tzinfo=None)


def _noise(session: Any, copy: Copy) -> Tuple[int, int]:
    """(findings naming the version since it went live, how many were judged not real).
    A runtime copy's findings name no rule: they are the ones resolving to it."""
    since = _naive(copy.stage_at)
    if copy.language in RUNTIME:
        key = (copy.rule_id, copy.version)
        ids = _sensor_resolved(session, since, [copy]).get(key, [])
        if not ids:
            return 0, 0
        named = Finding.finding_id.in_(ids)
    else:
        named = Finding.entity_context["detection_rule"].contains(
            {"rule_id": copy.rule_id, "version": copy.version}
        )
    found = accurate.verdicts(session, named, Finding.created_at >= since)
    noise = sum(1 for v in found.values() if v is not None and not v[0])
    return len(found), noise


def accepted_unproven(
    session: Any, keys: Iterable[Tuple[int, int]]
) -> Dict[Tuple[int, int], Dict[str, Any]]:
    """A person's acceptance of each of these runtime copy versions unproven, as its
    proposal recorded it (``proposals.accept_unproven``): the latest one stands."""
    from core.storage.models import DetectionProposalEvent as Event

    wanted = set(keys)
    if not wanted:
        return {}
    out: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for evidence, at in session.execute(
        select(Event.evidence, Event.at)
        .where(Event.evidence["step"].astext == ACCEPT_STEP)
        .order_by(Event.id)
    ):
        given = evidence.get("accepted_unproven") or {}
        for t in given.get("targets") or ():
            key = (t.get("rule_id"), t.get("version"))
            if key in wanted:
                out[key] = {
                    "by": given.get("by"),
                    "reason": given.get("reason"),
                    "at": at.isoformat(),
                }
    return out


ACCEPT_STEP = "accept_unproven"


def emulation_gap() -> Optional[str]:
    """Why no emulation can prove a runtime copy now (no emulator bound, no host
    listed for emulation), or None when one could."""
    from core.integrations import bindings
    from core.response.emulation import read_emulation

    try:
        if not bindings.emulators():
            return NO_EMULATOR
    except Exception as exc:  # noqa: BLE001 -- only the reason's wording waits on it
        logger.warning("detection rules: emulator bindings unread: %s", exc)
        return None
    return None if read_emulation().hosts else NO_HOST


def _count_sensor(copies: List[Copy], now: datetime) -> None:
    """Write each runtime copy's per-day findings since its stage began into
    checks[stage]['days'] (``_trimmed``), and onto the copy for ``_due``."""
    if not copies:
        return
    today = now.date().isoformat()
    floor = now - timedelta(days=KEEP_DAYS)
    with get_db_manager().session_scope() as session:
        since = min(max(c.stage_at, floor) for c in copies)
        found = _sensor_resolved(session, _naive(since), copies)
        ids = [f for fids in found.values() for f in fids]
        stored = dict(
            session.execute(
                select(Finding.finding_id, Finding.created_at).where(
                    Finding.finding_id.in_(ids)
                )
            ).all()
            if ids
            else ()
        )
        changed = []
        for c in copies:
            began = _naive(c.stage_at)
            days: Dict[str, int] = {}
            for fid in found.get((c.rule_id, c.version), ()):
                if (at := stored.get(fid)) is not None and at >= began:
                    day = at.date().isoformat()
                    days[day] = days.get(day, 0) + 1
            block = dict(c.checks.get(c.stage) or {})
            first = began.date().isoformat()
            # Days before the stage began keep what was counted then.
            kept = {d: n for d, n in (block.get("days") or {}).items() if d < first}
            block["days"] = _trimmed({**kept, **days}, today)
            if block == (c.checks.get(c.stage) or {}):
                continue
            c.checks = {**c.checks, c.stage: block}
            changed.append(
                {"rid": c.rule_id, "ver": c.version, "patch": {c.stage: block}}
            )
        if changed:
            # Only the stage's key: a Caught or lint result written meanwhile stays.
            checks = DetectionRuleVersion.checks
            session.connection().execute(
                update(DetectionRuleVersion)
                .where(
                    DetectionRuleVersion.rule_id == bindparam("rid"),
                    DetectionRuleVersion.version == bindparam("ver"),
                )
                .values(
                    checks=func.coalesce(checks, cast({}, JSONB)).op("||")(
                        bindparam("patch", type_=JSONB)
                    )
                ),
                changed,
            )


def _week(now: datetime, days: int = DEFAULT_LIMITS.shadow_days) -> List[str]:
    return [(now - timedelta(days=i)).date().isoformat() for i in range(days)]


def shown_to_fire(
    checks: Mapping[str, Any], language: str, shadow_hits: int = 0
) -> Optional[str]:
    """How the version was shown to fire, or None when it never was: its save-time
    run in its SIEM returned a named attack event (``save_proof``), or it alerted
    on a proven attack step (``caught``). A Wazuh copy has no save-time run, so
    a hit in Vigil's own archive searches in shadow counts for it."""
    replay = checks.get("replay") or {}
    if replay.get("result") == "pass" and replay.get("source") == "siem":
        return "caught the named attack events in its SIEM at save"
    if (checks.get("caught") or {}).get("result") == "pass":
        return "alerted on a proven attack step"
    if language == WAZUH and shadow_hits > 0:
        return "matched archived events in shadow"
    return None


KEPT_HELD = "held in shadow"


def kept_hold(checks: Mapping[str, Any], language: str) -> Optional[str]:
    """Why a shadow Splunk or Elastic copy is held: every event kept from its save
    proof is dropped by its exceptions. None when it is not held."""
    kept = checks.get("kept") or {}
    if language not in VIGIL_RUNS or kept.get("result") != "fail":
        return None
    why = kept.get("reason") or "its kept proof events are all dropped"
    return f"{KEPT_HELD}: {why}"


def unproven(
    language: str,
    checks: Mapping[str, Any],
    days: List[str],
    accepted: bool = False,
    gap: Optional[str] = None,
) -> Optional[str]:
    """Why a shadow copy is not shown to fire (``shown_to_fire``) or is held by its
    kept proof (``kept_hold``), for the rule listing, or None when neither: counted
    on the same shadow hits over ``days`` that ``_due`` reads. A runtime copy is
    proven only by emulation or a person's acceptance (``accepted``); unproven, it
    says why: ``gap`` (``emulation_gap``), its last Caught miss, or no step yet."""
    if language not in UNPROVEN:
        return None
    if language in RUNTIME:
        if accepted or shown_to_fire(checks, language):
            return None
        caught = checks.get("caught") or {}
        missed = caught.get("reason") if caught.get("result") == "fail" else None
        return f"{NOT_PROVEN}: {gap or missed or NO_STEP}"
    if held := kept_hold(checks, language):
        return held
    hit_days = (checks.get("shadow") or {}).get("days") or {}
    hits = sum(int(hit_days.get(d) or 0) for d in days)
    return None if shown_to_fire(checks, language, hits) else UNPROVEN[language]


def _due(
    session: Any,
    copy: Copy,
    now: datetime,
    live_24h: int,
    limits: RolloutLimits = DEFAULT_LIMITS,
) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    """(stage, reason, proof) of the move due for ``copy``, or None.

    ``limits`` are the stored rollout limits; the sweep reads them once per run.
    """
    runs = copy.checks.get("runs") or {}
    sees_check = copy.checks.get("sees") or {}
    seen = {
        k: sees_check.get(k) for k in ("result", "reason", "data_source", "checked_at")
    }
    since = copy.stage_at.isoformat()
    lint = copy.checks.get("lint") or {}
    if lint.get("result") == "fail":  # a version sync never got to turn off
        from core.detections.inventory.sync import _lint_off

        return ("off", *_lint_off(lint))
    if copy.stage == "shadow":
        failures = int(runs.get("failures") or 0)
        if failures >= OFF_AFTER_FAILURES:
            return (
                "off",
                f"{failures} failed runs in a row",
                {"failures": failures, "last_reason": runs.get("reason")},
            )
        if copy.held:  # a person's Revert stands until a person releases it
            return None
        if kept_hold(copy.checks, copy.language):  # its exceptions drop its proof
            return None
        if now - copy.stage_at < timedelta(days=limits.shadow_days):
            return None
        week = _week(now, limits.shadow_days)
        run_days = runs.get("days") or {}
        hit_days = (copy.checks.get("shadow") or {}).get("days") or {}
        days = {
            d: {
                "hits": int(hit_days.get(d) or 0),
                "pass": int((run_days.get(d) or {}).get("pass") or 0),
                "fail": int((run_days.get(d) or {}).get("fail") or 0),
            }
            for d in week
        }
        sensor = copy.language in RUNTIME  # its sensor runs it: no Runs, no Sees
        if sensor:
            days = {d: {"hits": v["hits"]} for d, v in days.items()}
        elif any(v["pass"] == 0 or v["fail"] for v in days.values()):
            return None
        if any(v["hits"] > limits.max_hits_per_day for v in days.values()):
            return None
        if not sensor and seen.get("result") != "pass":  # its data must arrive
            return None
        if not _linted(copy):  # no result yet: the next sync lints it
            return None
        fired = shown_to_fire(
            copy.checks, copy.language, sum(v["hits"] for v in days.values())
        )
        if fired is None and sensor and copy.accepted:
            fired = (
                f"was accepted unproven by {copy.accepted.get('by')}: "
                f"{copy.accepted.get('reason')}"
            )
        if fired is None:  # quiet is not proof: it may match nothing at all
            return None
        if live_24h >= limits.live_per_day:
            return None
        if sensor:
            return (
                "live",
                f"{limits.shadow_days} days in shadow, no day above "
                f"{limits.max_hits_per_day} findings, lint passed, and it {fired}",
                {
                    "shadow_since": since,
                    "days": days,
                    "max_hits_per_day": max(v["hits"] for v in days.values()),
                    "live_rows_last_24h": live_24h,
                    "lint": lint,
                    "fired": fired,
                    **({"accepted_unproven": copy.accepted} if copy.accepted else {}),
                },
            )
        return (
            "live",
            f"{limits.shadow_days} days in shadow, every day's runs passed, no day "
            f"above {limits.max_hits_per_day} hits, Sees and lint passed, "
            f"and it {fired}",
            {
                "shadow_since": since,
                "days": days,
                "max_hits_per_day": max(v["hits"] for v in days.values()),
                "live_rows_last_24h": live_24h,
                "sees": seen,
                "lint": lint,
                "fired": fired,
            },
        )
    # live: only what happened since it went live counts.
    start = copy.stage_at.date().isoformat()
    hit_days = {
        d: n
        for d, n in ((copy.checks.get("live") or {}).get("days") or {}).items()
        if d >= start
    }
    loud = {d: n for d, n in hit_days.items() if n > limits.max_hits_per_day}
    if loud:
        return (
            "shadow",
            f"a live day above {limits.max_hits_per_day} hits",
            {"live_since": since, "loud_days": loud},
        )
    if seen["result"] == "fail" and copy.language not in RUNTIME:  # lost data
        return (
            "shadow",
            f"Sees: {seen['reason'] or 'fail'}",
            {"live_since": since, "sees": seen},
        )
    total, noise = _noise(session, copy)
    if total >= REVERT_MIN_FINDINGS and noise >= total * REVERT_NOISE_SHARE:
        return (
            "shadow",
            f"{noise} of {total} findings judged not real",
            {"live_since": since, "findings": total, "noise": noise},
        )
    return None


# Switch-offs Vigil proposes (#6785): at most this many a day, asked and applied
# together. Vigil's own off rows carry SWITCH_OFF in their proof, so they count.
SWITCH_OFF_PER_DAY = 5
SWITCH_OFF = "switch_off"


@dataclass
class SwitchOff:
    copy: Copy
    kind: str  # "no_evidence" or "overlap"
    reason: str
    proof: Dict[str, Any]
    key: str  # the approval's idempotency key
    techniques: List[str]


def _jewel_paths_held() -> bool:
    """Whether a switch-off of a copy declaring a crown-jewel path technique
    waits for a person even above Assist: the crown-jewel hold is on and the
    declared site has a crown jewel with ``administered_by``. A site that can't
    be read holds."""
    from core import site
    from core.response.ceiling import try_read_stored_ceiling

    held = try_read_stored_ceiling()
    if held is None or not held[0].hold_crown_jewels:
        return held is None
    try:
        row = site.applied_site(strict=True)
    except Exception:  # noqa: BLE001 -- no answer is not permission
        return True
    jewels = (row.get("items") or {}).get("crown_jewels") or []
    return site.declared(row) and any(j.get("administered_by") for j in jewels)


def _real_share(
    session: Any, rule_id: int, version: Any, checks: Mapping[str, Any]
) -> Optional[float]:
    """The share of the version's findings judged real, emulated findings left
    out: Accurate's stored counts, which it keeps for SIEM rules only, else
    judged as Accurate judges (``accurate.verdicts``) from the findings naming
    an overlay copy's version. None while fewer than ``accurate.MIN_JUDGED``."""
    acc = checks.get("accurate") or {}
    if "judged" in acc:
        real, judged = acc.get("real"), acc.get("judged")
    else:
        found = accurate.verdicts(
            session,
            Finding.entity_context["detection_rule"].contains(
                {"rule_id": rule_id, "version": version}
            ),
            Finding.emulation.is_(None),
        )
        said = [v[0] for v in found.values() if v is not None]
        real, judged = sum(said), len(said)
    if type(real) is not int or type(judged) is not int:
        return None
    return real / judged if judged >= accurate.MIN_JUDGED else None


def _judged_real(session: Any, copy: Copy, since: datetime) -> bool:
    """Whether a finding of the version, not explained by an emulated step, was
    judged real since ``since``."""
    found = accurate.verdicts(
        session,
        Finding.entity_context["detection_rule"].contains(
            {"rule_id": copy.rule_id, "version": copy.version}
        ),
        Finding.created_at >= since.astimezone(timezone.utc).replace(tzinfo=None),
        Finding.emulation.is_(None),
    )
    return any(v is not None and v[0] for v in found.values())


def _listing_rows(max_days: int) -> Dict[int, Dict[str, Any]]:
    """Every listed copy's health row by rule id, from the listing's own builder."""
    from core.detections.inventory import catalog

    built = catalog._listing_now(max_days)
    return {
        row["rule_id"]: row
        for rows in built["by_state"].values()
        for _tool, _hay, row in rows
    }


def _switch_off_history(session: Any) -> Tuple[List[Any], List[Any]]:
    """(every switch_off_rule request, every off row tagged SWITCH_OFF): what was
    asked, declined or applied before, and what the daily cap counts."""
    from core.response.approval_service import ActionType
    from core.storage.models import ApprovalAction

    requests = session.execute(
        select(
            ApprovalAction.target,
            ApprovalAction.status,
            ApprovalAction.idempotency_key,
            ApprovalAction.parameters,
            ApprovalAction.created_at,
            ApprovalAction.approved_at,
        ).where(ApprovalAction.action_type == ActionType.SWITCH_OFF_RULE.value)
    ).all()
    s = DetectionRuleStage
    offs = session.execute(
        select(s.rule_id, s.version, s.actor, s.proof, s.at).where(
            s.stage == "off", s.proof.has_key(SWITCH_OFF)
        )
    ).all()
    return requests, offs


def _switched_on(session: Any, offs: List[Any]) -> Dict[Tuple[int, Any], Any]:
    """When each of Vigil's switch-off rows was undone: the first stage row of
    its rule after it (a person switching it back on); absent while still off."""
    s = DetectionRuleStage
    later: Dict[int, List[Any]] = {}
    for rid, at in session.execute(
        select(s.rule_id, s.at).where(s.rule_id.in_({o.rule_id for o in offs}))
    ):
        later.setdefault(rid, []).append(at)
    return {
        (o.rule_id, o.at): min(at for at in later.get(o.rule_id, []) if at > o.at)
        for o in offs
        if any(at > o.at for at in later.get(o.rule_id, []))
    }


def _switch_offs(
    session: Any,
    copies: List[Copy],
    listing: Mapping[int, Mapping[str, Any]],
    checks_of: Mapping[int, Mapping[str, Any]],
    now: datetime,
    max_days: int,
) -> List[SwitchOff]:
    """The switch-offs due, in rule order, no more than today's cap allows: a Splunk or Elastic copy in shadow or live, not held, whose listing
    row reads no_evidence with a miss inside the proof age, or a live one whose
    steps another running rule caught too (epic #6762, decision 4)."""
    from core.detections.inventory.catalog import CANT_FIRE, OVERLAY, _when

    requests, offs = _switch_off_history(session)
    day = now - timedelta(hours=24)
    used = sum(1 for r in requests if _when(r.created_at) >= day) + sum(
        1 for o in offs if o.actor == "system" and _when(o.at) >= day
    )
    left = max(SWITCH_OFF_PER_DAY - used, 0)
    if not left:
        return []
    since = now - timedelta(days=max_days)
    asked = {r.idempotency_key for r in requests if r.status != "failed"} | {
        (o.proof or {}).get("key") for o in offs
    }
    waiting = {r.target for r in requests if r.status in ("pending", "approved")}
    # When each version's no-evidence switch-off was last declined: a person's
    # no, or a person switching it back on after Vigil's own off.
    declined: Dict[Tuple[int, Any], datetime] = {}

    def saw(rule_id: int, version: Any, at: Any) -> None:
        when = _when(at)
        if when and when > declined.get((rule_id, version), NO_STAGE_AT):
            declined[(rule_id, version)] = when

    for r in requests:
        params = r.parameters or {}
        if r.status == "rejected" and params.get("kind") == "no_evidence":
            saw(int(r.target), params.get("version"), r.approved_at or r.created_at)
    # Vigil's own off stands as the decline once a person switches it back on.
    undone = _switched_on(session, offs)
    for o in offs:
        if (o.proof or {}).get(SWITCH_OFF) == "no_evidence":
            saw(o.rule_id, o.version, undone.get((o.rule_id, o.at)) or o.at)

    out: List[SwitchOff] = []
    kept: Set[int] = set()
    for copy in copies:
        row = listing.get(copy.rule_id)
        if (
            copy.language not in VIGIL_RUNS
            or copy.stage not in ("shadow", "live")
            or copy.held
            or copy.rule_id in kept
            or str(copy.rule_id) in waiting
            or row is None
            or row.get("version") != copy.version  # the listing is a sync behind
        ):
            continue
        techniques = list(row.get("techniques") or [])
        found = None
        evidence = row.get("evidence") or {}
        facts = evidence.get("facts") or {}
        miss = _when(facts.get("miss_at"))
        if evidence.get("state") == "no_evidence" and miss and miss >= since:
            key = f"switch-off-rule:{copy.rule_id}:v{copy.version}:miss:{facts['miss_at']}"
            no = declined.get((copy.rule_id, copy.version))
            if key not in asked and (
                no is None or (miss > no and now - no >= timedelta(days=max_days))
            ):
                found = SwitchOff(
                    copy,
                    "no_evidence",
                    # The listing's own words: what it lacks, then the miss.
                    str(evidence.get("reason") or "No evidence in the proof age."),
                    {SWITCH_OFF: "no_evidence", "key": key, "evidence": evidence},
                    key,
                    techniques,
                )
        # A shadow copy cites nothing, so only a live one overlaps.
        pairs = row.get("overlaps") or [] if copy.stage == "live" else []
        for entry in pairs if found is None else []:
            other = listing.get(entry.get("rule_id"))
            relation = entry.get("relation")
            if other is None or relation not in ("inside", "same"):
                continue
            if (
                other["rule_id"] in {o.copy.rule_id for o in out}
                or other.get("status") != "active"
                or other.get("stage") == "off"
                or str(other["rule_id"]) in waiting  # its own switch-off is asked
                or other.get("health") in CANT_FIRE
                or not set(techniques) <= set(other.get("techniques") or [])
            ):
                continue
            judged = ""
            if relation == "same":
                mine = _real_share(session, copy.rule_id, copy.version, copy.checks)
                theirs = _real_share(
                    session,
                    other["rule_id"],
                    other.get("version"),
                    checks_of.get(other["rule_id"]) or {},
                )
                if mine is None or theirs is None or mine >= theirs:
                    continue
                judged = (
                    f", and a lower share of its findings judged real "
                    f"({mine:.0%} against {theirs:.0%})"
                )
            key = (
                f"switch-off-rule:{copy.rule_id}:v{copy.version}:overlap:"
                f"{other['rule_id']}:v{other.get('version')}"
            )
            if key in asked:
                continue
            if _judged_real(session, copy, since):
                break  # it found something real on its own: keep it
            found = SwitchOff(
                copy,
                "overlap",
                f"Covered by {other.get('name')} (rule {other['rule_id']} "
                f"v{other.get('version')}"
                f"{', a Vigil copy' if other.get('tool') == OVERLAY else ''}): it was "
                f"cited on every emulated step this rule was ({entry.get('steps')} "
                f"steps over {entry.get('runs')} runs) and declares all its "
                f"techniques{judged}. No finding of this rule was judged real within "
                f"{max_days} days.",
                {
                    SWITCH_OFF: "overlap",
                    "key": key,
                    "overlap": {**entry, "version": other.get("version")},
                },
                key,
                techniques,
            )
            break
        if found is not None:
            out.append(found)
            if found.kind == "overlap":
                kept.add(found.proof["overlap"]["rule_id"])
            if len(out) >= left:
                break
    return out


def _stopped() -> bool:
    from core.response.ceiling import try_read_stored_ceiling

    held = try_read_stored_ceiling()
    return held is None or held[0].stopped


def _asks_first() -> bool:
    """Whether the fleet is on Assist: a promotion or deploy PR waits for a
    person. An unreadable ceiling asks too; ``_stopped`` already holds that."""
    from core.response.ceiling import REVERSIBLE, effective_act, try_read_stored_ceiling

    held = try_read_stored_ceiling()
    return held is None or not effective_act(held[0], REVERSIBLE)


def sweep(now: datetime, report: RolloutReport) -> None:
    """Write a stage row for each move due, unless Stop is set. Under Assist a
    promotion to live is put to a person instead, and no deploy PR opens."""
    from core.detections.inventory import coverage
    from core.detections.inventory.rollout_approval import withdraw_promotions
    from core.detections.inventory.sync import _insert_stages, _stage_row

    every = _copies()
    # A runtime copy is its sensor's to run: the sweep counts its sensor's
    # findings and moves it, and opens its deploy PR; it is never switched off.
    sensor = [
        c for c in every if c.language in RUNTIME and c.stage in ("shadow", "live")
    ]
    every = [c for c in every if c.language not in RUNTIME]
    moving = sensor  # runtime copies the sweep may move: counted this sweep
    try:  # its own step: a failed count leaves the SIEM copies' moves and PRs
        _count_sensor(sensor, now)
    except Exception as exc:  # noqa: BLE001 -- counted again next sweep
        logger.warning("detection rules: counting sensor findings failed: %s", exc)
        moving = []
    copies = [c for c in every if c.stage in ("shadow", "live")]
    # A handed-off copy keeps its stage: Vigil no longer runs it.
    skip = handed_off([c.rule_id for c in copies])
    copies = [c for c in copies if c.rule_id not in skip]
    stopped = _stopped()
    asks = not stopped and _asks_first()
    limits = read_limits()  # every run, so an edit shows at the next sweep
    # The listing's rows, evidence and overlaps as the Rules page reads them:
    # outside the transaction, as the listing takes its own session.
    try:
        listing = {} if stopped else _listing_rows(limits.caught_max_days)
    except Exception as exc:  # noqa: BLE001 -- only switch-offs wait for it
        logger.warning("detection rules: listing unread, no switch-offs: %s", exc)
        listing = {}
    targets = _deploy_targets()
    # Off disk before the transaction: a read must not roll back stage rows.
    _read_overlay_files(
        [
            c
            for c in copies + sensor
            if c.stage in ("shadow", "live") and targets.get(c.language)
        ]
    )
    with get_db_manager().session_scope() as session:
        live_24h = session.scalar(
            select(func.count())
            .select_from(DetectionRuleStage)
            .where(
                DetectionRuleStage.stage == "live",
                DetectionRuleStage.at >= now - timedelta(hours=24),
            )
        )
        rows, live = [], [c for c in copies if c.stage == "live"]
        asking: List[Tuple[Copy, str, Dict[str, Any]]] = []
        accepted = accepted_unproven(
            session, [(c.rule_id, c.version) for c in moving if c.stage == "shadow"]
        )
        for c in moving:
            c.accepted = accepted.get((c.rule_id, c.version))
        for copy in copies + moving:
            due = _due(session, copy, now, live_24h, limits)
            if due is None:
                continue
            stage, reason, proof = due
            if stopped:
                report.held += 1
                continue
            if asks and stage == "live":
                asking.append((copy, reason, proof))
                continue
            rows.append(
                {
                    **_stage_row(copy.rule_id, copy.version, stage, reason),
                    "proof": proof,
                }
            )
            report.moves.append(
                f"{copy.rule_id} v{copy.version}: {copy.stage} -> {stage}"
            )
            live_24h += stage == "live"
            if copy.language in RUNTIME:
                pass  # its deploy PR is opened below whatever its stage
            elif stage == "live":
                live.append(copy)
            elif copy.stage == "live":
                live.remove(copy)
        switching: List[SwitchOff] = []
        if not stopped:
            moved = {r["rule_id"] for r in rows} | {c.rule_id for c, _r, _p in asking}
            due_offs = _switch_offs(
                session,
                [c for c in copies if c.rule_id not in moved],
                listing,
                {c.rule_id: c.checks for c in every},
                now,
                limits.caught_max_days,
            )
            jewels = None
            for off in due_offs:
                if not asks and jewels is None:
                    jewels = _jewel_paths_held()
                path = set(off.techniques) & set(coverage.PATH_TECHNIQUES)
                if asks or (jewels and path):
                    if not asks:
                        off.reason += (
                            f" Asked because it declares {', '.join(sorted(path))}, "
                            "a way in to a declared crown jewel, and the crown-jewel "
                            "hold is on."
                        )
                    switching.append(off)
                    continue
                copy = off.copy
                rows.append(
                    {
                        **_stage_row(copy.rule_id, copy.version, "off", off.reason),
                        "proof": off.proof,  # no hold: switching it on undoes it
                    }
                )
                withdraw_promotions(
                    session, copy.rule_id, ("system", "system"), off.reason
                )
                report.moves.append(
                    f"{copy.rule_id} v{copy.version}: {copy.stage} -> off"
                )
                if copy.stage == "live":
                    live.remove(copy)
        if rows:
            _insert_stages(session, rows, {c.rule_id: c.stage for c in copies + sensor})
    if asking or switching:
        # After the transaction: a request writes the audit trail in sessions of
        # its own, which must not wait on this one's trail lock.
        from core.detections.inventory import rollout_approval

        for copy, reason, proof in asking:
            if rollout_approval.request_promotion(copy, reason, proof):
                report.asked.append(f"{copy.rule_id} v{copy.version}")
        for off in switching:
            if rollout_approval.request_switch_off(
                off.copy, off.kind, off.reason, off.proof, off.key
            ):
                report.asked.append(
                    f"{off.copy.rule_id} v{off.copy.version}: switch off"
                )
    # After the stage rows commit: a PR that fails leaves the promotion standing,
    # and the next sweep is its retry.
    if stopped:
        return
    if asks:
        # Only a person's yes opens a PR: approved promotions and deploys are
        # carried out here, which also retries one that failed.
        from core.detections.inventory import rollout_approval

        rollout_approval.carry_out_approved(report)
    else:
        from core.detections.inventory import rollout_approval
        from core.response.approval_service import ActionType

        # A crown-jewel switch-off is still asked above Assist: carry out its yes.
        rollout_approval.carry_out_approved(report, (ActionType.SWITCH_OFF_RULE,))
        # A live copy promoted before lint gated it waits for a lint pass.
        _deploy([c for c in live if _linted(c)], targets, now, report)
    # A runtime copy's PR opens in shadow, so needs no approval: it is the person's review.
    _deploy([c for c in sensor if _linted(c)], targets, now, report)
    try:  # its own step: a failure here leaves the promotions and deploys
        _withdraw(_left_live(), targets, now, report)
    except Exception as exc:  # noqa: BLE001 -- retried next sweep
        logger.warning("detection rules: closing left-live deploy PRs failed: %s", exc)
        report.deploys.append(f"closing deploy PRs failed: {exc}")
    try:  # its own step too: only what the listing says of a waiting copy
        _watch_waiting_prs(copies, targets, now)
    except Exception as exc:  # noqa: BLE001 -- read again next sweep
        logger.warning("detection rules: reading waiting deploy PRs failed: %s", exc)


def _linted(copy: Copy) -> bool:
    """Whether the copy's current version has a lint pass recorded."""
    return (copy.checks.get("lint") or {}).get("result") == "pass"


def _deploy_targets() -> Dict[str, Dict[str, Any]]:
    """Each format's deploy target, read before the stage transaction opens."""
    from core.detections.detection_rules_service import (
        DEPLOY_FORMATS,
        read_deploy_target,
    )

    targets = {}
    for fmt in DEPLOY_FORMATS:
        try:
            target = read_deploy_target(fmt)
        except (
            Exception
        ) as exc:  # noqa: BLE001 -- an unread target must not hold a promotion
            logger.warning("detection rules: %s deploy target unread: %s", fmt, exc)
            continue
        if target:
            targets[fmt] = target
    return targets


def _read_overlay_files(copies: List[Copy]) -> None:
    """Fill each Splunk or runtime copy's ``toml`` with its overlay YAML file as
    stored: their content is the parsed YAML, not the file."""
    from core.config import vigil_path

    root = vigil_path("detections", readers.OVERLAY_ID)
    for copy in copies:
        if copy.language not in ("splunk", *RUNTIME):
            continue
        try:
            # Bytes as stored: read_text would rewrite CRLF line ends.
            copy.toml = (root / copy.path).read_bytes().decode() if copy.path else ""
        except (OSError, UnicodeDecodeError) as exc:
            logger.warning(
                "detection rules: overlay file of rule %s unread: %s", copy.rule_id, exc
            )
        if not copy.toml:
            logger.warning(
                "detection rules: rule %s has no overlay file; no deploy PR",
                copy.rule_id,
            )


DEPLOY_TIMEOUT = github_rest.TIMEOUT
# After a failed write, how long to look again for a PR a raced call opened.
RACE_WAITS = (0.0, 1.0, 2.0)

# (pattern on the recorded error, what a person can do about it), first match wins.
_PLAIN = (
    (
        r"no GitHub token",
        "No GitHub token. Add one to the GitHub integration in Settings.",
    ),
    (
        r"only GitHub",
        "Not a GitHub repo. Choose a github.com or GitHub Enterprise repo.",
    ),
    (
        r": 401\b",
        "Token not accepted. Check the GitHub integration's token.",
    ),
    (
        r": 403\b",
        "Token can't write here. Give it access to contents and pull requests.",
    ),
    (
        r": 404\b",
        "Repo not found. Check the deploy target's URL.",
    ),
    (
        r": 422\b",
        "GitHub refused the PR. Try again; if it repeats, check the repo.",
    ),
    (r": 5\d\d\b", "GitHub error. Try again."),
    (
        r"Timeout|ConnectError|could not be reached|Name or service",
        "GitHub didn't answer. Try again.",
    ),
)


def plain_deploy_error(error: str) -> str:
    """What a person can do about a recorded deploy error; the raw line stays alongside."""
    for pattern, said in _PLAIN:
        if re.search(pattern, error or ""):
            return said
    return "Couldn't open the PR. Try again."


def _deploy(
    copies: List[Copy],
    targets: Mapping[str, Dict[str, Any]],
    now: datetime,
    report: RolloutReport,
    actor: str = "system",
    again: Optional[Mapping[int, str]] = None,
) -> Dict[int, Dict[str, Any]]:
    """Open a PR for each live copy whose format has a target and whose current
    version has none recorded yet (nor its file already on the default branch);
    record each outcome in checks['deploy'], with a config-trail row as
    ``actor``, and return them by rule id. ``again``: copies a person deploys
    again because the PR recorded for this version (the value) was closed
    unmerged; each gets a new PR, and its trail row names the closed one."""
    again = again or {}
    pending = [
        c
        for c in copies
        if not (c.language == "splunk" and splunk_instance(c.rule))
        and targets.get(c.language)
        and c.toml  # a Splunk copy whose file went unread has nothing to add
        and (_deploy_due(c) or c.rule_id in again)
    ]
    outcomes: Dict[int, Dict[str, Any]] = {}
    if not pending:
        return outcomes
    from core.detections.detection_rules_service import (
        deploy_host_refused,
        deploy_subdirectory_refused,
    )

    # Asked outside the session: it may call the manager.
    v5 = any(c.language == WAZUH for c in pending) and wazuh.is_v5()
    with get_db_manager().session_scope() as session:
        excepted = {c.rule_id: exceptions.listed(session, c.rule_id) for c in pending}
        refusals = {
            c.rule_id: _wazuh_refused(session, c, v5)
            for c in pending
            if c.language == WAZUH
        }
    for copy in pending:
        if _stopped():  # Stop set mid-pass: the rest wait for the sweep after it lifts
            return outcomes
        target = targets[copy.language]
        outcome: Dict[str, Any] = {"version": copy.version, "at": now.isoformat()}
        if copy.language == WAZUH and copy.stage != "live":
            outcome["note"] = UNTESTED  # in checks['deploy'] and its trail row
        if copy.rule_id in again:
            outcome["again_after"] = again[copy.rule_id]  # the PR closed unmerged
        try:
            # Again here, not only when the target was set: a hand-edited file
            # must not send the GitHub token to a GitLab or Bitbucket host, nor
            # write outside the repo through a '..' subdirectory.
            refused = deploy_host_refused(target) or deploy_subdirectory_refused(target)
            if refused:
                raise RuntimeError(f"{target.get('git_url')}: {refused}")
            if refusals.get(copy.rule_id):
                raise RuntimeError(f"not deployed: {refusals[copy.rule_id]}")
            done = _open_pr(
                copy,
                target,
                _pr_body(copy, excepted[copy.rule_id], again.get(copy.rule_id)),
                github_auth.require(),
                reopen=_withdrawn_by_vigil(_deployed(copy)),
                again=copy.rule_id in again,
            )
            superseded = done.pop("superseded", [])
            outcome.update(done)
            if done.get("pr_state"):
                outcome.pop("again_after", None)  # it found a PR standing: no redeploy
            landed = done.get("pr_url") or done.get("in_repo")
            for old in superseded:
                _record_superseded(copy, old, landed, now)
            report.deploys.append(f"{copy.rule_id} v{copy.version}: {landed}")
            if done.get("supersede_error"):
                # The new version's PR stands; closing an older one is retried next sweep.
                report.deploys.append(
                    f"{copy.rule_id} v{copy.version}: closing an older PR failed: "
                    f"{done['supersede_error']}"
                )
                logger.warning(
                    "detection rules: closing rule %s's older deploy PRs failed: %s",
                    copy.rule_id,
                    done["supersede_error"],
                )
        except Exception as exc:  # noqa: BLE001 -- the promotion already landed
            outcome["error"] = (str(exc) or type(exc).__name__)[:500]
            report.deploys.append(f"{copy.rule_id} v{copy.version}: {outcome['error']}")
            logger.warning(
                "detection rules: deploy PR for rule %s v%s to %s failed: %s",
                copy.rule_id,
                copy.version,
                target.get("git_url"),
                outcome["error"],
            )
        try:
            outcomes[copy.rule_id] = _record_deploy(copy, outcome, actor)
        except Exception as exc:  # noqa: BLE001 -- nothing written; redone next pass
            what = outcome.get("pr_url") or outcome.get("in_repo") or outcome["error"]
            logger.error(
                "detection rules: deploy of rule %s v%s not recorded: %s",
                copy.rule_id,
                copy.version,
                exc,
            )
            why = f"{what}: not recorded ({exc}); the next sweep records it"
            outcomes[copy.rule_id] = {**outcome, "error": why[:500]}
    return outcomes


def _deploy_due(copy: Copy) -> bool:
    """Whether the sweep still has work for this copy's current version: no PR
    or in_repo recorded yet (one recorded for an earlier version doesn't count;
    the new one gets its own), closing an older version's PR failed, or Vigil
    closed this version's PR when it left live and it is live again."""
    done = _deployed(copy) or {}
    return (
        not {"pr_url", "in_repo"} & set(done)
        or bool(done.get("supersede_error"))
        or _withdrawn_by_vigil(done)
    )


def _withdrawn_by_vigil(deploy: Optional[Mapping[str, Any]]) -> bool:
    """Whether Vigil itself closed this deploy record's PR when the rule left live."""
    withdrawn = (deploy or {}).get("withdrawn")
    return isinstance(withdrawn, dict) and withdrawn.get("closed") is True


def _deploy_file(copy: Copy) -> Tuple[str, bytes]:
    """(file name, bytes) the deploy PR adds for ``copy``.

    A Splunk or Elastic copy goes as the overlay stores it, under its overlay
    file name. A Wazuh copy goes as ``vigil_<id>.xml``, one file per rule, inside
    a ``<group>`` (wrapped in one only when it has none): each version's PR then
    replaces only its own file, so PRs for different rules never conflict.
    """
    import posixpath

    if copy.language == WAZUH:
        from core.detections import wazuh_xml

        text = copy.toml
        if not wazuh_xml.grouped(text):
            # An XML declaration must open the file, so it can't go inside.
            body = wazuh_xml.without_declaration(text).strip()
            text = f'<group name="vigil,">\n{body}\n</group>\n'
        return f"vigil_{copy.key}.xml", text.encode()
    ext = (
        "yml"
        if copy.language == "splunk"
        else (
            "conf"
            if copy.language == "seclang"
            else "yaml" if copy.language in RUNTIME else "toml"
        )
    )
    name = posixpath.basename(copy.path or "") or f"vigil-rule-{copy.rule_id}.{ext}"
    return name, copy.toml.encode()


def _wazuh_refused(session: Any, copy: Copy, v5: bool = False) -> Optional[str]:
    """Why a Wazuh copy must not be deployed now, or None.

    Its id must still be a custom one no other rule file of the manager has
    loaded since it was saved, and it must not set ``overwrite``: a Vigil rule
    only adds a rule, never replaces one of the customer's. Against a Wazuh 5
    manager (``v5``) no XML copy is deployed, and no Wazuh 5 (YAML) copy is
    deployed anywhere: on 5.0.0 a rule promoted through the content-manager to
    ``custom`` gets no detector, so it would never fire (``V5_UNWRITTEN``).
    """
    import posixpath

    from core.detections import wazuh_xml

    if wazuh_shadow.is_sigma(copy.toml):
        return wazuh_shadow.V5_UNWRITTEN if v5 else wazuh_shadow.V4_SIGMA
    if v5:
        return "Wazuh 5 doesn't run XML rules"
    try:
        rule = wazuh_xml.parse(copy.toml)
    except wazuh_xml.NotARule as exc:
        return f"its Wazuh XML can't be read: {exc}"
    if (rule.get("overwrite") or "").strip().lower() == "yes":
        return (
            'it sets overwrite="yes", which would replace a rule of the customer\'s: '
            "a Vigil rule only adds one, under its own custom id"
        )
    # The key names the file, so it must be the id exactly as written.
    if str(wazuh_xml.custom_id(copy.key)) != copy.key:
        return f"its id {copy.key} is outside Wazuh's range for custom rules"
    own = f"vigil_{copy.key}.xml"
    for path in session.scalars(
        select(DetectionRule.path).where(
            DetectionRule.source == WAZUH,
            DetectionRule.native_key == copy.key,
            DetectionRule.status != "removed",
        )
    ):
        if posixpath.basename(str(path or "")) != own:
            return f"the Wazuh manager now loads another rule as id {copy.key} ({path})"
    return None


def _pr_title(copy: Copy) -> str:
    return f"Add Vigil rule {copy.name} ({copy.key})"


def _pr_body(
    copy: Copy, excepted: List[Dict[str, Any]], again_after: Optional[str] = None
) -> str:
    """What the rule is, and its active exceptions; the rule file has none. A
    redeploy says first which closed PR it replaces (#4123)."""
    if again_after:
        return (
            f"Deployed again by a person in Vigil: {again_after} was closed "
            "without merging, and this opens the same version anew.\n\n"
            + _pr_body(copy, excepted)
        )
    if copy.language == WAZUH:
        name, _ = _deploy_file(copy)
        state = (
            "is live in Vigil"
            if copy.stage == "live"
            else f"was deployed by a person ({UNTESTED})"
        )
        return (
            f"Vigil detection rule {copy.rule_id} v{copy.version}, {copy.name!r} "
            f"(Wazuh rule id {copy.key}), {state}. This adds it as {name}, as Vigil "
            f"stores it ({copy.path or 'its overlay file'}), wrapped in a <group> if "
            "it had none.\n\nOne file per rule: each later version replaces only "
            "this file, so pull requests for different rules never conflict. Its id "
            "is in Wazuh's custom range (100000-120000) and no other rule file of "
            "the manager loads it; it does not set overwrite, so it replaces none "
            "of your rules. The manager loads it from its rules directory once this "
            "is merged and the manager restarts."
        )
    if copy.language in RUNTIME:
        name, _ = _deploy_file(copy)
        kind = {
            "falco": "Falco rule",
            "tetragon": "Tetragon tracing policy",
            "seclang": "SecLang request rule",
        }[copy.language]
        runner = "web edge" if copy.language == "seclang" else "sensor"
        # A request rule is proven by an emulated or weakness-test step that it matched.
        proof = (
            "an emulated or weakness-test step on a listed target"
            if copy.language == "seclang"
            else "emulation"
        )
        return (
            f"Vigil {kind} {copy.rule_id} v{copy.version}, {copy.name!r} ({copy.key}), "
            f"is in {copy.stage} in Vigil. This adds it as {name}, exactly as Vigil "
            f"stores it ({copy.path or 'its overlay file'}), so the {runner} runs it in "
            "observe mode once your pipeline applies the merged file. It is not "
            f"proven yet: it is proven by {proof} once the {runner} runs it. Vigil "
            "closes this PR if the rule leaves shadow before it is merged."
        )
    splunk = copy.language == "splunk"
    body = (
        f"Vigil detection rule {copy.rule_id} v{copy.version}, {copy.name!r} "
        f"({'ESCU id' if splunk else 'rule_id'} {copy.key}), is live in Vigil. "
        f"This adds its {'ESCU YAML' if splunk else 'TOML'} exactly as Vigil "
        f"stores it ({copy.path or 'its overlay file'})."
    )
    if excepted:
        lines = "\n".join(
            f"- `{json.dumps(r['match'], sort_keys=True)}`: {r['note']}"
            for r in excepted
        )
        body += (
            "\n\nCustomer-specific exceptions, not in the rule file: Vigil applied "
            "them to this rule's hits and stops once the SIEM runs it, so carry "
            "them into the SIEM's own exception mechanism (for example a Kibana "
            f"exception list).\n{lines}"
        )
    return body


def _open_pr(
    copy: Copy,
    target: Mapping[str, Any],
    body: str,
    token: str,
    reopen: bool = False,
    again: bool = False,
) -> Dict[str, Any]:
    """{"pr_url"} of the pull request adding ``copy``'s file to ``target``, or
    {"in_repo"} when the default branch already holds it byte for byte. Reuses
    the branch or PR an earlier attempt left, so a crash between calls opens no
    duplicate. Either way older versions' open PRs are closed (``superseded``);
    a failure there is ``supersede_error`` beside the result, not instead of it.
    ``reopen``: Vigil closed this version's PR when the rule left live, so a
    closed, unmerged one is reopened ({"reopened": True}) rather than left as a
    person's answer. ``again``: a person deploys this version again after its
    PR was closed unmerged (#4123), so such a PR is passed over and a new one
    opened, on the same branch (made again if it was deleted)."""
    import base64
    import posixpath
    from urllib.parse import quote

    # The guard runs in connect, before the token leaves.
    http, r, owner = github_rest.connect(target, token)
    with http:
        branch = f"vigil/rule-{copy.rule_id}-v{copy.version}"
        name, data = _deploy_file(copy)
        path = posixpath.join(str(target.get("subdirectory") or "").strip("/"), name)
        # Any state: a PR a person closed is their answer, not a reason to reopen.
        pulls = github_rest.pulls(http, r, owner, branch)
        if again:
            # Only an open or merged one still stands; a closed one is why we're here.
            pulls = [p for p in pulls if p.get("state") == "open" or p.get("merged_at")]
        if pulls:
            pr = pulls[0]
            if pr.get("state") != "open" and reopen and not pr.get("merged_at"):
                note = f"Reopened by Vigil: rule {copy.name} v{copy.version} is {copy.stage or 'live'} again."
                comments = f"{r}/issues/{pr['number']}/comments"
                said = github_rest.ok(
                    http.get(comments, params={"per_page": 100})
                ).json()
                # Once per reopening: a retry finds it already the latest comment.
                if not said or said[-1].get("body") != note:
                    github_rest.ok(http.post(comments, json={"body": note}))
                github_rest.ok(
                    http.patch(f"{r}/pulls/{pr['number']}", json={"state": "open"})
                )
                return {
                    "pr_url": pr["html_url"],
                    "reopened": True,
                    **_supersede(http, r, owner, copy, _by_pr(copy, pr)),
                }
            # A PR a person closed stays their answer: nothing older is closed for it.
            if pr.get("state") != "open":
                # Deploying again found it merged meanwhile: say so, open nothing.
                return {
                    "pr_url": pr["html_url"],
                    **({"pr_state": "merged"} if again else {}),
                }
            return {
                "pr_url": pr["html_url"],
                **({"pr_state": "open"} if again else {}),
                **_supersede(http, r, owner, copy, _by_pr(copy, pr)),
            }
        base = github_rest.default_branch(http, r)
        if github_rest.same(http, f"{r}/contents/{quote(path)}", base, data)[1]:
            in_repo = f"{path} on {base}"  # a PR would have no commits
            # The file landing outside Vigil's PR still makes older versions' PRs stale.
            note = (
                f"Superseded: rule {copy.name} v{copy.version} is already in {in_repo}"
            )
            return {"in_repo": in_repo, **_supersede(http, r, owner, copy, note)}
        github_rest.ensure_branch(http, r, branch, base)
        put: Dict[str, Any] = {
            "message": _pr_title(copy),
            "content": base64.b64encode(data).decode(),
            "branch": branch,
        }
        sha, same = github_rest.same(http, f"{r}/contents/{quote(path)}", branch, data)
        if sha:
            put["sha"] = sha  # the file is there: update it in place
        try:
            if not same:
                github_rest.ok(http.put(f"{r}/contents/{quote(path)}", json=put))
            pr = github_rest.open_pull(http, r, branch, base, _pr_title(copy), body)
        except RuntimeError:
            # A raced click or sweep wrote the file or opened the PR first: its PR
            # is this one. Look again briefly, as it may land a moment later.
            for wait in RACE_WAITS:
                time.sleep(wait)
                found = http.get(
                    f"{r}/pulls", params={"head": f"{owner}:{branch}", "state": "all"}
                )
                # Only one that stands, open or merged, whatever order GitHub lists
                # them in: a closed one is no answer to this click.
                standing = (
                    []
                    if found.is_error
                    else [
                        p
                        for p in found.json()
                        if p.get("state") == "open" or p.get("merged_at")
                    ]
                )
                if standing:
                    pr = next(
                        (p for p in standing if p.get("state") == "open"), standing[0]
                    )
                    return {"pr_url": pr["html_url"]}
            raise
        return {
            "pr_url": pr["html_url"],
            **_supersede(http, r, owner, copy, _by_pr(copy, pr)),
        }


def _by_pr(copy: Copy, new: Mapping[str, Any]) -> str:
    return f"Superseded by #{new['number']} (rule {copy.name} v{copy.version})"


def _supersede(http: Any, r: str, owner: str, copy: Copy, note: str) -> Dict[str, Any]:
    """Close each still-open PR Vigil opened for an earlier version of
    ``copy``'s rule, commenting ``note`` on it once (a retry finds it already
    there). Only Vigil's own branch for that rule and version, in this repo,
    and never a merged PR. {"superseded": [{version, pr_url}] closed, and
    "supersede_error" when a lookup, comment or close failed}; one failure
    doesn't stop the others."""
    repo = r.removeprefix("/repos/")
    closed: List[Dict[str, Any]] = []
    errors: List[str] = []
    for version in range(1, copy.version):
        branch = f"vigil/rule-{copy.rule_id}-v{version}"
        try:
            pulls = github_rest.ok(
                http.get(
                    f"{r}/pulls", params={"head": f"{owner}:{branch}", "state": "open"}
                )
            ).json()
        except Exception as exc:  # noqa: BLE001 -- the new version's result stands
            errors.append(str(exc) or type(exc).__name__)
            continue
        for old in pulls:
            head = old.get("head") or {}
            if (
                old.get("state") != "open"
                or old.get("merged_at")
                or head.get("ref") != branch
                or str((head.get("repo") or {}).get("full_name", "")).lower()
                != repo.lower()
            ):
                continue
            comments = f"{r}/issues/{old['number']}/comments"
            try:
                said = github_rest.ok(
                    http.get(comments, params={"per_page": 100})
                ).json()
                if not any(c.get("body") == note for c in said):
                    github_rest.ok(http.post(comments, json={"body": note}))
                github_rest.ok(
                    http.patch(f"{r}/pulls/{old['number']}", json={"state": "closed"})
                )
            except Exception as exc:  # noqa: BLE001 -- the new version's result stands
                errors.append(str(exc) or type(exc).__name__)
                continue
            closed.append({"version": version, "pr_url": old["html_url"]})
    out: Dict[str, Any] = {"superseded": closed}
    if errors:
        out["supersede_error"] = "; ".join(errors)[:500]
    return out


def _record_deploy(
    copy: Copy, outcome: Dict[str, Any], actor: str = "system"
) -> Dict[str, Any]:
    """checks['deploy'] on the copy's version, merged into its checks as they are
    now, with its config-trail row in the same transaction: a trail failure
    records neither, so the next sweep re-finds the PR and records both. Returns
    the outcome left recorded: a PR a racing attempt recorded is not replaced by
    this one's error."""
    from core.detections.inventory.sync import _write_checks, trail_actor
    from core.storage.config_service import write_config_audit

    with get_db_manager().session_scope() as session:
        # Locked, so a racing attempt reads what this one wrote.
        checks = session.scalar(
            select(DetectionRuleVersion.checks)
            .where(
                DetectionRuleVersion.rule_id == copy.rule_id,
                DetectionRuleVersion.version == copy.version,
            )
            .with_for_update()
        )
        had = (checks or {}).get("deploy")
        if not (isinstance(had, dict) and had.get("version") == copy.version):
            had = None
        if had and "error" in outcome and {"pr_url", "in_repo"} & set(had):
            return had
        _write_checks(
            session,
            [(copy.rule_id, copy.version, {**(checks or {}), "deploy": outcome})],
        )
        # One row per change of outcome, not one per sweep retrying the same error.
        new = {k: v for k, v in outcome.items() if k != "at"}
        if not had or {k: v for k, v in had.items() if k != "at"} != new:
            write_config_audit(
                session,
                config_type="detection_rules",
                config_key="overlay_deploy",
                action="update",
                old_value=None,
                new_value={"rule_id": copy.rule_id, **new},
                changed_by=trail_actor(actor),
            )
    return outcome


def _record_superseded(
    copy: Copy, old: Mapping[str, Any], new_url: str, now: datetime
) -> None:
    """On the old version's checks['deploy']: its PR was closed for ``new_url``,
    the new version's PR, or where its file already is when it landed in_repo."""
    from core.detections.inventory.sync import _write_checks

    with get_db_manager().session_scope() as session:
        checks = session.scalar(
            select(DetectionRuleVersion.checks).where(
                DetectionRuleVersion.rule_id == copy.rule_id,
                DetectionRuleVersion.version == old["version"],
            )
        )
        if checks is None:
            return
        deploy = {
            **(checks.get("deploy") or {}),
            "pr_url": old["pr_url"],
            "superseded_by": new_url,
            "superseded_at": now.isoformat(),
        }
        _write_checks(
            session, [(copy.rule_id, old["version"], {**checks, "deploy": deploy})]
        )


@dataclass
class Withdrawal:
    """A version's deploy PR, recorded open, of a rule that is no longer live."""

    rule_id: int
    version: int
    name: str
    language: str
    deploy: Dict[str, Any]  # the version's checks['deploy'] as recorded
    stage: str  # where the rule is now
    actor: str  # who moved it there: 'system' is Vigil
    reason: str


def _left_live() -> List[Withdrawal]:
    """Each overlay copy version whose deploy PR is recorded open (not
    superseded, not withdrawn) while the copy's current stage is not live (a
    runtime copy: neither shadow nor live), with the current stage row's stage,
    actor and reason."""
    s = DetectionRuleStage
    current = (
        select(s.rule_id, s.stage, s.actor, s.reason)
        .distinct(s.rule_id)
        .order_by(s.rule_id, s.at.desc(), s.id.desc())
        .subquery()
    )
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.name,
                DetectionRule.language,
                DetectionRuleVersion.version,
                DetectionRuleVersion.checks["deploy"],
                current.c.stage,
                current.c.actor,
                current.c.reason,
            )
            .join(
                DetectionRuleVersion, DetectionRuleVersion.rule_id == DetectionRule.id
            )
            .join(current, current.c.rule_id == DetectionRule.id)
            .where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                or_(
                    and_(
                        DetectionRule.language.in_(("elastic", "splunk")),
                        current.c.stage != "live",
                    ),
                    and_(
                        DetectionRule.language.in_(RUNTIME),
                        current.c.stage.not_in(("shadow", "live")),
                    ),
                ),
                DetectionRuleVersion.checks.has_key("deploy"),
            )
            .order_by(DetectionRule.id, DetectionRuleVersion.version)
        ).all()
    return [
        Withdrawal(rid, version, name, lang, deploy, stage, actor, reason or "")
        for rid, name, lang, version, deploy, stage, actor, reason in rows
        if isinstance(deploy, dict)
        and deploy.get("version") == version
        and deploy.get("pr_url")
        and not {"superseded_by", "withdrawn"} & set(deploy)
    ]


def _withdraw_note(w: Withdrawal) -> str:
    who = "Vigil" if w.actor == "system" else w.actor
    gone = "in shadow or live" if w.language in RUNTIME else "live"
    return (
        f"Closed by Vigil: rule {w.name} v{w.version} is no longer {gone}. "
        f"{who} moved it to {w.stage}: {w.reason or 'no reason given'}"
    )


def _withdraw(
    items: List[Withdrawal],
    targets: Mapping[str, Dict[str, Any]],
    now: datetime,
    report: RolloutReport,
) -> None:
    """Close each left-live version's deploy PR, and record what came of it."""
    pending = [w for w in items if targets.get(w.language)]
    if not pending:
        return
    from core.detections.detection_rules_service import deploy_host_refused

    for w in pending:
        if _stopped():  # Stop set mid-pass: the rest wait for the sweep after it lifts
            return
        target = targets[w.language]
        url = w.deploy["pr_url"]
        try:
            refused = deploy_host_refused(target)
            if refused:
                raise RuntimeError(f"{target.get('git_url')}: {refused}")
            closed, note = _close_pr(w, target, github_auth.require())
        except Exception as exc:  # noqa: BLE001 -- retried next sweep
            error = (str(exc) or type(exc).__name__)[:500]
            report.deploys.append(
                f"{w.rule_id} v{w.version}: closing {url} failed: {error}"
            )
            logger.warning(
                "detection rules: closing rule %s v%s's deploy PR %s failed: %s",
                w.rule_id,
                w.version,
                url,
                error,
            )
            _record_withdrawn(w, {"withdraw_error": error})
            continue
        withdrawn = {
            "at": now.isoformat(),
            "stage": w.stage,
            "actor": w.actor,
            "reason": w.reason,
            "closed": closed,
        }
        if note:
            withdrawn["note"] = note
        report.deploys.append(
            f"{w.rule_id} v{w.version}: "
            + (f"closed {url}" if closed else f"{url} not closed: {note}")
        )
        _record_withdrawn(w, {"withdrawn": withdrawn})


def _watch_waiting_prs(
    copies: List[Copy], targets: Mapping[str, Dict[str, Any]], now: datetime
) -> None:
    """Read the deploy PR of each live Wazuh copy the manager doesn't run yet
    (``copies`` are the ones not handed off) from GitHub, at most once per
    PR_WATCH_EVERY, into its checks['deploy']: ``pr_state`` (open, closed or
    merged) and ``pr_checked_at``. The listing says a PR closed unmerged from
    that, never calling GitHub itself (#4120). A merged PR is not read again."""
    target = targets.get(WAZUH)
    if not target:
        return
    due = []
    for c in copies:
        deploy = c.checks.get("deploy") or {}
        if (
            c.language != WAZUH
            or c.stage != "live"
            or deploy.get("version") != c.version
            or not deploy.get("pr_url")
            or deploy.get("pr_state") == "merged"
        ):
            continue
        checked = _parse_at(deploy.get("pr_checked_at"))
        if checked and now - checked < PR_WATCH_EVERY:
            continue
        due.append((c, str(deploy["pr_url"])))
    if not due:
        return
    from core.detections.detection_rules_service import deploy_host_refused

    if deploy_host_refused(target):
        return  # the deploy step already says why it can't reach the target
    try:
        token = github_auth.token()
    except github_auth.GitHubAuthError as exc:
        logger.warning("detection rules: deploy PRs not read: %s", exc)
        return
    if not token:
        return
    for copy, url in due:
        if _stopped():
            return
        try:
            state = _pr_state(url, target, token)
        except Exception as exc:  # noqa: BLE001 -- read again next sweep
            logger.warning(
                "detection rules: reading rule %s's deploy PR %s failed: %s",
                copy.rule_id,
                url,
                exc,
            )
            continue
        if state:
            _record_pr_state(copy, url, state, now)


def _parse_at(value: Any) -> Optional[datetime]:
    try:
        at = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def _pr_state(url: str, target: Mapping[str, Any], token: str) -> Optional[str]:
    """The PR's state (open, closed or merged); None for a URL outside the
    deploy target's repo, which the token is never sent to."""
    from core.detections.detection_rules_service import _repo_key

    m = re.fullmatch(r"(.+)/pull/(\d+)/?", url)
    api, repo = github_rest.api_of(str(target.get("git_url") or ""))
    if not m or _repo_key(m[1]) != _repo_key(str(target.get("git_url") or "")):
        return None
    with github_rest.client(api, token) as http:
        pr = github_rest.ok(http.get(f"/repos/{repo}/pulls/{int(m[2])}")).json()
    if pr.get("merged_at"):
        return "merged"
    return "open" if pr.get("state") == "open" else "closed"


def _record_pr_state(copy: Copy, url: str, state: str, now: datetime) -> None:
    """``pr_state`` and ``pr_checked_at`` merged into the version's
    checks['deploy'] as it is now, unless that records another PR since."""
    from core.detections.inventory.sync import _write_checks

    with get_db_manager().session_scope() as session:
        checks = session.scalar(
            select(DetectionRuleVersion.checks)
            .where(
                DetectionRuleVersion.rule_id == copy.rule_id,
                DetectionRuleVersion.version == copy.version,
            )
            .with_for_update()
        )
        checks = checks or {}
        deploy = checks.get("deploy")
        if not isinstance(deploy, dict) or deploy.get("pr_url") != url:
            return  # replaced since it was read: the next sweep reads it afresh
        deploy = {**deploy, "pr_state": state, "pr_checked_at": now.isoformat()}
        _write_checks(
            session, [(copy.rule_id, copy.version, {**checks, "deploy": deploy})]
        )


def _close_pr(w: Withdrawal, target: Mapping[str, Any], token: str) -> Tuple[bool, str]:
    """(True, "") once the PR is closed with the note; (False, why) for a PR
    left as it is: merged, already closed, or not in the target's repo."""
    from core.detections.detection_rules_service import _repo_key

    url = str(w.deploy["pr_url"])
    m = re.fullmatch(r"(.+)/pull/(\d+)/?", url)
    api, repo = github_rest.api_of(str(target.get("git_url") or ""))
    if not m or _repo_key(m[1]) != _repo_key(str(target.get("git_url") or "")):
        # The token goes only to the target's repo, never wherever a URL points.
        return False, "not in the deploy target's repo"
    r, number = f"/repos/{repo}", int(m[2])
    with github_rest.client(api, token) as http:
        pr = github_rest.ok(http.get(f"{r}/pulls/{number}")).json()
        if pr.get("merged_at"):
            return False, "merged before the rule left live"
        if pr.get("state") != "open":
            return False, "already closed"  # a person's answer: never reopened
        note = _withdraw_note(w)
        comments = f"{r}/issues/{number}/comments"
        said = github_rest.ok(http.get(comments, params={"per_page": 100})).json()
        if not any(c.get("body") == note for c in said):  # once, across retries
            github_rest.ok(http.post(comments, json={"body": note}))
        github_rest.ok(http.patch(f"{r}/pulls/{number}", json={"state": "closed"}))
    return True, ""


def _record_withdrawn(w: Withdrawal, change: Dict[str, Any]) -> None:
    """``change`` (withdrawn, or withdraw_error) merged into the version's
    checks['deploy'] as it is now, with a config-trail row for a close."""
    from core.detections.inventory.sync import _write_checks
    from core.storage.config_service import write_config_audit

    with get_db_manager().session_scope() as session:
        checks = session.scalar(
            select(DetectionRuleVersion.checks)
            .where(
                DetectionRuleVersion.rule_id == w.rule_id,
                DetectionRuleVersion.version == w.version,
            )
            .with_for_update()
        )
        checks = checks or {}
        deploy = checks.get("deploy")
        if not isinstance(deploy, dict) or deploy.get("pr_url") != w.deploy["pr_url"]:
            return  # replaced since it was read: the next sweep reads it afresh
        deploy = {k: v for k, v in deploy.items() if k != "withdraw_error"}
        _write_checks(
            session,
            [(w.rule_id, w.version, {**checks, "deploy": {**deploy, **change}})],
        )
        if "withdrawn" in change:
            write_config_audit(
                session,
                config_type="detection_rules",
                config_key="overlay_deploy",
                action="update",
                old_value=None,
                new_value={
                    "rule_id": w.rule_id,
                    "version": w.version,
                    "pr_url": w.deploy["pr_url"],
                    "withdrawn": change["withdrawn"],
                },
                changed_by="system",
            )


def _deployed(copy: Copy) -> Optional[Dict[str, Any]]:
    """The deploy outcome recorded on the copy's current version, if any."""
    out = copy.checks.get("deploy")
    return out if isinstance(out, dict) and out.get("version") == copy.version else None


def overlay_only() -> List[Dict[str, Any]]:
    """Live overlay copies no SIEM rule runs: only Vigil detects with these, so
    Stop halts their detection. Each says whether its format has a deploy
    target Vigil deploys to (``target_refused``: why not, for one that isn't
    GitHub) and what its deploy PR came to (``deploy``: pr_url, in_repo, or
    error with a plain ``reason``, from checks['deploy'] on its current
    version; None before one). A Wazuh copy is listed too, whatever its stage:
    Vigil can't run it in shadow yet, so a person may deploy it, and
    ``untested`` says so (None for a copy that went live)."""
    from core.detections.detection_rules_service import deploy_host_refused

    live = [
        c
        for c in _copies()
        if c.language not in (KQL, *RUNTIME)
        and (c.stage == "live" or c.language == WAZUH)
    ]
    gone = handed_off([c.rule_id for c in live])
    targets = _deploy_targets()
    rows = []
    for c in live:
        if c.rule_id in gone:
            continue
        instance_named = c.language == "splunk" and bool(splunk_instance(c.rule))
        target = None if instance_named else targets.get(c.language)
        # A target Vigil won't deploy to (not GitHub) is no target for the button.
        refused = deploy_host_refused(target) if target else ""
        deploy = _deployed(c)
        if deploy and deploy.get("error"):
            deploy = {**deploy, "reason": plain_deploy_error(deploy["error"])}
        rows.append(
            {
                "id": c.rule_id,
                "name": c.name,
                "language": c.language,
                "deploy_target": bool(target) and not refused,
                "target_refused": refused or None,
                "deploy": deploy,
                "untested": UNTESTED if c.stage != "live" else None,
            }
        )
    return rows


def _recorded_pr_stands(
    copy: Copy, url: str, target: Mapping[str, Any]
) -> Optional[str]:
    """Why the PR recorded for the copy's version still stands, so no new one is
    opened: it is open or merged, or its state couldn't be read. None when it
    was closed unmerged: a person may deploy again. Read from GitHub now, not
    the sweep's last reading, and recorded as that reading."""
    try:
        state = _pr_state(url, target, github_auth.require())
    except Exception as exc:  # noqa: BLE001 -- nothing opened on a guess
        return f"its pull request {url} could not be checked: {exc}"[:500]
    if state is None:
        return f"its pull request is already open: {url}"  # outside the target's repo
    try:
        _record_pr_state(copy, url, state, datetime.now(timezone.utc))
    except Exception as exc:  # noqa: BLE001 -- the reading still decides
        logger.warning(
            "detection rules: rule %s's PR state not recorded: %s", copy.rule_id, exc
        )
    if state == "open":
        return f"its pull request is already open: {url}"
    if state == "merged":
        return f"its pull request was merged: {url}"
    return None


def _deployable(copies: List[Copy]) -> List[Copy]:
    """The copies a person may deploy: live ones, and any Wazuh copy, which Vigil
    may not be able to validate in shadow (archives off, or a rule it can't
    translate)."""
    # A Defender copy or instance-named Splunk copy never deploys to the base repo.
    return [
        c
        for c in copies
        if c.language not in (KQL, *RUNTIME)
        and not (c.language == "splunk" and splunk_instance(c.rule))
        and (c.stage == "live" or c.language == WAZUH)
    ]


def deploy_overlay_only(
    rule_ids: Optional[List[int]] = None,
    actor: str = "system",
    approver: bool = False,
) -> Dict[str, Any]:
    """Open the deploy PR now, as the sweep would, for live overlay-only copies
    (these ``rule_ids``, or all) whose format has a GitHub deploy target and
    with no PR opened yet; one that failed, or could not close an older
    version's PR, is tried again. One whose PR GitHub says was closed unmerged
    gets a new PR (#4123); an open or merged one is still skipped. Says what each came to (``opened``: pr_url or
    in_repo; ``failed``: error), which now wait for a person (``asked``) and why
    each other one was skipped. Nothing is opened while Stop is set. Under Assist
    each one waits for an approval unless ``approver``: the person deploying may
    approve, or a person already did. Each outcome's config-trail row names
    ``actor``. A Wazuh copy may be deployed whatever its stage; its PR and trail
    row say it was not shadow-tested."""
    from core.detections.detection_rules_service import deploy_host_refused

    copies = _copies()
    live = _deployable(copies)
    gone = handed_off([c.rule_id for c in live])
    # A copy naming a Splunk instance runs only in Vigil, so it is never deployed.
    elsewhere = {
        c.rule_id: f"it runs on the Splunk instance {splunk_instance(c.rule)}: "
        "only Vigil runs it, so it is never deployed"
        for c in copies
        if c.language == "splunk" and splunk_instance(c.rule)
    }
    wanted = [
        c
        for c in live
        if c.rule_id not in gone and (rule_ids is None or c.rule_id in rule_ids)
    ]
    targets = _deploy_targets()
    if targets.get("splunk"):
        _read_overlay_files(wanted)
    skipped: Dict[int, str] = {}
    if rule_ids is not None:
        found = {c.rule_id for c in wanted}
        skipped.update(
            {
                r: elsewhere.get(r, "not a live rule only Vigil runs, nor a Wazuh copy")
                for r in rule_ids
                if r not in found
            }
        )
    todo = []
    again: Dict[int, str] = {}
    for copy in wanted:
        target = targets.get(copy.language)
        done = _deployed(copy) or {}
        if not target:
            skipped[copy.rule_id] = f"no {copy.language} deploy target is set"
        elif deploy_host_refused(target):
            skipped[copy.rule_id] = deploy_host_refused(target)
        elif done.get("pr_url") and not done.get("supersede_error"):
            # The PR's state on GitHub, not that one is recorded (#4123).
            why = _recorded_pr_stands(copy, str(done["pr_url"]), target)
            if why:
                skipped[copy.rule_id] = why
            elif not _linted(copy):
                skipped[copy.rule_id] = "its current version has not passed lint"
            else:
                again[copy.rule_id] = str(done["pr_url"])
                todo.append(copy)
        elif done.get("in_repo") and not done.get("supersede_error"):
            skipped[copy.rule_id] = f"it is already in the repo: {done['in_repo']}"
        elif not copy.toml:
            skipped[copy.rule_id] = "its overlay file could not be read"
        elif not _linted(copy):
            skipped[copy.rule_id] = "its current version has not passed lint"
        else:
            todo.append(copy)
    if todo and _stopped():
        skipped.update(
            {c.rule_id: "Vigil is stopped; it opens no pull request" for c in todo}
        )
        todo = []
    asked: List[Dict[str, Any]] = []
    if todo and not approver and _asks_first():
        from core.detections.inventory import rollout_approval

        asked = [
            {
                "rule_id": c.rule_id,
                "action_id": rollout_approval.request_deploy(
                    c, actor, again_after=again.get(c.rule_id)
                ),
            }
            for c in todo
        ]
        todo = []
    outcomes = _deploy(
        todo,
        targets,
        datetime.now(timezone.utc),
        RolloutReport(),
        actor,
        {r: u for r, u in again.items() if r in {c.rule_id for c in todo}},
    )
    # Deploying again found a PR already standing (a stale reading): nothing opened.
    for r, o in outcomes.items():
        if "error" not in o and o.get("pr_state") in ("open", "merged"):
            skipped[r] = (
                f"its pull request was merged: {o['pr_url']}"
                if o["pr_state"] == "merged"
                else f"its pull request is already open: {o['pr_url']}"
            )
    return {
        "asked": asked,
        "opened": [
            {
                "rule_id": r,
                **{k: o[k] for k in ("pr_url", "in_repo", "supersede_error") if k in o},
            }
            for r, o in outcomes.items()
            if "error" not in o and r not in skipped
        ],
        "failed": [
            {
                "rule_id": r,
                "error": o["error"],
                "reason": plain_deploy_error(o["error"]),
            }
            for r, o in outcomes.items()
            if "error" in o
        ],
        "skipped": [{"rule_id": r, "reason": why} for r, why in skipped.items()],
    }


def run_copies(live: bool) -> RolloutReport:
    """Run both SIEMs' overlay copies within their budgets.

    ``live`` False (no processor queue) skips live copies entirely, so their
    last successful run stays put and their hits are read next tick.
    """
    report = RolloutReport()
    now = datetime.now(timezone.utc)
    # Overlay searches and findings are Vigil's own activity: Stop halts them all.
    # Nothing is written, so last_success stays and the next run covers the gap.
    if _stopped():
        report.skipped.append("stopped")
        return report
    try:
        copies = [
            c
            for c in _copies()
            if c.language not in RUNTIME
            and (c.stage == "shadow" or (c.stage == "live" and live))
        ]
        skip = handed_off([c.rule_id for c in copies])
        _hand_off([c for c in copies if c.rule_id in skip], now)
    except Exception as exc:  # noqa: BLE001 -- the sync still runs
        logger.warning("detection rules: reading overlay copies failed: %s", exc)
        report.error = f"{type(exc).__name__}: {exc}"
        return report
    report.handed_off = len(skip)
    copies = [c for c in copies if c.rule_id not in skip]
    report.copies = len(copies)
    for language, step, elsewhere in (
        ("elastic", _run_elastic_copies, None),
        ("splunk", _run_splunk_copies, None),
        ("wazuh", _run_wazuh_copies, None),
        # A kql copy goes by its folder; each step takes the ones in neither too.
        (KQL, _run_defender_copies, SENTINEL_FOLDER),
        (KQL, _run_sentinel_copies, DEFENDER_FOLDER),
    ):
        mine = [
            c
            for c in copies
            if c.language == language
            and not (elsewhere and (c.path or "").startswith(elsewhere))
        ]
        if not mine:
            continue
        try:  # one SIEM unreachable leaves the other's runs standing
            step(mine, now, report)
        except Exception as exc:  # noqa: BLE001 -- the sync's own reports stand
            logger.warning("detection rules: %s overlay runs failed: %s", language, exc)
            report.error = report.error or f"{language}: {type(exc).__name__}: {exc}"
    return report


def run_sweep(report: RolloutReport) -> RolloutReport:
    """Write the stage rows due onto ``report``: its own step, so a Revert is
    still due when a SIEM is unreachable."""
    try:
        sweep(datetime.now(timezone.utc), report)
    except Exception as exc:  # noqa: BLE001
        logger.warning("detection rules: overlay stage sweep failed: %s", exc)
        report.error = report.error or f"sweep: {type(exc).__name__}: {exc}"
    logger.info("detection rules: rollout %s", report)
    return report


def run(live: bool) -> RolloutReport:
    """Run the overlay copies within their budgets, then sweep their stages."""
    return run_sweep(run_copies(live))


def _except(
    results: Dict[int, tuple],
) -> Tuple[Dict[int, tuple], Dict[int, tuple]]:
    """Results with the documents an active exception matches dropped, and by
    rule id (matches per exception id, each one's fields absent from every
    fetched row, rows fetched). The total drops by the same number."""
    ran = [rid for rid, (_, _, error) in results.items() if not error]
    excepted = exceptions.active(ran)
    out, counts = dict(results), {}
    for rid, rules in excepted.items():
        total, docs, error = results[rid]
        kept, matched, absent = exceptions.split(docs, rules)
        counts[rid] = (matched, absent, len(docs))
        out[rid] = (max(int(total or 0) - (len(docs) - len(kept)), 0), kept, error)
    return out, counts


def _finish(
    copies: List[Copy],
    results: Dict[int, tuple],
    now: datetime,
    report: RolloutReport,
    sampled: Optional[Dict[int, Dict[str, Any]]] = None,
) -> None:
    results, excepted = _except(results)
    report.written += _write_runs(copies, results, now, excepted, sampled)
    for copy in copies:
        _, docs, error = results.get(copy.rule_id, (None, [], "not run"))
        if copy.stage == "live" and not error:
            report.findings += [_finding(copy, d, now) for d in docs]


def _run_elastic_copies(
    copies: List[Copy], now: datetime, report: RolloutReport
) -> None:
    config = _elastic_config()
    if config is None:
        report.skipped.append("elastic-siem not enabled or has no elasticsearch_url")
        return
    per_hour = config.get("max_searches_per_hour")
    per_hour = sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)
    blocked = [(c, why) for c in copies if (why := runnable(c.rule))]
    blocked += _held([c for c in copies if not runnable(c.rule)])
    held = {id(c) for c, _ in blocked}
    ready = [c for c in copies if id(c) not in held]
    results = asyncio.run(_run_elastic(config, ready, per_hour, now, report))
    report.written += _write_unrunnable(blocked, now)
    _finish(ready, results, now, report)


def _run_splunk_copies(
    copies: List[Copy], now: datetime, report: RolloutReport
) -> None:
    by_instance: Dict[Optional[str], List[Copy]] = {}
    for c in copies:
        by_instance.setdefault(splunk_instance(c.rule), []).append(c)
    missing_search = "a splunk copy needs a search: add search: <SPL> to its YAML"
    for instance, group in by_instance.items():
        if instance is None:
            config = _splunk_config()
            if config is None:
                report.skipped.append("splunk not enabled or missing its login")
                continue
            integration = splunk.SOURCE
        else:
            config, err = _splunk_instance_config(instance)
            if config is None:
                # Fail per copy before _held() so it counts toward OFF_AFTER_FAILURES.
                _finish(
                    group,
                    {c.rule_id: (None, [], err) for c in group},
                    now,
                    report,
                )
                continue
            integration = instance
        blocked = [
            (c, missing_search)
            for c in group
            if not str(c.rule.get("search") or "").strip()
        ]
        blocked += _held([c for c in group if str(c.rule.get("search") or "").strip()])
        held = {id(c) for c, _ in blocked}
        ready = [c for c in group if id(c) not in held]
        results = (
            asyncio.run(
                _run_all(
                    integration,
                    splunk.service_of(config, integration),
                    _splunk_query,
                    ready,
                    splunk.per_hour_of(config),
                    now,
                    report,
                )
            )
            if ready
            else {}
        )
        report.written += _write_unrunnable(blocked, now)
        _finish(ready, results, now, report)


def _defender_doc(row: Any) -> Dict[str, Any]:
    """An Advanced Hunting row in the shape of an Elasticsearch hit. Its id is
    DeviceId:ReportId:Timestamp; a query that projects those away gets a digest."""
    from core.detections.engineering import siem_replay

    source = dict(row) if isinstance(row, Mapping) else {"value": row}
    keyed = all(source.get(k) not in (None, "") for k in siem_replay.DEFENDER_ID_KEYS)
    hit_id = siem_replay.defender_id(source) if keyed else _digest(source)
    return {"_id": hit_id, "_index": None, "_source": source}


async def _defender_query(
    service: Any, copy: Copy, start: datetime, end: datetime
) -> Tuple[int, List[Dict[str, Any]]]:
    """The stored KQL, unchanged, bounded by Graph's Timespan over [start, end)."""
    from core.detections.engineering.siem_replay import DEFENDER_DAYS, _iso_z

    # Advanced Hunting keeps 30 days: a window left open longer reads what is kept.
    start = max(start, end - timedelta(days=DEFENDER_DAYS))
    from core.detections.inventory.defender_sees import _failure
    from core.integrations.microsoft_defender.ingestion import MachineReadError

    try:
        rows = await asyncio.to_thread(
            service.hunting_query,
            str(copy.rule.get("query") or ""),
            DEFENDER_CALL_S,
            f"{_iso_z(start)}/{_iso_z(end)}",
        )
    except MachineReadError as exc:  # a 403 included: a failed run, never zero hits
        raise RuntimeError(_failure(exc)) from exc
    # The count is every row Graph returned; at most MAX_DOCS are kept, as elsewhere.
    return len(rows), [_defender_doc(r) for r in rows[:MAX_DOCS]]


def _run_defender_copies(
    copies: List[Copy], now: datetime, report: RolloutReport
) -> None:
    from core.detections.engineering import siem_replay

    if not siem_replay._defender_ready():
        report.skipped.append("microsoft-defender not enabled or missing its login")
        return

    def why(c: Copy) -> Optional[str]:
        if not (c.path or "").startswith(DEFENDER_FOLDER):
            return KQL_ELSEWHERE
        if not str(c.rule.get("query") or "").strip():
            return "a defender copy needs a query: add query: <KQL> to its YAML"
        return None

    blocked = [(c, w) for c in copies if (w := why(c))]
    blocked += _held([c for c in copies if not why(c)])
    held = {id(c) for c, _ in blocked}
    ready = [c for c in copies if id(c) not in held]
    results: Dict[int, tuple] = {}
    if ready:
        from core.integrations.microsoft_defender.ingestion import (
            MicrosoftDefenderIngestion,
        )

        results = asyncio.run(
            _run_all(
                DEFENDER,
                MicrosoftDefenderIngestion(),
                _defender_query,
                ready,
                sees.DEFAULT_PER_HOUR,
                now,
                report,
            )
        )
    report.written += _write_unrunnable(blocked, now)
    _finish(ready, results, now, report)


async def _sentinel_query(
    config: Any, copy: Copy, start: datetime, end: datetime
) -> Tuple[int, List[Dict[str, Any]]]:
    """The stored KQL, unchanged, on Log Analytics with ``timespan`` [start, end).
    The workspace keeps what its own retention keeps: no clamp."""
    from core.detections.engineering.siem_replay import _iso_z
    from core.integrations.azure_sentinel import logs

    try:
        rows, _ = await asyncio.to_thread(
            logs.query,
            config,
            str(copy.rule.get("query") or ""),
            f"{_iso_z(start)}/{_iso_z(end)}",
            DEFENDER_CALL_S,
        )
    except logs.LogsError as exc:  # a 403 included: a failed run, never zero hits
        raise RuntimeError(str(exc)) from exc
    return len(rows), [_defender_doc(r) for r in rows[:MAX_DOCS]]


def _run_sentinel_copies(
    copies: List[Copy], now: datetime, report: RolloutReport
) -> None:
    """Sentinel copies on Log Analytics only: never on Defender, whatever the table."""
    from core.detections.engineering import siem_replay
    from core.integrations._base.config import resolve
    from core.integrations.azure_sentinel.descriptor import AZURE_SENTINEL

    if not siem_replay._sentinel_ready():
        report.skipped.append("azure-sentinel not enabled or missing its login")
        return

    def why(c: Copy) -> Optional[str]:
        if not (c.path or "").startswith(SENTINEL_FOLDER):
            return KQL_ELSEWHERE
        if not str(c.rule.get("query") or "").strip():
            return "a sentinel copy needs a query: add query: <KQL> to its YAML"
        return None

    blocked = [(c, w) for c in copies if (w := why(c))]
    blocked += _held([c for c in copies if not why(c)])
    held = {id(c) for c, _ in blocked}
    ready = [c for c in copies if id(c) not in held]
    results: Dict[int, tuple] = {}
    if ready:
        results = asyncio.run(
            _run_all(
                SENTINEL,
                resolve(AZURE_SENTINEL),
                _sentinel_query,
                ready,
                sees.DEFAULT_PER_HOUR,
                now,
                report,
            )
        )
    report.written += _write_unrunnable(blocked, now)
    _finish(ready, results, now, report)


async def _wazuh_query(
    service: Any, copy: Copy, start: datetime, end: datetime
) -> Tuple[int, List[Dict[str, Any]]]:
    query = wazuh_shadow.translate(copy.toml).query
    window = {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}
    return await service.dsl_search(wazuh_shadow.ARCHIVES, query, window, MAX_DOCS)


async def _archive_events(
    service: Any, per_hour: int, report: RolloutReport
) -> Optional[bool]:
    """Whether the archive has had an event in the Sees window; None when the
    budget is spent. The index listing is metadata and spends nothing."""
    why, exists_ = await wazuh_sees.indices(service, (wazuh_shadow.ARCHIVES,))
    if why:
        raise RuntimeError(why)
    if not exists_[wazuh_shadow.ARCHIVES]:
        return False
    if not search_budget.spend(INTEGRATION, per_hour, "overlay:wazuh-archives"):
        return None
    report.searched += 1
    return await service.any_event_since(wazuh_shadow.ARCHIVES, "@timestamp", sees.DAYS)


def _write_sees(
    copies: List[Tuple[Copy, str, str]],
    now: datetime,
    data_source: Optional[str] = wazuh_shadow.ARCHIVES,
) -> int:
    """checks['sees'] per (copy, result, reason): the archive is the data source."""
    results = {
        (c.rule_id, c.version): {
            "result": result,
            "reason": reason,
            "data_source": data_source,
            "checked_at": now.isoformat(),
        }
        for c, result, reason in copies
    }
    return sees.write_check("sees", results, source=readers.OVERLAY_SOURCE)


async def _sandboxed(
    service: Any,
    config: Mapping[str, str],
    counted: List[Copy],
    loaded: List[Copy],
    per_hour: int,
    now: datetime,
    report: RolloutReport,
) -> Tuple[str, Dict[int, tuple], Dict[int, str], Optional[Dict[int, Dict[str, Any]]]]:
    """(state, results, why each copy has no count, each one's sample) for the copies the
    Wazuh sandbox counts: load it, check each copy's parents are in it, replay a
    sample of the archive. State is "wait" until a run is due, "deferred" when
    the budget is spent, else "ran"."""
    windows = {c.rule_id: _window(c, now) for c in counted}
    if not wazuh_sandbox.due(
        (*windows[c.rule_id], not (c.checks.get("runs") or {}).get("last_success"))
        for c in counted
    ):
        return "wait", {}, {}, None
    # Vigil's own manager on the compose network, with the image's own certificate.
    box = wazuh_sandbox.Sandbox(
        config["url"], config["username"], config["password"], verify_ssl=False
    )
    whys: Dict[int, str] = {}
    ours = False  # the guard passed: the sandbox, not the customer's manager
    try:
        # Never write to the customer's manager, however the URL is set.
        wrong = await box.guard(wazuh_sandbox.customer())
        if wrong:
            why = f"{wazuh_shadow.CANT}{wrong}"
            return "ran", {}, {c.rule_id: why for c in counted}, None
        ours = True
        others = [c for c in loaded if c not in counted]
        done = await box.load(
            counted, wazuh_sandbox.read_repos(wazuh_sandbox.repo_roots(), others)
        )
        report.skipped += [f"wazuh sandbox: not loaded: {s}" for s in done.skipped]
        for c in counted:
            if c.key in done.refused:
                whys[c.rule_id] = f"{wazuh_sandbox.REFUSED}{done.refused[c.key]}"
                continue
            gone = await box.missing(wazuh_sandbox.parents(c.toml))
            if gone:
                whys[c.rule_id] = (
                    f"{wazuh_sandbox.NOT_IN_REPO}{', '.join(gone)} is in neither "
                    "Wazuh's stock ruleset nor the customer's repositories"
                )
        live = [c for c in counted if c.rule_id not in whys]
        if not live:
            return "ran", {}, whys, None
        if not search_budget.spend(INTEGRATION, per_hour, "overlay:wazuh-sandbox"):
            report.deferred += len(live)
            return "deferred", {}, whys, None
        report.searched += 1
        start = min(windows[c.rule_id][0] for c in live)
        end = max(windows[c.rule_id][1] for c in live)
        total, docs = await service.dsl_search(
            wazuh_shadow.ARCHIVES,
            wazuh_sandbox.sample_query(int(end.timestamp()) // 3600),
            {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}},
            wazuh_sandbox.SAMPLE_EVENTS,
        )
        # In time order, as the manager saw them: one session carries state.
        docs = sorted(
            docs, key=lambda d: str((d.get("_source") or {}).get("@timestamp"))
        )
        events = [(d, e) for d in docs if (e := wazuh_sandbox.event(d))]
        outputs = await box.replay([e for _, e in events])
        version = await box.api_version()
        # Copies loaded together take each other's hits (Wazuh ends an event on
        # one rule): an event another copy ended is replayed for each copy alone.
        contested = wazuh_sandbox.won_by_another(outputs, [c.key for c in live])
        tallies = {}
        for c in live:
            mine = list(outputs)
            if contested.get(c.key):
                again, refused = await box.alone(
                    c,
                    wazuh_sandbox.chain(c, live),
                    [events[n][1] for n in contested[c.key]],
                )
                if refused:
                    # Not a 0: the copy may have matched every event it lost.
                    whys[c.rule_id] = f"{wazuh_sandbox.UNCHECKED}{refused}"
                    continue
                for n, output in zip(contested[c.key], again):
                    mine[n] = output
            tallies[c.key] = wazuh_sandbox.count(
                [d for d, _ in events],
                mine,
                {c.key: windows[c.rule_id][0]},
                total,
                version,
            )
        live = [c for c in live if c.key in tallies]
        # The shadow count is the estimate across the window, not the sample's.
        results = {
            c.rule_id: (
                tallies[c.key].estimate(c.key),
                tallies[c.key].hits.get(c.key, []),
                None,
            )
            for c in live
        }
        sampled = {c.rule_id: tallies[c.key].sampled(c.key) for c in live}
        return "ran", results, whys, sampled
    except WazuhError as exc:
        why = f"{wazuh_sandbox.FAILED}{exc}"
        return "ran", {}, {**{c.rule_id: why for c in counted}, **whys}, None
    finally:
        if ours:
            # Frees what this run's uploads took; the next run (hours later)
            # finds it fresh. Not waited for, so it adds no time to the run.
            try:
                await box.restart()
            except WazuhError as exc:
                logger.warning("Wazuh sandbox: restart after a run failed: %s", exc)
        await box.close()


def _run_wazuh_copies(copies: List[Copy], now: datetime, report: RolloutReport) -> None:
    """Shadow runs of Wazuh copies over the archive, on elastic-siem's indexer and
    budget. A live copy is the manager's to run. A copy the archive query can't
    reproduce is counted by Vigil's Wazuh sandbox on a sample of the archive
    (``wazuh_sandbox``) when one is configured. A copy neither can count, or
    whose archive is off, is not validated: its runs read unknown with the
    reason and its Sees is unknown, so it never promotes. On Wazuh 5 no XML
    copy is checked: shadow and the sandbox say so; a Wazuh 5 (YAML) copy runs
    over ``wazuh-events-v5*`` (``_run_wazuh5_copies``), and on 4.x says it can't."""
    shadow = [c for c in copies if c.stage == "shadow"]
    sigma = [c for c in shadow if wazuh_shadow.is_sigma(c.toml)]
    xml = [c for c in shadow if c not in sigma]
    if shadow and wazuh.is_v5():
        if xml:
            report.written += _write_unrunnable([(c, wazuh.V5_XML) for c in xml], now)
            report.written += _write_sees(
                [(c, "unknown", wazuh.V5_XML) for c in xml], now, data_source=None
            )
            report.skipped.append(wazuh.V5_XML)
        if sigma:
            _run_wazuh5_copies(sigma, now, report)
        return
    if sigma:
        why = f"{wazuh_shadow.CANT}{wazuh_shadow.V4_SIGMA}"
        report.written += _write_unrunnable([(c, why) for c in sigma], now)
        report.written += _write_sees(
            [(c, "unknown", why) for c in sigma], now, data_source=None
        )
    # The 4.x path reads XML copies only, the sandbox's loaded set too.
    copies = [c for c in copies if not wazuh_shadow.is_sigma(c.toml)]
    shadow = xml
    plan = {c.rule_id: wazuh_shadow.translate(c.toml) for c in shadow}
    sandbox = wazuh_sandbox.configured()
    blocked: List[Tuple[Copy, str]] = []
    counted: List[Copy] = []
    for c in shadow:
        why = plan[c.rule_id].why
        if not why:
            continue
        hard = wazuh_sandbox.refusal(c.toml)
        if hard:
            blocked.append((c, hard))
        elif sandbox is None:
            blocked.append((c, f"{why}; {wazuh_sandbox.NO_SANDBOX}"))
        elif not sandbox["password"]:
            blocked.append((c, f"{why}; {wazuh_sandbox.NO_PASSWORD}"))
        else:
            counted.append(c)
    ready = [c for c in shadow if not plan[c.rule_id].why]

    def unvalidated(why: str) -> None:
        every = blocked + [(c, why) for c in ready + counted]
        report.written += _write_unrunnable(every, now)
        report.written += _write_sees([(c, "unknown", w) for c, w in every], now)

    why, config = wazuh_sees.indexer()
    if why:
        unvalidated(f"{wazuh_shadow.CANT}{why}")
        report.skipped.append(why)
        return
    per_hour = config.get("max_searches_per_hour")
    per_hour = sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)
    service = kibana.service_of(config)

    async def _go() -> Tuple[str, Dict[int, tuple], tuple]:
        boxed: tuple = ("wait", {}, {}, None)
        try:
            if not ready and not counted:
                return "ran", {}, boxed
            on = await _archive_events(service, per_hour, report)
            if on is None:
                report.deferred += len(ready) + len(counted)
                return "deferred", {}, boxed
            if not on:
                return "off", {}, boxed
            ran = (
                await _run_all(
                    INTEGRATION, service, _wazuh_query, ready, per_hour, now, report
                )
                if ready
                else {}
            )
            if counted and sandbox is not None:
                boxed = await _sandboxed(
                    service, sandbox, counted, copies, per_hour, now, report
                )
            return "ran", ran, boxed
        finally:
            await service.close()

    try:
        state, results, boxed = asyncio.run(_go())
    except Exception as exc:  # noqa: BLE001 -- the copies stay as they were
        report.error = report.error or f"wazuh: {type(exc).__name__}: {exc}"
        return
    if state == "deferred":
        return
    if state == "off":
        unvalidated(wazuh_shadow.ARCHIVES_OFF)
        return
    _, box_results, box_whys, sampled = boxed
    blocked += [(c, box_whys[c.rule_id]) for c in counted if c.rule_id in box_whys]
    report.written += _write_unrunnable(blocked, now)
    ok = f"{wazuh_shadow.ARCHIVES} has events in {sees.DAYS}d"
    report.written += _write_sees(
        [(c, "unknown", w) for c, w in blocked]
        + [(c, "pass", ok) for c in ready if c.rule_id in results]
        + [(c, "pass", ok) for c in counted if c.rule_id in box_results],
        now,
    )
    _finish(ready, results, now, report)
    if box_results:
        _finish(
            [c for c in counted if c.rule_id in box_results],
            box_results,
            now,
            report,
            sampled,
        )


def _run_wazuh5_copies(
    copies: List[Copy], now: datetime, report: RolloutReport
) -> None:
    """Shadow runs of Wazuh 5 copies over the streams Wazuh would run each on:
    its integration's detector source streams (``wazuh.integration_titles``),
    or every ``wazuh-events-v5*`` stream when the integration names none, on
    elastic-siem's indexer and budget, as 4.x copies run over the archive.
    Fields are read with field caps (metadata, no search). A copy's Sees is
    whether those streams had events in ``sees.DAYS`` (one search per
    integration); a copy ``translate_v5`` refuses, or whose streams had none,
    has runs unknown with the reason and never promotes."""
    events = wazuh.EVENTS

    def unvalidated(pairs: List[Tuple[Copy, str]]) -> None:
        report.written += _write_unrunnable(pairs, now)
        report.written += _write_sees(
            [(c, "unknown", w) for c, w in pairs], now, data_source=events
        )

    why, config = wazuh_sees.indexer()
    if why:
        unvalidated([(c, f"{wazuh_shadow.CANT}{why}") for c in copies])
        report.skipped.append(why)
        return
    try:
        integrations = wazuh.integration_titles()
    except wazuh.NotRead as exc:
        unvalidated([(c, f"{wazuh_shadow.CANT}{exc}") for c in copies])
        report.skipped.append(str(exc))
        return
    except ValueError as exc:  # the copies stay as they were
        report.error = report.error or f"wazuh: {exc}"
        return
    per_hour = config.get("max_searches_per_hour")
    per_hour = sees.DEFAULT_PER_HOUR if per_hour is None else max(int(per_hour), 0)
    product: Dict[int, str] = {}
    fields: Set[str] = set()
    for c in copies:
        try:
            doc = wazuh_shadow.rule_v5(c.toml)
        except ValueError:
            continue  # translate_v5 says why
        product[c.rule_id] = wazuh_shadow.product(doc)
        fields.update(wazuh_shadow.detection_fields(doc))
    # The streams each integration's detector reads, else every events stream.
    streams = {
        name: ",".join(integrations[name].sources) or events
        for name in set(product.values())
        if name in integrations
    }
    service = kibana.service_of(config)

    async def _go() -> Tuple[str, Dict[int, Any], Dict[str, bool], Dict[int, tuple]]:
        try:
            why, exists_ = await wazuh_sees.indices(service, (events,))
            if why:
                raise RuntimeError(why)
            if not exists_[events]:
                return "off", {}, {}, {}
            named = sorted(
                {s for i in streams.values() for s in i.split(",")} - {events}
            )
            if named:  # exact names: a stream's backing index is .ds-<stream>-<n>
                held = await service.indices_matching(",".join(named))
                exists_.update({n: _has_stream(n, held) for n in named})
            types = (
                await service.field_types(events, sorted(fields), unindexed=True)
                if fields
                else {}
            )
            plans = {
                c.rule_id: wazuh_shadow.translate_v5(c.toml, types) for c in copies
            }
            seen: Dict[str, bool] = {}
            for name in sorted(
                {
                    product[c.rule_id]
                    for c in copies
                    if not plans[c.rule_id].why and product[c.rule_id] in streams
                }
            ):
                if not any(exists_[s] for s in streams[name].split(",")):
                    seen[name] = False  # none of its streams has an index
                    continue
                if not search_budget.spend(
                    INTEGRATION, per_hour, f"overlay:wazuh-events:{name}"
                ):
                    continue  # its copies wait for the next run
                report.searched += 1
                total, _ = await service.dsl_search(
                    _present(streams[name], exists_),
                    {"match_all": {}},
                    {"@timestamp": {"gte": f"now-{sees.DAYS}d"}},
                    0,
                )
                seen[name] = total > 0
            ready = [
                c
                for c in copies
                if not plans[c.rule_id].why and seen.get(product[c.rule_id])
            ]

            async def query(
                svc: Any, copy: Copy, start: datetime, end: datetime
            ) -> Tuple[int, List[Dict[str, Any]]]:
                window = {
                    "@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}
                }
                return await svc.dsl_search(
                    _present(streams[product[copy.rule_id]], exists_),
                    plans[copy.rule_id].query,
                    window,
                    MAX_DOCS,
                )

            ran = (
                await _run_all(
                    INTEGRATION, service, query, ready, per_hour, now, report
                )
                if ready
                else {}
            )
            return "ran", plans, seen, ran
        finally:
            await service.close()

    try:
        state, plans, seen, results = asyncio.run(_go())
    except Exception as exc:  # noqa: BLE001 -- the copies stay as they were
        report.error = report.error or f"wazuh: {type(exc).__name__}: {exc}"
        return
    if state == "off":
        unvalidated([(c, wazuh_shadow.EVENTS_OFF) for c in copies])
        return
    unvalidated([(c, plans[c.rule_id].why) for c in copies if plans[c.rule_id].why])
    # An integration gone since the copy was saved: Wazuh wouldn't run it.
    unvalidated(
        [
            (
                c,
                f"{wazuh_shadow.CANT}{product[c.rule_id]!r} is no longer an "
                "integration of this Wazuh 5 install",
            )
            for c in copies
            if not plans[c.rule_id].why and product[c.rule_id] not in streams
        ]
    )

    def where(name: str) -> str:
        if integrations[name].sources:
            return f"{name}'s detector streams ({streams[name]})"
        return f"{events} ({name}'s detector names no stream)"

    def _write_sees_by_stream(rows: List[Tuple[Copy, str, str]]) -> None:
        by: Dict[str, List[Tuple[Copy, str, str]]] = {}
        for row in rows:
            by.setdefault(streams[product[row[0].rule_id]], []).append(row)
        for data_source, group in by.items():
            report.written += _write_sees(group, now, data_source=data_source)

    quiet = [
        (c, f"no events in {where(product[c.rule_id])} in {sees.DAYS}d")
        for c in copies
        if not plans[c.rule_id].why and seen.get(product[c.rule_id]) is False
    ]
    # Runs can't validate it; its Sees fails: its streams send nothing.
    report.written += _write_unrunnable(
        [(c, f"{wazuh_shadow.CANT}{why}") for c, why in quiet], now
    )
    _write_sees_by_stream([(c, "fail", why) for c, why in quiet])
    report.deferred += sum(
        1
        for c in copies
        if not plans[c.rule_id].why
        and product[c.rule_id] in streams
        and product[c.rule_id] not in seen
    )
    ran = [c for c in copies if c.rule_id in results]
    _write_sees_by_stream(
        [
            (c, "pass", f"events in {where(product[c.rule_id])} in {sees.DAYS}d")
            for c in ran
        ]
    )
    _finish(ran, results, now, report)


def _has_stream(name: str, indices: List[str]) -> bool:
    return name in indices or any(
        re.fullmatch(rf"\.ds-{re.escape(name)}-\d+", i) for i in indices
    )


def _present(streams: str, exists: Mapping[str, bool]) -> str:
    """The streams of ``streams`` that have an index: a missing one fails a search."""
    return ",".join(s for s in streams.split(",") if exists.get(s)) or streams
