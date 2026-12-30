"""Task scheduler for periodic daemon operations."""

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

from core.config import get_settings
from core.daemon_config import SchedulerConfig
from core.llm.bifrost.admin import refresh_gateway_rates, run_gateway_rates_refresher
from core.storage.connection import get_db_manager
from core.time import utcnow
from core.workflows.enablement import is_enabled
from core.workflows.routing import DETECTION_GAPS_WORKFLOW, SCHEDULED_WORKFLOW
from services.daemon.probes import inject_probes, score_probes
from services.daemon.threat_feed_poller import ThreatFeedPoller

logger = logging.getLogger(__name__)

# Each sync reads every repo in full; hourly sees a deleted rule soon enough.
DETECTION_RULES_SYNC_INTERVAL = 3600
DETECTION_GAPS_INTERVAL = 86400
SITE_REFRESH_INTERVAL = 86400
# Often enough that a comparison stops within a minute of its window's end.
SCHEDULED_COMPARISON_INTERVAL = 60
# Jira read-back (#6223): fixed, never faster than once a minute.
JIRA_READBACK_INTERVAL = 120
# Security Hub re-evaluates a control at most daily: hourly is plenty (#6589).
FIX_CONFIRM_INTERVAL = 3600
# An act with an end time is undone within this long of it (#6359).
END_ACTS_INTERVAL = 60
# A confirmed containment is read back from its tool about once an hour (#7014).
CHECK_CONTAINMENTS_INTERVAL = 3600
SLACK_READBACK_INTERVAL = 120
# Each confirmed indicator's sighting in OpenCTI (#7247). Fixed, no setting.
OPENCTI_SIGHTINGS_INTERVAL = 300
# A run left going on a case closed after it started is stopped within a minute (#7150).
CLOSED_CASE_RUNS_INTERVAL = 60
# A handoff's hander is told within a minute of its acknowledgment falling due (#6750).
HANDOFF_OVERDUE_INTERVAL = 60


def _sandbox_poll_enabled() -> bool:
    return get_settings().sandbox_auto_submit


def _sandbox_poll_interval() -> int:
    return max(30, get_settings().sandbox_poll_interval)


def _last_scheduled_at(
    workflow_id: str, trigger_type: str = "scheduled", *, strict: bool = False
) -> Optional[datetime]:
    """When ``workflow_id`` was last queued by the scheduler with ``trigger_type``;
    None if never or the read failed (``strict``: a failed read raises).

    Intel rows share kind "schedule" but must not hold back the hunt, nor a
    scheduled emulation the daily gaps run.
    """
    try:
        from sqlalchemy import func

        from core.storage.models import IntakeTrigger

        with get_db_manager().session_scope() as session:
            return (
                session.query(func.max(IntakeTrigger.created_at))
                .filter(
                    IntakeTrigger.kind == "schedule",
                    IntakeTrigger.payload["trigger_type"].astext == trigger_type,
                    IntakeTrigger.payload["workflow_id"].astext == workflow_id,
                )
                .scalar()
            )
    except Exception as e:  # noqa: BLE001 -- a hunt with no history still runs
        if strict:
            raise
        logger.warning("could not read when %s was last queued: %s", workflow_id, e)
        return None


@dataclass
class ScheduledTask:
    """Represents a scheduled task."""

    name: str
    func: Callable
    interval: int  # seconds
    last_run: Optional[datetime] = None  # last success
    consecutive_failures: int = 0
    last_error: Optional[str] = None  # exception class name, never the message
    # Backoff after a failure; kept apart from last_run so the restored clocks hold.
    retry_at: Optional[datetime] = None


class TaskScheduler:
    """Manages periodic tasks for the SOC daemon."""

    def __init__(self, config: SchedulerConfig):
        self.config = config
        self._tasks: List[ScheduledTask] = []
        # The processor's input queue; probes go on it like polled findings.
        self._processor_queue: Optional[asyncio.Queue] = None
        # Set by the daemon: counts one scheduler-loop pass on /health.
        self.note_pass: Optional[Callable[[], None]] = None

        # Services (lazy loaded)
        self._data_service = None
        # The site traffic read in progress, if any (#6516).
        self._site_traffic: Optional[asyncio.Task] = None
        # The intake check in progress, if any (#6748).
        self._intake_check: Optional[asyncio.Task] = None

        # Stats
        self.stats = {
            "tasks_run": 0,
            "threat_hunts": 0,
            "probes_injected": 0,
            "probes_scored": 0,
            "cleanups_run": 0,
            "errors": 0,
            "tasks": {},
        }

        # Register default tasks
        self._register_default_tasks()
        for task in self._tasks:
            self._note_task(task)

    def _register_default_tasks(self):
        """Register default scheduled tasks."""
        # Always registered: each tick asks whether the hunt is turned off.
        self._tasks.append(
            ScheduledTask(
                name="threat_hunt",
                func=self._run_threat_hunt,
                interval=self.config.threat_hunt_interval,
            )
        )

        self._tasks.append(
            ScheduledTask(
                name="detection_gaps",
                func=self._run_detection_gaps,
                interval=DETECTION_GAPS_INTERVAL,
            )
        )

        # Hourly tick (#6771); the stored interval since the last scheduled
        # emulation row, read on each tick, paces it, so no restored clock.
        self._tasks.append(
            ScheduledTask(
                name="scheduled_emulation",
                func=self._run_scheduled_emulation,
                interval=3600,
            )
        )

        # Not in run()'s restored clocks: it runs at startup, and the row's
        # "seen" state keeps a restart from queueing it twice.
        self._tasks.append(
            ScheduledTask(
                name="site_refresh",
                func=self._run_site_refresh,
                interval=SITE_REFRESH_INTERVAL,
            )
        )

        self._tasks.append(
            ScheduledTask(
                name="cleanup",
                func=self._run_cleanup,
                interval=self.config.cleanup_interval,
            )
        )

        # Beside cleanup's expiry of unanswered asks: acts past their end time,
        # or whose case closed, are undone as the system (#6359).
        self._tasks.append(
            ScheduledTask(
                name="end_acts",
                func=self._run_end_acts,
                interval=END_ACTS_INTERVAL,
            )
        )

        # Each confirmed containment read back from its tool, about hourly (#7014).
        self._tasks.append(
            ScheduledTask(
                name="check_containments",
                func=self._run_check_containments,
                interval=CHECK_CONTAINMENTS_INTERVAL,
            )
        )

        # Runs left going on closed cases: a stop the close could not make (#7150).
        self._tasks.append(
            ScheduledTask(
                name="stop_closed_case_runs",
                func=self._run_stop_closed_case_runs,
                interval=CLOSED_CASE_RUNS_INTERVAL,
            )
        )

        # Hourly tick; the day-scoped finding_id makes the injection once a day.
        if self.config.probes_enabled:
            self._tasks.append(
                ScheduledTask(
                    name="probe_sweep",
                    func=self._run_probe_sweep,
                    interval=self.config.probe_interval,
                )
            )

        # Sandbox poller — only runs when auto-submit is enabled
        if _sandbox_poll_enabled():
            self._tasks.append(
                ScheduledTask(
                    name="sandbox_poll",
                    func=self._run_sandbox_poll,
                    interval=_sandbox_poll_interval(),
                )
            )

        # Hourly tick: each agent's waiting close looked at again, closed once
        # nothing is left, or dropped (#7149). A run finishing looks sooner.
        self._tasks.append(
            ScheduledTask(
                name="settle_waiting_closes",
                func=self._run_settle_waiting_closes,
                interval=3600,
            )
        )

        # Hourly tick; the trail check inside makes the entry once a day, across
        # replicas and restarts (#4177).
        self._tasks.append(
            ScheduledTask(
                name="mfa_coverage",
                func=self._run_mfa_coverage,
                interval=3600,
            )
        )

        # Hourly tick; each source's due days, read once closed two hours, are
        # inside (#6516), under an advisory lock across replicas.
        self._tasks.append(
            ScheduledTask(
                name="site_traffic",
                func=self._run_site_traffic,
                interval=3600,
            )
        )

        # Hourly tick; each source's settled hours are checked inside (#6748),
        # under an advisory lock across replicas.
        self._tasks.append(
            ScheduledTask(
                name="intake_check",
                func=self._run_intake_check,
                interval=3600,
            )
        )

        # Same shape: the once-per-stale-period check is inside (#4175).
        self._tasks.append(
            ScheduledTask(
                name="breached_list",
                func=self._run_breached_list,
                interval=3600,
            )
        )

        self._tasks.append(
            ScheduledTask(
                name="threat_feed_poll",
                func=self._run_threat_feed_poll,
                interval=ThreatFeedPoller.poll_interval_seconds(),
            )
        )

        # Hourly tick; the setting, the daily count and the one queued row pace it.
        # Its own task: the feed poller returns early without a TAXII feed.
        self._tasks.append(
            ScheduledTask(
                name="kev_hunts",
                func=self._run_kev_hunts,
                interval=3600,
            )
        )

        self._tasks.append(
            ScheduledTask(
                name="detection_rules_sync",
                func=self._run_detection_rules_sync,
                interval=DETECTION_RULES_SYNC_INTERVAL,
            )
        )

        # Fixed, no setting (#6223): each tick returns at once with Jira unset.
        self._tasks.append(
            ScheduledTask(
                name="jira_readback",
                func=self._run_jira_readback,
                interval=JIRA_READBACK_INTERVAL,
            )
        )

        # Fixed interval (#6750): each tick reads the open cases with a handoff; when
        # one is due is the unclaimed_alarm_minutes setting (#7018).
        self._tasks.append(
            ScheduledTask(
                name="handoff_overdue",
                func=self._run_handoff_overdue,
                interval=HANDOFF_OVERDUE_INTERVAL,
            )
        )

        # Fixed, no setting (#6589): each tick returns at once with no delivered fix.
        self._tasks.append(
            ScheduledTask(
                name="fix_confirm",
                func=self._run_fix_confirm,
                interval=FIX_CONFIRM_INTERVAL,
            )
        )

        # Hourly, no setting (#7383): returns at once with no weakness whose act
        # changed since it was last tested.
        self._tasks.append(
            ScheduledTask(
                name="weakness_retest",
                func=self._run_weakness_retest,
                interval=FIX_CONFIRM_INTERVAL,
            )
        )

        # Fixed, no setting (#6224): each tick returns at once with Slack disabled.
        self._tasks.append(
            ScheduledTask(
                name="slack_readback",
                func=self._run_slack_readback,
                interval=SLACK_READBACK_INTERVAL,
            )
        )

        # Fixed, no setting (#7247): each tick returns at once with write_as blank.
        self._tasks.append(
            ScheduledTask(
                name="opencti_sightings",
                func=self._run_opencti_sightings,
                interval=OPENCTI_SIGHTINGS_INTERVAL,
            )
        )

        # Always registered (#6078): the model record and the model-change
        # judgement read comparisons with the supervisory model off. Each tick
        # reads the window; with none set it does nothing.
        self._tasks.append(
            ScheduledTask(
                name="scheduled_comparison",
                func=self._run_scheduled_comparison,
                interval=SCHEDULED_COMPARISON_INTERVAL,
            )
        )

        # Asked often; the tick itself runs a check only when the last one, here or
        # on another replica, is an interval old. A skip still counts as a run
        # here, so asking at the full interval would let a check slip by up to one.
        if self.config.supervisory_enabled:
            from core.supervisory.worker import poll_seconds

            self._tasks.append(
                ScheduledTask(
                    name="supervisory_check",
                    func=self._run_supervisory_check,
                    interval=poll_seconds(self.config.supervisory_interval),
                )
            )

    def _note_task(self, task: ScheduledTask) -> None:
        """Publish the task's state on /status (a fresh dict, never mutated)."""
        self.stats["tasks"][task.name] = {
            "consecutive_failures": task.consecutive_failures,
            "last_success": task.last_run.isoformat() if task.last_run else None,
            "last_error": task.last_error,
        }

    def set_processor_queue(self, queue: asyncio.Queue):
        """Set the processor's input queue that probe sweeps inject onto."""
        self._processor_queue = queue

    def _init_services(self):
        """Initialize required services."""
        try:
            from core.storage.database_data_service import DatabaseDataService

            self._data_service = DatabaseDataService()
            logger.info("Database service initialized for scheduler")
        except Exception as e:
            logger.error(f"Failed to initialize database service: {e}")

    async def run(self, shutdown_event: asyncio.Event):
        """Run the scheduler loop."""
        logger.info("Task scheduler starting...")
        self._init_services()
        # Pricing reads this process's own copy of the gateway's rates.
        await refresh_gateway_rates()
        rates_refresher = asyncio.create_task(run_gateway_rates_refresher())

        # The hunt's and the gaps run's clocks survive a restart; the other tasks
        # run on the first tick.
        queued = {
            "threat_hunt": SCHEDULED_WORKFLOW,
            "detection_gaps": DETECTION_GAPS_WORKFLOW,
        }
        for task in self._tasks:
            if task.name in queued:
                task.last_run = await asyncio.to_thread(
                    _last_scheduled_at, queued[task.name]
                )
                self._note_task(task)

        # Main scheduling loop. A task that blocks holds the counter.
        while not shutdown_event.is_set():
            if self.note_pass is not None:
                self.note_pass()
            now = utcnow()

            for task in self._tasks:
                if task.retry_at is not None:
                    should_run = now >= task.retry_at
                else:
                    should_run = (
                        task.last_run is None
                        or (now - task.last_run).total_seconds() >= task.interval
                    )
                if not should_run:
                    continue
                try:
                    logger.info("Running scheduled task: %s", task.name)
                    await task.func()
                except Exception as e:
                    task.consecutive_failures += 1
                    task.last_error = type(e).__name__
                    # 60 s, 120 s, 240 s ... capped at the task's own interval.
                    delay = min(
                        60 * 2 ** min(task.consecutive_failures - 1, 20), task.interval
                    )
                    task.retry_at = utcnow() + timedelta(seconds=delay)
                    logger.error("Scheduled task %s failed: %s", task.name, e)
                    self.stats["errors"] += 1
                else:
                    task.last_run = now
                    task.consecutive_failures = 0
                    task.last_error = None
                    task.retry_at = None
                    self.stats["tasks_run"] += 1
                self._note_task(task)

            # Check every minute
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=60)
                break
            except asyncio.TimeoutError:
                pass

        rates_refresher.cancel()
        logger.info("Task scheduler stopped")

    async def _run_threat_hunt(self):
        """Open a hypothesis-driven hunt on the orchestrator's intake.

        Queued rather than run here: the orchestrator owns the investigation
        record, the budget and the reconcile, and a second path to any of those
        would be a second set of guardrails.
        """
        if not is_enabled(SCHEDULED_WORKFLOW):
            logger.info(
                "Scheduled threat hunt skipped: %s is turned off", SCHEDULED_WORKFLOW
            )
            return
        logger.info("Starting scheduled threat hunt...")
        self.stats["threat_hunts"] += 1

        hypothesis = self._hunt_hypothesis()
        from core.storage.intake_queue import insert_intake_trigger

        insert_intake_trigger(
            kind="schedule",
            priority="low",
            payload={
                "workflow_id": SCHEDULED_WORKFLOW,
                "trigger_type": "scheduled",
                "finding_ids": [],
                "hypothesis": hypothesis,
            },
        )
        logger.info(
            "Queued a scheduled threat hunt: %s",
            hypothesis or "the definition's hypotheses",
        )

    async def _run_detection_gaps(self):
        """The daily detection gaps run (``services.daemon.gaps.start_gaps_run``)."""
        from services.daemon.gaps import NOT_QUEUED, QUEUED, start_gaps_run

        outcome = await start_gaps_run()
        if outcome.blind_spots:
            # Not handed to the run, so this line is where a new one shows.
            logger.info(
                "Daily detection gaps run: new blind spots, no rule drafted: %s",
                "; ".join(outcome.blind_spots),
            )
        if outcome.status == NOT_QUEUED:
            logger.error("Daily detection gaps run: %s", outcome.message)
        elif outcome.status == QUEUED:
            logger.info("Queued the daily detection gaps run: %s", outcome.message)
        else:
            logger.info("Daily detection gaps run: %s", outcome.message)

    async def _run_scheduled_emulation(self):
        """Queue the scheduled emulation when due (``services.daemon.scheduled_emulation``)."""
        from services.daemon.scheduled_emulation import run_pass

        await run_pass()

    async def _run_site_refresh(self):
        """The daily site refresh (``core.site_proposal.start_refresh``)."""
        from core.site_proposal import NOT_QUEUED, QUEUED, start_refresh

        outcome = await start_refresh()
        if outcome["status"] == NOT_QUEUED:
            logger.error("Daily site refresh: %s", outcome["message"])
        elif outcome["status"] == QUEUED:
            logger.info(
                "Queued the daily site refresh (intake row %s)", outcome["intake_id"]
            )
        else:
            logger.info("Daily site refresh: %s", outcome["message"])

    # What this hunt is out to test, read off the techniques the estate is showing, so
    # a nightly hunt follows it rather than repeating one fixed question.
    def _hunt_hypothesis(self) -> str:
        if not self._data_service:
            return ""
        try:
            findings = self._data_service.get_findings(limit=500)
        except Exception:  # noqa: BLE001 -- a hunt with no steer is still a hunt
            logger.exception("could not read findings to steer the scheduled hunt")
            return ""

        named = [
            str(entry["technique"])
            for entry in (self._get_top_techniques(findings, 3) if findings else [])
            if entry.get("technique")
        ]
        if not named:
            return ""
        return (
            f"Activity consistent with {', '.join(named)} is present in the estate "
            "and has not been explained"
        )

    def _get_top_techniques(self, findings: List[Dict], limit: int) -> List[Dict]:
        """Get top MITRE techniques from findings."""
        technique_counts = {}
        for finding in findings:
            mitre = finding.get("mitre_predictions", {})
            for technique in mitre.keys():
                technique_counts[technique] = technique_counts.get(technique, 0) + 1

        sorted_techniques = sorted(technique_counts.items(), key=lambda x: -x[1])[
            :limit
        ]
        return [{"technique": t, "count": c} for t, c in sorted_techniques]

    async def _run_cleanup(self):
        """Clean up old data."""
        logger.info("Running scheduled cleanup...")
        self.stats["cleanups_run"] += 1

        # Findings and processed events are intentionally not pruned here:
        # retention for them is a Settings phase 2 decision, not this
        # sweep's (#1741). The cutoff below drives only the read log sweep.
        cutoff = utcnow() - timedelta(days=self.config.cleanup_retention_days)

        # Dedup sets are pruned by RedisDedupSet itself (TTL + size cap)

        # Approvals nobody will ever answer (#675). Off-thread because each
        # expiry is its own write and the sweep is unbounded, while this runs on
        # the daemon's event loop.
        from core.response.checkpoints import expire_stale

        expired = await asyncio.to_thread(
            expire_stale, self.config.approval_expiry_days
        )
        if expired:
            logger.info("Cleanup expired %d unanswered approvals", expired)

        # The episodic read log (#732), the one part of the memory tier with a
        # retention policy. Off-thread for the same reason the sweep above is.
        from core.memory.recall import expire_read_log

        reads = await asyncio.to_thread(expire_read_log, cutoff)
        if reads:
            logger.info("Cleanup removed %d episodic read log rows", reads)

        # Entity facts past their time to live, or whose Case closed (#4741).
        from core.integrations import entity_facts

        facts = await asyncio.to_thread(entity_facts.sweep)

        # Model call bodies past their 30 days; the rows and their facts stay.
        from core.storage.call_bodies import expire_bodies

        bodies = await asyncio.to_thread(expire_bodies)

        # Site traffic totals and read states past their 90 days (#6516).
        from core.site_traffic import expire as expire_traffic

        traffic = await asyncio.to_thread(expire_traffic)

        logger.info(
            "Cleanup complete: expired %d unanswered approvals, removed %d "
            "episodic read log rows, removed %d entity facts, cleared the "
            "bodies of %d model calls, removed %d site traffic rows",
            expired,
            reads,
            sum(facts.values()),
            bodies,
            traffic,
        )

        return {
            "cutoff_date": cutoff.isoformat(),
            "approvals_expired": expired,
            "read_log_removed": reads,
            "entity_facts_removed": facts,
            "call_bodies_cleared": bodies,
            "site_traffic_removed": traffic,
        }

    async def _run_end_acts(self):
        """Undo the acts whose end time passed or whose case closed (#6359), and
        read again the host captures still asked for (#7656)."""
        from core.response.capture import poll
        from core.response.containment import end_due

        ended = await end_due()
        if ended:
            logger.info("Ended %d acts at their end time or case close", ended)
        read = await poll()
        if read:
            logger.info("Recorded %d host captures from their tools", read)

    async def _run_check_containments(self):
        """Read each confirmed containment back from its tool (#7014)."""
        from core.response.containment import check_confirmed

        read = await check_confirmed()
        if read:
            logger.info("Checked %d confirmed containments with their tools", read)

    async def _run_settle_waiting_closes(self):
        """Each agent's waiting close, settled or dropped where it now may (#7149)."""
        from core.workflows.run_bridge_router import settle_waiting_closes

        closed = await asyncio.to_thread(settle_waiting_closes)
        if closed:
            logger.info("Closed %d cases whose waiting close settled", closed)

    async def _run_stop_closed_case_runs(self):
        """Stop the runs still going on cases closed after they started (#7150)."""
        from core.cases.close_stop import sweep

        stopped = await asyncio.to_thread(sweep)
        if stopped:
            logger.info("Stopped %d runs left going on closed cases", stopped)

    async def _run_supervisory_check(self):
        """The supervisory model's check: hold and release, then run each check."""
        from core.supervisory import worker

        done = await asyncio.to_thread(worker.tick)
        if done is not None:
            logger.info("Supervisory check: %s", done)

    async def _run_scheduled_comparison(self):
        """Start or stop a scheduled model comparison (``core.reporting.scheduled_comparison``)."""
        from core.reporting import scheduled_comparison

        done = await scheduled_comparison.tick()
        if done is not None:
            logger.info("Scheduled model comparison: %s", done)

    async def _run_mfa_coverage(self):
        """Today's count of people who can sign in without MFA, on the trail."""
        from core.auth.mfa_coverage import record_daily

        if await asyncio.to_thread(record_daily):
            logger.info("Recorded today's count of people without MFA")

    async def _run_site_traffic(self):
        """The daily site traffic totals between declared ends (#6516). Started in
        the background: a read can take minutes and must not hold the loop."""
        from core.site_traffic import run

        if self._site_traffic is not None and not self._site_traffic.done():
            return

        async def read():
            try:
                if done := await run():
                    logger.info("Site traffic read: %s", done)
            except Exception as exc:  # noqa: BLE001 - the next tick asks again
                logger.error("Site traffic read failed: %s", type(exc).__name__)

        self._site_traffic = asyncio.create_task(read())

    async def _run_intake_check(self):
        """Each settled hour's upstream alert IDs against stored findings (#6748).
        Started in the background: listing and recovery can take minutes."""
        from core.federation.intake_check import run

        if self._intake_check is not None and not self._intake_check.done():
            return

        async def check():
            try:
                if done := await run(self._processor_queue):
                    logger.info("Intake check: %s", done)
            except Exception as exc:  # noqa: BLE001 - the next tick asks again
                logger.error("Intake check failed: %s", type(exc).__name__)

        self._intake_check = asyncio.create_task(check())

    async def _run_jira_readback(self):
        """Read back the Jira issues exported cases have (#6223)."""
        from core.cases.jira_readback import poll
        from services.daemon.kev_hunts import orchestrator_on

        read = await asyncio.to_thread(poll, orchestrator_on)
        if read:
            logger.info("Read back %d Jira issue(s)", read)

    async def _run_handoff_overdue(self):
        """Tell each hander, once, of a handoff not acknowledged in time (#6750),
        post each new handoff's one chat message, without the title (#7018), and
        follow up confirmed attacks nobody took (#7020)."""
        from core.cases.case_handoff import (
            claim_handoff_chats,
            escalate_overdue_handoffs,
            record_handoff_chat,
        )
        from services.daemon.orchestrator import send_chat

        try:
            await self._run_alarm_followup()
        except Exception:  # noqa: BLE001 - the handoffs still run
            logger.exception("alarm follow-up not run this tick")
        try:
            told = await asyncio.to_thread(escalate_overdue_handoffs)
            if told:
                logger.info("Recorded %d overdue handoff(s)", told)
        except Exception:  # noqa: BLE001 - the chat half still runs
            logger.exception("overdue handoffs not read this tick")
        for case_id, message in await asyncio.to_thread(claim_handoff_chats):
            outcome = await send_chat(
                None, "Case assigned", message, case_id=case_id, with_title=False
            )
            try:
                await asyncio.to_thread(record_handoff_chat, case_id, outcome)
            except (
                Exception
            ):  # noqa: BLE001 - the message went or did not; the tick goes on
                logger.exception("handoff chat on case %s not recorded", case_id)

    async def _run_alarm_followup(self):
        """Follow up each confirmed attack nobody took in time, and each challenge
        nobody answered, once per timer, then send what they owe: chat posts, pages
        and resolves (#7020, #7142)."""
        from core.cases import case_alarm
        from core.integrations.pagerduty.page import (
            ATTACK_PAGE,
            CHALLENGE_PAGE,
            page_unclaimed,
            resolve_page,
        )
        from services.daemon.orchestrator import send_chat

        try:
            followed = await asyncio.to_thread(
                case_alarm.tick, HANDOFF_OVERDUE_INTERVAL
            )
            if followed:
                logger.info(
                    "Followed up %d unclaimed attack(s) or challenge(s)", followed
                )
        except Exception:  # noqa: BLE001 - what is owed still goes
            logger.exception("alarm timers not kept this tick")
        for job in await asyncio.to_thread(case_alarm.claim_outbox):
            if job["kind"] == "chat":
                said = await send_chat(
                    None,
                    "Confirmed attack",
                    job["text"],
                    case_id=job["case_id"],
                    with_title=False,
                )
            elif job["kind"] == "page":
                said = await asyncio.to_thread(
                    page_unclaimed,
                    job["case_id"],
                    job["key"],
                    job["priority"],
                    CHALLENGE_PAGE if job["subject"] == "challenge" else ATTACK_PAGE,
                )
            else:
                said = await asyncio.to_thread(resolve_page, job["key"])
            try:
                await asyncio.to_thread(case_alarm.record_outbox, job, said)
            except Exception:  # noqa: BLE001 - it went or did not; the tick goes on
                logger.exception(
                    "alarm %s on case %s not recorded", job["kind"], job["case_id"]
                )

    async def _run_fix_confirm(self):
        """Confirm delivered cloud fixes: cleared, reopened or rejected (#6589)."""
        from core.response.open_fix import confirm

        # The loop in: an outside server's tool is read where its MCP client lives.
        changed = await asyncio.to_thread(confirm, asyncio.get_running_loop())
        if changed:
            logger.info("Recorded %d cloud fix outcome(s)", changed)

    async def _run_weakness_retest(self):
        """Offer a retest of each weakness whose block or fix changed (#7383)."""
        from core.detections.weakness_retests import queue_due

        try:
            queued = await asyncio.to_thread(queue_due)
            if queued:
                logger.info("Offered %d weakness retest(s) to intake", queued)
        finally:
            # Its own pass (#7677): a weakness pass that fails does not skip it.
            await self._run_containment_test()

    async def _run_containment_test(self):
        """Settle each finished containment test, then offer a test of each
        carried-out contain_workload still due (#7677)."""
        from core.integrations.mcp.client import process_mcp_client
        from core.integrations.mcp.registry import learn_undialled
        from core.response import containment_tests, emulation
        from services.daemon.scheduled_emulation import _registry

        settled = await containment_tests.settle_due()
        if settled:
            logger.info("Settled %d containment test(s)", settled)
        client = process_mcp_client()
        # As the scheduled emulation: learn what each enabled server holds, so
        # the emulators a gaps run is given are known here; with no workload
        # listed no act can be tested, so nothing is dialled.
        listed = (await asyncio.to_thread(emulation.read_emulation)).workloads
        if client is not None and listed:
            await learn_undialled(client)
        queued = await asyncio.to_thread(containment_tests.queue_due, _registry(client))
        if queued:
            logger.info("Offered %d containment test(s) to intake", queued)

    async def _run_opencti_sightings(self):
        """Keep each confirmed indicator's OpenCTI sighting on Vigil's totals (#7247)."""
        from core.cases.opencti_sightings import reconcile

        acted = await asyncio.to_thread(reconcile)
        if acted:
            logger.info("Reconciled %d OpenCTI sighting(s)", acted)

    async def _run_slack_readback(self):
        """Turn replies in cases' Slack threads into case comments (#6224), then
        answer the questions among them in the background (#7103): a model call
        must not hold the loop."""
        from core.cases import slack_ask
        from core.cases.slack_thread import poll

        written = await poll()
        if written:
            logger.info("Read back %d Slack repl(ies) as case comments", written)
        slack_ask.kick()

    async def _run_breached_list(self):
        """Record, once per stale period, that the breached-password list is over 90 days old."""
        from core.auth.breached_list import record_daily

        if await asyncio.to_thread(record_daily):
            logger.info("Recorded that the breached-password list is stale")

    async def _run_probe_sweep(self):
        """Score the probes past their hour (#924), then queue today's (#923)."""
        if self._processor_queue is None or not self._data_service:
            logger.warning(
                "Probe sweep skipped: processor queue or database unavailable"
            )
            return 0
        scored = await asyncio.to_thread(score_probes, self._data_service)
        self.stats["probes_scored"] += scored
        injected = await inject_probes(self._processor_queue, self._data_service)
        self.stats["probes_injected"] += injected
        return injected

    async def _run_sandbox_poll(self):
        """Advance pending sandbox submissions to completed reports."""
        try:
            from services.daemon.sandbox_poller import SandboxPoller
        except Exception as e:
            logger.warning(f"Sandbox poller unavailable: {e}")
            return

        poller = SandboxPoller(data_service=self._data_service)
        stats = await poller.run_once()
        if any(stats.get(k) for k in ("completed", "expired", "failed", "errors")):
            logger.info(f"Sandbox poll: {stats}")
        return stats

    async def _run_threat_feed_poll(self):
        """Pull every declared TAXII feed's indicators into threat_indicators."""
        return await ThreatFeedPoller().run_once()

    async def _run_kev_hunts(self):
        """Offer a due KEV hunt to the intake (``services.daemon.kev_hunts``)."""
        from services.daemon.kev_hunts import run_pass

        await run_pass()

    async def _run_detection_rules_sync(self):
        """Run the overlay copies (rollout), record new, changed and removed rules
        from every configured repo, judge the repo versions the import check
        holds, then move the copies' stages.

        The copies search first, so Sees spends only what they leave of each
        SIEM's hourly budget (decision 13)."""
        from core.detections.inventory import import_check, rollout
        from core.detections.inventory.sync import sync_repos

        queue = self._processor_queue
        report = await asyncio.to_thread(rollout.run_copies, queue is not None)
        try:
            await asyncio.to_thread(sync_repos)
            # Field lists only: no replay, and Splunk's one search from its budget.
            await asyncio.to_thread(import_check.sweep)
        finally:
            # The runs already moved last_success: their findings go out regardless.
            await asyncio.to_thread(rollout.run_sweep, report)
            # Put on this event loop, never from the worker thread.
            for finding in report.findings:
                await queue.put(
                    {
                        "type": "finding",
                        "source": finding["data_source"],
                        "data": finding,
                        "timestamp": utcnow().isoformat(),
                    }
                )
        return report
