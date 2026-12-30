"""API envelopes and computed payloads for the cases router.

Entity rows reuse the dump schemas; each list wrapper and each computed dict
is its own model so OpenAPI records the real JSON. Lives here rather than
under ``services/api/routers/`` because every module there must export a
``router``.
"""

from datetime import datetime
from typing import Any, List, Literal, Optional

from pydantic import BaseModel, ConfigDict

from core.storage.schemas.base import OptDateTime
from core.storage.schemas.case import CaseSchema, CaseTeam
from core.storage.schemas.case_entities import (
    CaseClosureInfoSchema,
    CaseCommentSchema,
    CaseEscalationSchema,
    CaseEvidenceSchema,
    CaseIOCSchema,
    CaseRelationshipSchema,
    CaseTaskSchema,
    CaseWatcherSchema,
)

# Whether a case's or task's stored owner is a current person (core/cases/assignee.py);
# null when unassigned. Required, so a read that forgets to fill it fails loudly.
OwnerStateField = Optional[Literal["current", "not_current"]]


class CaseSuccessResponse(BaseModel):
    """Mutation that only reports whether it landed."""

    success: bool
    # Set when an API token's write landed on a closed case (#6967): the time
    # of the close it followed, as its After-close mark.
    after_close: Optional[str] = None
    # ... and, when that case was merged away, the case it went into (#7104).
    merged_into: Optional[str] = None


class CaseClosedResponse(BaseModel):
    """A write refused because the case is closed (#6967). Nothing was written,
    and nothing retries it: reopening the case is the way to change it."""

    detail: str
    code: Literal["CASE_CLOSED"]
    case_id: str
    closed_by: Optional[str] = None
    # person, agent, jira, ... as the closure banner names it.
    closed_by_kind: Optional[str] = None
    # The closer in full, as ``CaseClosureView.closer_kind`` (#7154).
    closer_kind: Optional[
        Literal[
            "person", "run", "chat", "api_token", "mcp", "jira", "local", "unrecorded"
        ]
    ] = None
    closed_at: Optional[str] = None
    # The case it was merged into, where additions go instead (#7104).
    merged_into: Optional[str] = None
    reopen: bool = True
    trace_id: Optional[str] = None


# A route's 409 when the seal refuses its write (#6967).
CLOSED_RESPONSE: dict = {
    409: {
        "model": CaseClosedResponse,
        "description": "The case is closed (`CASE_CLOSED`): reopen it to change it.",
    }
}


class MergeConclusion(BaseModel):
    """A case's standing conclusion as a merge recorded it (#7075)."""

    category: Optional[str] = None
    closed_by: Optional[str] = None
    closed_at: Optional[str] = None
    reason: Optional[str] = None
    person_concluded: bool = False


class MergeConclusions(BaseModel):
    source: Optional[MergeConclusion] = None
    target: Optional[MergeConclusion] = None


class MergeOpenChallenge(BaseModel):
    """The merged-away case's open challenge, as the merge's refusal shows it."""

    conclusion: Optional[str] = None
    raised_at: Optional[str] = None
    stood_category: Optional[str] = None
    evidence: List[str] = []


class ConclusionChoiceResponse(BaseModel):
    """A person's merge that must choose which conclusion stands (#7168). Nothing
    was written; send ``conclusion_choice`` and ``conclusion_reason``."""

    detail: str
    code: Literal["conclusion_choice_required"]
    conclusions: MergeConclusions
    open_challenge: Optional[MergeOpenChallenge] = None
    trace_id: Optional[str] = None


class MergedConclusion(BaseModel):
    """A conclusion a merge brought to this case (#7168), and whether it is the
    one that stands here. Restricted: the reader can't read its case, so
    nothing else is said."""

    restricted: bool = False
    stands: bool = False
    merged_at: Optional[str] = None
    case_id: Optional[str] = None
    title: Optional[str] = None
    category: Optional[str] = None
    closed_by: Optional[str] = None
    closed_at: Optional[str] = None
    reason: Optional[str] = None
    person_concluded: bool = False
    # source, target or neither, when the merging person chose.
    choice: Optional[str] = None


class StandingConclusion(BaseModel):
    """A person's conclusion that stands on the case in place of the caller's (#7004).
    ``closure_category`` is the old word; ``outcome`` the exact one (#7007)."""

    closure_category: str
    outcome: Optional[str] = None
    # Who made it, as the case page names them.
    closed_by: str


class CaseUpdateResponse(CaseSuccessResponse):
    """A case edit. ``reason_note`` says a sent reason was not recorded, and why.
    ``standing_conclusion`` is a person's conclusion this reopen kept (#7004)."""

    reason_note: Optional[str] = None
    standing_conclusion: Optional[StandingConclusion] = None


class CaseHeldImportsResponse(BaseModel):
    """Imported rows a Parallel Run's hold kept out of reads made for this case."""

    held: int


class ChallengeAnswerView(BaseModel):
    """A person's answer to an agent's challenge (#7006). ``by`` is read live."""

    answer: Literal["keep", "change", "no_longer_holds"]
    at: Optional[str] = None
    reason: str = ""
    by: str
    # The conclusion it replaced and the new one (change); replaced alone on
    # no_longer_holds.
    replaced: Optional[str] = None
    category: Optional[str] = None


class ChallengeEvidenceView(BaseModel):
    """One piece of an agent's evidence for its challenge."""

    text: str = ""
    finding_ids: List[str] = []
    run_id: Optional[str] = None
    at: Optional[str] = None


class ChallengeEndedView(BaseModel):
    """How a challenge ended with no answer (#7172): its conclusion was
    reopened, or the attack it rested on no longer stands."""

    reason: Literal["reopened", "attack_gone"]
    at: Optional[str] = None


class ChallengeFollowupView(BaseModel):
    """Who a challenge told, and its follow-up (#7142): when it is due or went
    out, whether late, its PagerDuty page, and what failed."""

    told: List[str] = []
    told_at: OptDateTime = None
    # Nobody could be told; nobody counts as the SOC lead.
    nobody: bool = False
    no_lead: bool = False
    send_failed: int = 0
    due_at: OptDateTime = None
    followed_up_at: OptDateTime = None
    followed_up_late: bool = False
    page: Optional[str] = None
    page_error: Optional[str] = None
    resolve_error: Optional[str] = None
    # Only while a follow-up is yet to come.
    paging_on: Optional[bool] = None


class ChallengeView(BaseModel):
    """An agent's challenge to a person's conclusion (#7005), and any answer."""

    conclusion: Optional[str] = None
    # The case that raised it (#7170), when the caller may open it; else
    # ``from_case_hidden`` (#7172).
    from_case: Optional[str] = None
    from_case_hidden: bool = False
    ended: Optional[ChallengeEndedView] = None
    # Names the challenge an answer answers.
    raised_at: Optional[str] = None
    stood_category: Optional[str] = None
    evidence: List[ChallengeEvidenceView] = []
    finding_ids: List[str] = []
    runs: List[str] = []
    answered: Optional[ChallengeAnswerView] = None
    followup: Optional[ChallengeFollowupView] = None


class CarriedChallenge(BaseModel):
    """An open challenge on a case merged into this one (#7006): answered on
    the source, never on this case."""

    case_id: str
    title: str
    conclusion: Optional[str] = None
    stood_category: Optional[str] = None
    raised_at: Optional[str] = None
    followup: Optional[ChallengeFollowupView] = None


class ChallengeAnswerResponse(BaseModel):
    success: bool
    answer: ChallengeAnswerView


class CaseCloseStop(BaseModel):
    run_id: str
    label: str


class CaseCloseStopsResponse(BaseModel):
    """The runs a close of the case would stop now (#7006)."""

    runs: List[CaseCloseStop]


class UnsettledItem(BaseModel):
    """One thing a close would leave open (``core.cases.close_check``). Kinds
    grow (#7190, #7194): read ``reason``; other keys are the kind's ids."""

    model_config = ConfigDict(extra="allow")

    kind: str
    reason: str = ""


class CaseUnsettledResponse(BaseModel):
    """An API or outside MCP close refused over open work (#7151). Nothing was
    written. Sending ``field`` true closes over it, unless an item is ``unchecked``."""

    detail: str
    code: Literal["close_unsettled"] = "close_unsettled"
    field: str
    unsettled: List[UnsettledItem]


class CaseClosureView(BaseModel):
    """What the closed summary shows. ``verdict`` is the stated reason.
    ``closure_category`` is the old word; ``outcome`` the exact one of the six,
    null on an older close (#7007)."""

    closure_category: str
    outcome: Optional[str] = None
    false_positive_cause: Optional[str] = None
    closed_by: str
    # analyst, agent or jira: the old word, kept for API consumers.
    closed_by_kind: str
    # Who closed it, in full: person, run (a Vigil workflow run), chat,
    # api_token, mcp (an outside client), jira, local (dev mode's account) or
    # unrecorded (the agent channel with no run on the row) (#7154).
    closer_kind: Optional[
        Literal[
            "person", "run", "chat", "api_token", "mcp", "jira", "local", "unrecorded"
        ]
    ] = None
    closed_at: Optional[str] = None
    # When the standing conclusion was made: moves on an Agree, which closed_at
    # does not (#7079).
    concluded_at: Optional[str] = None
    verdict: str = ""
    # Who gave it, and ``given``, ``none`` or ``before`` (may be from an earlier close).
    verdict_by: str = ""
    verdict_state: str = "none"
    # A person's conclusion: it stands through a reopen until a person says it
    # no longer holds, so an open case may carry it (#7004).
    person_conclusion: bool = False
    # An agent's challenge to it, open or answered (#7005, #7006).
    challenge: Optional[ChallengeView] = None


class CaseFieldConflict(BaseModel):
    """One field whose stored value is not what the caller last saw.

    ``closed_at`` is the close the caller saw and ``concluded_at`` the conclusion
    (#7079): ``current`` is the standing one's time, or ``reopened`` when the
    case is no longer closed.
    ``standing_close`` is who decided what and when, on a closure conflict and
    on a status conflict over a case that is closed now. ``unsettled`` is the
    fingerprint of the open work a person's close saw (#7151): the response
    carries the list as it is now.
    """

    field: Literal[
        "title",
        "description",
        "status",
        "priority",
        "assignee",
        "closed_at",
        "concluded_at",
        "unsettled",
    ]
    expected: Optional[str] = None
    current: Optional[str] = None
    standing_close: Optional[CaseClosureView] = None


class CaseConflictResponse(BaseModel):
    """A refused edit. Nothing was written."""

    detail: str
    conflicts: List[CaseFieldConflict]
    # On an ``unsettled`` conflict: the open work now, and its fingerprint (#7151).
    unsettled: Optional[List[UnsettledItem]] = None
    unsettled_fingerprint: Optional[str] = None


class CaseHandoffView(BaseModel):
    """A handoff waiting on the owner's acknowledgment (#6750). Read only.

    Present only while its recipient owns the open case. ``overdue`` once
    ``due_at`` has passed; ``outcome`` is what the overdue notice to the hander
    did, null until it runs.
    """

    recipient: str
    hander: str
    handed_at: OptDateTime = None
    due_at: OptDateTime = None
    state: Literal["pending", "overdue"]
    outcome: Optional[Literal["notified", "no_recipient"]] = None


class CaseAlarmView(BaseModel):
    """A confirmed attack's alarm on the case (#7019). Read only.

    ``owed``: its owner has yet to acknowledge it. ``unclaimed``: nobody current
    has it. ``held``: ``holder`` has it. ``ended``: closed or cleared, with how.
    """

    state: Literal["owed", "unclaimed", "held", "ended"]
    opened_at: OptDateTime = None
    conclusion: Optional[str] = None
    owes: Optional[str] = None
    holder: Optional[str] = None
    ended_how: Optional[
        Literal["claimed", "acknowledged", "closed", "cleared", "merged"]
    ] = None
    ended_by: Optional[str] = None
    # The follow-up (#7020): when the running timer falls due, the last
    # follow-up while it still waits (``late`` when sent past a tick after due),
    # its PagerDuty page, a page or resolve that keeps failing, and whether
    # paging is on at all.
    due_at: OptDateTime = None
    followed_up_at: OptDateTime = None
    followed_up_late: bool = False
    page: Optional[Literal["owed", "sent", "failed", "off"]] = None
    page_error: Optional[str] = None
    resolve_error: Optional[str] = None
    paging_on: bool = False


class CaseVerdictRun(BaseModel):
    """One run on a queue row, newest first: what the page needs to name it and to
    work out the case verdict by the Summary's rule (#7436)."""

    run_id: str
    workflow_id: Optional[str] = None
    workflow_name: Optional[str] = None
    created_at: Optional[str] = None
    status: str
    live: bool = False
    # The run's own word, from its terminal; null when it said none or ended before it was kept.
    disposition: Optional[str] = None


class CaseQueueItem(BaseModel):
    """One row of the case queue.

    ``case_id`` and ``title`` stay so callers that only need a picker
    (the workflow start dialog) can keep reading the list.
    """

    case_id: str
    title: str
    priority: Optional[str] = None
    assignee: Optional[str] = None
    combined_state: str
    workflow_id: Optional[str] = None
    findings_count: int = 0
    iteration_count: Optional[int] = None
    cost_usd: Optional[float] = None
    max_cost_usd: Optional[float] = None
    budget_health: Optional[str] = None
    comment_count: int = 0
    last_activity: OptDateTime = None
    age_seconds: float
    sla_seconds_left: Optional[float] = None
    health_status: Optional[str] = None
    needs_you: bool = False
    # The most urgent Needs you item on this case, from the same read as needs_you.
    # group is absent when that item is an ask.
    needs_you_reason: Optional[str] = None
    needs_you_group: Optional[
        Literal[
            "alarm", "not_settled", "held_dismissal", "challenge", "jira_resolution"
        ]
    ] = None
    description: Optional[str] = None
    sla_paused: bool = False
    owner_state: OwnerStateField
    # True when the owner is on the case's team, false when they are not,
    # null when the case has no owner.
    owner_on_team: Optional[bool] = None
    # Restricted and owned: true when the owner can't read the case ("owner
    # can't see this case"), worked out at read. Null otherwise.
    owner_cannot_read: Optional[bool] = None
    handoff: Optional[CaseHandoffView] = None
    team: Optional[CaseTeam] = None
    # Restricted cases (#4354): shown only to readers, with the reader list.
    restricted: bool = False
    readers: list[str] = []
    reader_teams: list[str] = []
    # Every alert on it is practice data: Vigil learns nothing from it (#7196).
    practice: bool = False
    # Only on a figure's list (#7058): the standing close, as the API words it, and
    # what permitted it ("not recorded" when none is stored).
    closed_at: OptDateTime = None
    closure_category: Optional[str] = None
    outcome: Optional[str] = None
    permitted_by: Optional[str] = None
    # Closed by one of Vigil's runs, so what else went the same way can start from it.
    closed_by_run: Optional[bool] = None
    # Every run on the case, newest first, for the row's verdict; empty with none (or in demo).
    runs: list[CaseVerdictRun] = []


class CaseQueueStrip(BaseModel):
    """Counts for the queue strip. Independent of the page filters."""

    by_state: dict[str, int]
    sla_at_risk: int
    closed_today: int
    agent_closure_share: float
    needs_you: int
    # Open cases with an assigned or executing run that do not need you.
    working: int = 0
    # The other open cases that do not need you.
    idle: int = 0


class CaseFigureInfo(BaseModel):
    """What a figure's list was read for: its window, and the workflow and model it
    was matched to (for what else went the same way, the close's own)."""

    figure: str
    # None in demo mode, whose sample cases are not windowed.
    since: OptDateTime = None
    until: OptDateTime = None
    workflow_id: Optional[str] = None
    model: Optional[str] = None


class CaseListResponse(BaseModel):
    cases: list[CaseQueueItem]
    # Set when the list is a figure's (``figure=`` or ``closed_by=draw``).
    figure: Optional[CaseFigureInfo] = None
    total: int
    limit: int
    offset: int
    has_more: bool
    # The case the box text names as an id the caller may read, in any state or
    # team, and whether the current filters already list it. Not part of ``total``.
    exact: Optional[CaseQueueItem] = None
    exact_in_list: bool = False
    # Restricted cases the caller may not read, never filtered (#4356).
    restricted_not_counted: int = 0
    strip: CaseQueueStrip
    # Restricted cases the caller may not read, left out. Never filtered, so it
    # says nothing about what those cases hold.
    restricted_not_counted: int = 0


class DisagreementConclusion(BaseModel):
    """A stored category as the API carries it: the old word, plus the exact outcome (#7007)."""

    closure_category: Optional[str] = None
    outcome: Optional[str] = None
    # attack or no_attack; None when the conclusion takes no side.
    side: Optional[str] = None


class DisagreementAgent(DisagreementConclusion):
    """What the agent concluded: a run's close, an investigation's verdict where no run
    closed, a run that delivered after a person closed the case (``late_run``), or a run
    whose close a person's standing conclusion refused (``refused``), or a run that
    challenged a person's conclusion (``challenge``: ``outcome`` is what it would conclude).
    """

    kind: Literal["close", "verdict", "late_run", "refused", "challenge"]
    at: datetime
    run_id: Optional[str] = None
    workflow_id: Optional[str] = None
    # What permitted the close; "not recorded" when none is stored, None for a late or refused run.
    authority: Optional[str] = None
    # What a late or refused run concluded, as it delivered it (``malicious``, ``benign``, ...).
    disposition: Optional[str] = None


class DisagreementPerson(BaseModel):
    name: Optional[str] = None
    at: datetime
    # Dev mode's local account, labelled as such.
    local_account: bool = False
    reason: Optional[str] = None
    # given, none (none given), erased, or not_recorded.
    reason_state: str
    # The reason they gave when reopening, once they have also concluded.
    reopen_reason: Optional[str] = None


class DisagreementChallenge(BaseModel):
    """What a challenge row adds: its evidence, where it came from, and how it ended."""

    evidence_count: int
    # The case that raised it, when not the case's own run.
    from_case: Optional[str] = None
    # keep, change or no_longer_holds once a person answered; None otherwise.
    answer: Optional[str] = None
    answered_by: Optional[str] = None
    answered_at: Optional[datetime] = None
    answer_reason: Optional[str] = None
    # given, none (none given), erased, or not_recorded.
    answer_reason_state: Optional[str] = None
    # What a change set the conclusion to.
    changed_to: Optional[DisagreementConclusion] = None
    # reopened or attack_gone when it ended with no answer.
    ended_reason: Optional[str] = None


class DisagreementRow(BaseModel):
    """One disagreement at its latest stage."""

    case_id: str
    title: Optional[str] = None
    # The case was deleted: no link.
    deleted: bool = False
    source: str
    # reopened, concluded, agreed, no_side or closed_again; stands for a late or
    # refused run whose person's conclusion nobody has acted on since. A challenge is
    # open (not answered yet), keep, change, no_longer_holds (a person answered), or ended unanswered.
    stage: str
    # For closed_again: who closed it (run, chat, api_token, ...).
    ended_by: Optional[str] = None
    agent: DisagreementAgent
    person: DisagreementPerson
    # What the person closed it as, once they have.
    closed: Optional[DisagreementConclusion] = None
    # Set on a challenge row.
    challenge: Optional[DisagreementChallenge] = None
    disagreed_at: datetime
    reopened_at: Optional[datetime] = None
    latest_at: datetime


class DisagreementListResponse(BaseModel):
    rows: list[DisagreementRow]
    total: int
    limit: int
    offset: int
    has_more: bool
    # Rows left out because the caller may not read the case.
    left_out: int = 0
    # The audit trail's oldest entry: nothing earlier can be established.
    history_starts: Optional[datetime] = None
    since: datetime
    until: datetime


class CaseOwner(BaseModel):
    """One stored owner on a readable case: the value as stored, and its state."""

    owner: str
    owner_state: Literal["current", "not_current"]


class CaseOwnersResponse(BaseModel):
    """Distinct non-blank owners on cases the reader can list, closed included."""

    owners: list[CaseOwner]


class CaseInvestigationRef(BaseModel):
    """One run on the case page: an investigation, or a run started on the case
    with no investigation row (``investigation_id`` null). Newest first."""

    investigation_id: Optional[str] = None
    status: str
    workflow_id: str
    # As the run recorded it. A run with no entry in the workflow list has only this.
    workflow_name: Optional[str] = None
    # The version the run recorded; null when it recorded none (a try, or a
    # custom-agent run from before versions).
    workflow_version: Optional[int] = None
    run_id: str
    live: bool = False
    cost_usd: float = 0
    max_cost_usd: float = 0
    budget_health: str = "healthy"
    iteration_count: int = 0
    created_at: Optional[str] = None
    # The case's run: the one the page reads, not a follow-up a handoff started.
    primary: bool = False
    # What the run's report stands on, from its terminal; absent where unsaid (#4962).
    outcome: Optional[str] = None
    capped: Optional[bool] = None
    citation_count: Optional[int] = None
    grounded: Optional[bool] = None
    # The run's own disposition word, from its terminal (``ending``); null before 0174.
    disposition: Optional[str] = None
    # The case this run ran on, when a merge moved it here (#7076).
    origin_case_id: Optional[str] = None
    # That case is deleted: only the id, state and origin are given.
    withheld: bool = False


class CaseRuleGuide(BaseModel):
    """What a finding's rule author said to check: a note and known false positives."""

    note: Optional[str] = None
    false_positives: list[str] = []


class CaseLinkedFinding(BaseModel):
    """One finding the case already links, and the source door when one exists."""

    finding_id: str
    title: Optional[str] = None
    description: Optional[str] = None
    source_link: Optional[str] = None
    entities: list[str] = []
    # Typed ``type:value`` keys, as the orchestrator mints a run's recall keys.
    entity_keys: list[str] = []
    # The rule's investigation guide (``entity_context.rule_guide``); absent when it has none.
    rule_guide: Optional[CaseRuleGuide] = None
    # The emulated step that explains it (``findings.emulation``, #6773); None when none does.
    emulation: Optional[Any] = None


class RecheckMarkView(BaseModel):
    """The one mark on a Case opened from a re-check."""

    source: str
    closed_at: str
    run_id: str


class CaseJiraKeptOpen(BaseModel):
    """A person's answer to the issue's resolution: the case stays open."""

    by: Optional[str] = None
    at: Optional[str] = None


class CaseJiraTicket(BaseModel):
    """One Jira issue of the case, as Vigil last read it (#6942). The resolution
    is null while the issue is unresolved or after a reopen."""

    key: str
    status: Optional[str] = None
    last_read: Optional[str] = None
    resolution: Optional[str] = None
    resolver: Optional[str] = None
    resolved_at: Optional[str] = None
    # Set once the issue has been unreadable for a day.
    unreadable_since: Optional[str] = None
    kept_open: Optional[CaseJiraKeptOpen] = None
    # Set on a ticket a merge moved here: the case it was first on, and when it moved.
    from_case_id: Optional[str] = None
    merged_at: Optional[str] = None


class CaseOpenCTIReport(BaseModel):
    """The case's one OpenCTI report (#6959); ``url`` is set once OpenCTI answered."""

    name: str
    published: Optional[str] = None
    url: Optional[str] = None


class CaseOpenCTI(BaseModel):
    """Whether Send to OpenCTI is offered (write_as set, the case closed as
    resolved and not restricted), and the report once there is one."""

    sendable: bool = False
    report: Optional[CaseOpenCTIReport] = None


class CaseKeepOpenResponse(BaseModel):
    success: bool
    # The issue keys whose resolution this answers.
    issue_keys: list[str]


class CaseCloseKeepOpenResponse(BaseModel):
    success: bool
    # The runs whose waiting close this dropped (#7152).
    run_ids: list[str]


class CaseDisagreement(BaseModel):
    """A run on another case found this case's agent conclusion wrong (#7513):
    evidence for the next run to test, never a decision. A case the reader may
    not open is ``from_case_hidden`` and nothing else."""

    at: Optional[str] = None
    conclusion: Optional[str] = None
    evidence: str = ""
    finding_ids: list[str] = []
    from_case: Optional[str] = None
    run_id: Optional[str] = None
    from_case_hidden: bool = False


class CaseDetailResponse(CaseSchema):
    """``GET /cases/{id}`` — the case, its combined state, and the runs on it."""

    combined_state: str
    investigations: list[CaseInvestigationRef] = []
    # What picked the primary run (``case_state.PRIMARY_BASIS``); null with no run.
    primary_basis: Optional[str] = None
    closure: Optional[CaseClosureView] = None
    linked_findings: list[CaseLinkedFinding] = []
    # The finding the case was opened from: the first one linked to it.
    opened_from: Optional[str] = None
    # Opened from a re-check (#5095). Names the source, the close, and the run.
    recheck: Optional[RecheckMarkView] = None
    # A later review disagreed with the first. Names nobody.
    reviewers_differ: bool = False
    # Merged after the case's newest run started, so that run did not read them.
    alerts_since_last_run: int = 0
    owner_state: OwnerStateField
    owner_on_team: Optional[bool] = None
    owner_cannot_read: Optional[bool] = None
    handoff: Optional[CaseHandoffView] = None
    alarm: Optional[CaseAlarmView] = None
    # Open challenges on cases merged into this one, each answered there (#7006).
    carried_challenges: List[CarriedChallenge] = []
    # The conclusions merges brought to this case, newest first (#7168).
    merged_conclusions: List[MergedConclusion] = []
    # Runs on other cases that disagree with its agent conclusion, newest first (#7513).
    disagreements: List[CaseDisagreement] = []
    # The case's Jira issues; empty when it has none.
    jira: list[CaseJiraTicket] = []
    opencti: CaseOpenCTI = CaseOpenCTI()
    # The reader's answers from the move, merge and claim routes' own checks
    # (``case_handoff``); null in demo mode, where the console asks can() alone.
    can_move: Optional[bool] = None
    can_merge_across: Optional[bool] = None
    can_claim: Optional[bool] = None
    # Every alert on it is practice data (#7196); false in demo mode, which the banner covers.
    practice: bool = False


class CaseRuleCard(BaseModel):
    """One rule version behind a case's alerts, and its stored checks."""

    rule_id: int
    version: int
    latest_version: Optional[int] = None
    name: str
    source: str
    tool: str
    native_key: str
    status: str
    # runs, sees, quiet, accurate, noisy, silent, caught, drift: as stored.
    checks: dict[str, dict[str, Any]] = {}
    flags: list[str] = []
    caught: bool = False
    # The stored Caught result's ``at``, and whether a pass is older than
    # rollout limits' caught_max_days: shown beside ``caught``, not a state.
    caught_at: Optional[str] = None
    stale: bool = False
    health: str
    worst: str
    # The overlay copy's current stage (shadow, live, off); None elsewhere.
    stage: Optional[str] = None
    findings: list[str] = []
    # Of ``findings``, those traced only by the rule name or title they carry.
    by_name: int = 0


class CaseUnresolvedFinding(BaseModel):
    finding_id: str
    reason: str


class CaseRulesResponse(BaseModel):
    """``GET /cases/{id}/rules`` — worst first; alerts traced to no rule apart."""

    rules: list[CaseRuleCard] = []
    unresolved: int = 0
    unresolved_findings: list[CaseUnresolvedFinding] = []


class CaseRecordRow(BaseModel):
    id: str
    at: str
    kind: str
    source: str
    chained: bool
    text: str
    # The run a run row is from; absent on audit and activity rows.
    run_id: Optional[str] = None
    # Added to a closed case: the time of the close it followed (#6965).
    after_close: Optional[str] = None
    # A late run's note that contradicts a person's conclusion (``answered`` false
    # until a person answers it).
    disagrees: Optional[dict[str, Any]] = None
    # The case a merge copied this entry from (``from_case_id``).
    from_case_id: Optional[str] = None
    # A merge row's moved item ids: ``source_case_id``, ``finding_ids``, ``ioc_ids``,
    # ``evidence_ids``, ``task_ids``, ``comment_ids`` and ``notes_moved``.
    merged: Optional[dict[str, Any]] = None
    # The closure text a close or reopen replaced, per field; ``text`` is null
    # once erased. Absent on an entry that names no replaced fields.
    replaced_text: Optional[list[dict[str, Optional[str]]]] = None


class CaseRecordResponse(BaseModel):
    """The merged record. ``run_id`` is absent when the case has no run."""

    run_id: Optional[str] = None
    investigation_id: Optional[str] = None
    # What picked ``run_id`` (``case_state.PRIMARY_BASIS``); absent with no run.
    primary_basis: Optional[str] = None
    rows: list[CaseRecordRow] = []


class CasePurgeResponse(BaseModel):
    success: bool
    deleted: int
    killed_investigations: int = 0
    # Restricted cases the caller may not read, left in place (#4354).
    restricted_kept: int = 0
    message: str


class CaseSummaryResponse(BaseModel):
    total: int
    by_status: dict[str, int]
    by_priority: dict[str, int]
    # Restricted cases the caller may not read, left out of every count above.
    restricted_not_counted: int = 0
    # Open cases in the list Cases opens on for the caller: their teams' open cases,
    # or every readable open case on no team and in demo mode. Null: not readable.
    open_cases: Optional[int] = None
    # Whether that count is limited to the caller's teams.
    limited_to_teams: bool = False
    # Sample data: Cases opens on every case, whatever the caller's teams.
    demo_mode: bool = False


class CaseCommentsResponse(BaseModel):
    comments: list[CaseCommentSchema]
    # Whether runs read these: off, or withheld from them while a Parallel Run is
    # on ("parallel_run") or Vigil couldn't check for one ("unchecked").
    withheld_from_runs: Literal["off", "parallel_run", "unchecked"] = "off"


class CaseWatchersResponse(BaseModel):
    watchers: list[CaseWatcherSchema]


class CaseEvidenceListResponse(BaseModel):
    evidence: list[CaseEvidenceSchema]


class CaseIOCListResponse(BaseModel):
    iocs: list[CaseIOCSchema]


class IndicatorFigures(BaseModel):
    """What Vigil holds for one confirmed indicator (core/cases/indicator_confirmations.py)."""

    count: int
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    # Findings left out of the count for having no timestamp.
    no_time: int


class IndicatorSighting(BaseModel):
    """Whether Vigil's sighting of the indicator is in OpenCTI (core/cases/opencti_sightings.py)."""

    state: Literal["written", "not_written", "pending"]
    # written: the count last written, and when.
    count: Optional[int] = None
    written_at: Optional[str] = None
    # not_written: why, in plain words.
    reason: Optional[str] = None


class CaseIndicatorConfirmationItem(BaseModel):
    stix_id: str
    source: str
    pattern: Optional[str] = None
    indicator_type: Optional[str] = None
    value: Optional[str] = None
    # False: confirmed earlier, but no finding on the case matches it now.
    offered: bool
    confirmed: bool
    confirmed_by: Optional[str] = None
    confirmed_by_kind: Optional[Literal["person", "agent"]] = None
    confirmed_at: Optional[str] = None
    # Set only while confirmed.
    figures: Optional[IndicatorFigures] = None
    # Set only while Vigil writes to OpenCTI (write_as) and there is something to say.
    sighting: Optional[IndicatorSighting] = None


class CaseIndicatorConfirmationsResponse(BaseModel):
    # A restricted case's confirmations are not counted.
    restricted: bool
    indicators: list[CaseIndicatorConfirmationItem]


class CaseIOCBulkResponse(BaseModel):
    added: int


class CaseIOCExportResponse(BaseModel):
    format: str
    content: Any
    # Indicators left out by the site's do_not_share list (#6958).
    withheld: int = 0
    # STIX only: indicators left out as marked false positive.
    false_positives: Optional[int] = None
    # STIX only: values left out for having no valid pattern, and, in a hidden
    # export, the indicators left out for naming an identity.
    skipped: Optional[int] = None
    # "hidden" when identities were replaced by this report's own pseudonyms (#7120).
    identities: Literal["hidden", "clear"] = "clear"


class CaseTaskRead(CaseTaskSchema):
    owner_state: OwnerStateField


class CaseTasksResponse(BaseModel):
    tasks: list[CaseTaskRead]


class CaptureReading(BaseModel):
    """An isolation's host capture (#7658), from ``execution_result.capture`` and
    the ``host_capture`` evidence row it names. ``state`` is the row's last custody
    outcome (asked, arrived, failed, kept in tool), or not_available (``reason``),
    would have asked (practice data: nothing was called) or unreadable (a row on a
    case the caller can't read, or gone). Only arrived has a file."""

    state: str
    words: str
    evidence_id: Optional[int] = None
    # When the outcome was recorded; for asked, when it was asked.
    at: Optional[str] = None
    carrier: Optional[str] = None
    sha256: Optional[str] = None
    size: Optional[int] = None
    # Kept in tool: where the tool keeps it, as text Vigil does not follow.
    location: Optional[str] = None
    until: Optional[str] = None
    reason: Optional[str] = None
    # Arrived: its file downloads from the evidence row on this case.
    has_file: bool = False
    case_id: Optional[str] = None


class StandingAct(BaseModel):
    """One containment on the case. ``confirmed`` only on the vendor's word;
    ``unconfirmed`` was asked for, run by hand or can't be read back; ``words``
    says which, as the containment lists do."""

    action_id: str
    group: Literal[
        "unconfirmed", "confirmed", "not_carried_out", "proposed", "released"
    ]
    kind: str
    title: str
    target: Optional[str] = None
    words: str
    carried_out_at: OptDateTime = None
    confirmed_at: OptDateTime = None
    until: OptDateTime = None
    # Who answers for one with no end time, and when it is next reviewed.
    responsible: Optional[str] = None
    review_at: OptDateTime = None
    # An isolation's host capture; null on other kinds and with no capture key.
    capture: Optional[CaptureReading] = None


class StandingContainment(BaseModel):
    acts: List[StandingAct]
    # One count per group, zero included.
    counts: dict[str, int]


class StandingAlertsAfter(BaseModel):
    count: int
    last_at: OptDateTime = None
    # Alerts on the case with no time, which can't be placed before or after.
    undated: int = 0


class StandingRecovery(BaseModel):
    """What a recovery check would rest on. Vigil gives no verdict (``note``)."""

    note: str
    tasks_open: int
    tasks_done: int
    last_containment_at: OptDateTime = None
    # The case's alerts timed after its newest containment; null when none ran.
    alerts_after: Optional[StandingAlertsAfter] = None


class StandingOwed(BaseModel):
    """One thing owed next. ``who`` is null when no record names anyone."""

    # handover, alarm, review, task, hidden, or a close_check kind.
    kind: str
    what: str
    who: Optional[str] = None
    due_at: OptDateTime = None
    overdue: bool = False
    action_id: Optional[str] = None
    task_id: Optional[int] = None


class StandingOwner(BaseModel):
    name: Optional[str] = None
    state: OwnerStateField
    handoff: Optional[CaseHandoffView] = None
    alarm: Optional[CaseAlarmView] = None


class CaseStandingResponse(BaseModel):
    """Where a case stands for whoever picks it up next (#6990). Worked out at
    each read from the case's own records; nothing is stored and it decides
    nothing. ``next`` is overdue first, then failed steps and an attack nobody has,
    then by due time."""

    case_id: str
    as_of: OptDateTime = None
    closed: bool
    # A closed case's outcome, when its close stated one of the six.
    outcome: Optional[str] = None
    owner: StandingOwner
    containment: StandingContainment
    recovery: StandingRecovery
    next: List[StandingOwed]


class CaseRelatedSchema(CaseRelationshipSchema):
    """A link with the related Case's title and status, for the side panel."""

    related_title: Optional[str] = None
    related_status: Optional[str] = None


class CaseRelationshipsResponse(BaseModel):
    relationships: list[CaseRelatedSchema]
    # Links to restricted cases the caller may not read, left out: a count only.
    hidden: int = 0


class ClosureDispositionsResponse(BaseModel):
    """The disposition block closing this case now would append. Empty when
    there is nothing to record. Not a field the closer edits.

    ``unsettled`` is what a close now would go over (#7151): live runs it stops,
    steps it marks Not taken, alerts no completed run has read, and parts that
    couldn't be checked. A person's close sends ``unsettled_fingerprint`` back.
    On a closed case, ``closed_over`` is what its latest close went over, as the
    Record words it; closing it again is not checked, but still stops its runs."""

    text: str
    unsettled: List[UnsettledItem] = []
    unsettled_fingerprint: str = ""
    closed_over: Optional[str] = None


class CaseCloseResponse(BaseModel):
    success: bool
    closure: CaseClosureInfoSchema
    # Set when this close's conclusion did not stand: a person's stands (#7004).
    standing_conclusion: Optional[StandingConclusion] = None


class BulkClosePreviewItem(BaseModel):
    """Preview of one ticked case before bulk closing."""

    case_id: str
    available: bool = True
    title: Optional[str] = None
    status: Optional[str] = None
    already_closed: bool = False
    open_challenge: bool = False
    holding: List[UnsettledItem] = []
    unread_alerts: int = 0
    run_disposition: Optional[str] = None
    needs_confirmation: bool = False
    confirmation_reasons: List[str] = []
    closable: bool = False
    unavailable_reason: Optional[str] = None
    snapshot: Optional[str] = None


class BulkClosePreviewResponse(BaseModel):
    cases: List[BulkClosePreviewItem]


class BulkCloseClosedItem(BaseModel):
    case_id: str
    title: Optional[str] = None


class BulkCloseSkippedItem(BaseModel):
    case_id: str
    title: Optional[str] = None
    code: str
    reason: str


class BulkCloseResponse(BaseModel):
    closed: List[BulkCloseClosedItem]
    skipped: List[BulkCloseSkippedItem]


class CaseEscalationsResponse(BaseModel):
    escalations: list[CaseEscalationSchema]


class CaseMergeResponse(BaseModel):
    success: bool
    target_case: Optional[CaseSchema] = None
    findings_moved: Optional[int] = None
    source_case_status: str
    message: str


class CaseSearchResult(CaseSchema):
    owner_state: OwnerStateField


class CaseSearchResponse(BaseModel):
    results: list[CaseSearchResult]
    total: int
    limit: int
    offset: int
    has_more: bool
    # Restricted cases the caller may not read, never filtered (#4356).
    restricted_not_counted: int = 0
    # Only when the request was ``wide``: the page as the Cases list shows it; why each
    # row matched, in row order (empty when the text is in its title or ID); and
    # whether indicators were searched (false for text under 3 characters).
    rows: Optional[list[CaseQueueItem]] = None
    matched_on: Optional[list[list[str]]] = None
    indicators_searched: Optional[bool] = None
