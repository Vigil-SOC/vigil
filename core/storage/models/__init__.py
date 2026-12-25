"""SQLAlchemy ORM models for Vigil SOC.

Domain modules live beside the matching schemas in
``core.storage.schemas``. Public names are re-exported here so
``from core.storage.models import ...`` stays valid. Import from this
package, not a submodule, so every mapped class registers on
``Base.metadata``.
"""

from core.storage.models.ai import (
    AIDecisionLog,
    AIModelConfig,
    ChatMessage,
    Conversation,
    InvestigationReplay,
    LLMInteractionLog,
    LLMProviderConfig,
)
from core.storage.models.auth import (
    AuthLink,
    BreachedPassword,
    IdentifierReservation,
    McpCredential,
    OAuthClient,
    OAuthPending,
    Principal,
    Role,
    SecurityKey,
    SignIn,
    SsoLink,
    User,
)
from core.storage.models.autonomy import ToolEffectClass
from core.storage.models.base import Base, JSONBList, case_findings
from core.storage.models.capped_recheck import CappedRecheckBatch, CappedRecheckTicket
from core.storage.models.case import Case
from core.storage.models.case_entities import (
    CaseAttachment,
    CaseAuditLog,
    CaseClosureInfo,
    CaseComment,
    CaseEscalation,
    CaseEvidence,
    CaseExternalLink,
    CaseFindingRemoval,
    CaseIndicatorConfirmation,
    CaseIOC,
    CaseMetrics,
    CaseNotification,
    CaseRelationship,
    CaseSLA,
    CaseTask,
    CaseTemplate,
    CaseWatcher,
    SLAPolicy,
)
from core.storage.models.config import (
    ConfigAuditLog,
    FederationSource,
    IntegrationConfig,
    SharedIOC,
    SketchMapping,
    SourceHealth,
    SystemConfig,
    ThreatIndicator,
    UserPreference,
)
from core.storage.models.detection_proposal import (
    DetectionProposal,
    DetectionProposalEvent,
)
from core.storage.models.detection_rule import (
    DETECTION_RULE_STAGES,
    DETECTION_RULE_STATUSES,
    DetectionRule,
    DetectionRuleCheckChange,
    DetectionRuleException,
    DetectionRuleProofEvent,
    DetectionRuleStage,
    DetectionRuleVersion,
    SiemSearch,
)
from core.storage.models.directory import (
    DirectoryGroup,
    DirectoryGroupMember,
    DirectoryPending,
)
from core.storage.models.dismissal_sample import DismissalSample
from core.storage.models.entity_fact import EntityFact
from core.storage.models.entity_link import EntityLink
from core.storage.models.episodic import (
    EpisodicCoverageEntry,
    EpisodicDistilFailure,
    EpisodicDistilMarker,
    EpisodicGap,
    EpisodicReadLog,
    EpisodicSighting,
    EpisodicVerdict,
    EpisodicVerdictSource,
)
from core.storage.models.exclusion import IpExclusion
from core.storage.models.finding import Finding, FindingMitrePrediction
from core.storage.models.history import HistoryAlert, HistoryImport, HistoryTicket
from core.storage.models.intake_check import IntakeCheck
from core.storage.models.medic import (
    MedicIncidentNotice,
    MedicLastSeen,
    MedicWatchState,
)
from core.storage.models.parallel_run import (
    ParallelRun,
    ParallelRunArrival,
    ParallelRunPull,
    ParallelRunTicket,
)
from core.storage.models.recheck_review import RecheckReview
from core.storage.models.report import ReportRecord, ReportRun
from core.storage.models.rss import RssEntry
from core.storage.models.saved_view import SavedView
from core.storage.models.site_traffic import SiteTrafficRead, SiteTrafficTotal
from core.storage.models.skill import SkillInstall, SkillRead, SkillScan
from core.storage.models.supervisory import (
    SupervisoryHistory,
    SupervisorySuggestion,
    SupervisoryWorkerState,
)
from core.storage.models.team import Team, TeamMembership
from core.storage.models.workflow import (
    FINISHED_INVESTIGATION_STATUSES,
    IN_FLIGHT_INVESTIGATION_STATUSES,
    LIVE_CASE_STATES,
    LIVE_INVESTIGATION_STATUSES,
    PARKED_INVESTIGATION_STATUSES,
    STARTED_INVESTIGATION_STATUSES,
    STOPPED_INVESTIGATION_STATUSES,
    WORKING_INVESTIGATION_STATUSES,
    ApprovalAction,
    CustomAgent,
    CustomAgentVersion,
    CustomWorkflow,
    IntakeTrigger,
    Investigation,
    InvestigationLog,
    WorkflowRun,
    WorkflowRunPhase,
)

__all__ = [
    "AIDecisionLog",
    "AIModelConfig",
    "InvestigationReplay",
    "ApprovalAction",
    "Base",
    "CappedRecheckBatch",
    "CappedRecheckTicket",
    "RecheckReview",
    "SupervisoryHistory",
    "SupervisorySuggestion",
    "SupervisoryWorkerState",
    "Case",
    "CaseAttachment",
    "CaseAuditLog",
    "CaseClosureInfo",
    "CaseComment",
    "CaseExternalLink",
    "CaseEscalation",
    "CaseEvidence",
    "CaseFindingRemoval",
    "CaseIndicatorConfirmation",
    "CaseIOC",
    "CaseMetrics",
    "CaseNotification",
    "CaseRelationship",
    "CaseSLA",
    "CaseTask",
    "CaseTemplate",
    "CaseWatcher",
    "ChatMessage",
    "ConfigAuditLog",
    "Conversation",
    "CustomAgent",
    "CustomAgentVersion",
    "CustomWorkflow",
    "DETECTION_RULE_STAGES",
    "DETECTION_RULE_STATUSES",
    "DetectionProposal",
    "DetectionProposalEvent",
    "DirectoryGroup",
    "DismissalSample",
    "DirectoryGroupMember",
    "DirectoryPending",
    "DetectionRule",
    "DetectionRuleCheckChange",
    "DetectionRuleStage",
    "DetectionRuleVersion",
    "EntityFact",
    "EntityLink",
    "RssEntry",
    "SiteTrafficRead",
    "SiteTrafficTotal",
    "EpisodicCoverageEntry",
    "EpisodicDistilFailure",
    "EpisodicDistilMarker",
    "EpisodicGap",
    "EpisodicReadLog",
    "EpisodicSighting",
    "EpisodicVerdict",
    "EpisodicVerdictSource",
    "HistoryAlert",
    "HistoryImport",
    "HistoryTicket",
    "FederationSource",
    "Finding",
    "FindingMitrePrediction",
    "FINISHED_INVESTIGATION_STATUSES",
    "IntakeCheck",
    "IntakeTrigger",
    "IN_FLIGHT_INVESTIGATION_STATUSES",
    "IntegrationConfig",
    "IpExclusion",
    "Investigation",
    "InvestigationLog",
    "JSONBList",
    "LIVE_CASE_STATES",
    "LIVE_INVESTIGATION_STATUSES",
    "PARKED_INVESTIGATION_STATUSES",
    "STARTED_INVESTIGATION_STATUSES",
    "STOPPED_INVESTIGATION_STATUSES",
    "WORKING_INVESTIGATION_STATUSES",
    "LLMInteractionLog",
    "LLMProviderConfig",
    "BreachedPassword",
    "IdentifierReservation",
    "McpCredential",
    "OAuthClient",
    "OAuthPending",
    "Principal",
    "SiemSearch",
    "DetectionRuleException",
    "DetectionRuleProofEvent",
    "AuthLink",
    "SecurityKey",
    "SignIn",
    "SsoLink",
    "MedicIncidentNotice",
    "MedicLastSeen",
    "MedicWatchState",
    "ParallelRun",
    "ParallelRunArrival",
    "ParallelRunPull",
    "ParallelRunTicket",
    "ReportRecord",
    "ReportRun",
    "Role",
    "SLAPolicy",
    "SavedView",
    "SharedIOC",
    "SketchMapping",
    "SkillInstall",
    "SkillRead",
    "SkillScan",
    "SourceHealth",
    "SystemConfig",
    "Team",
    "TeamMembership",
    "ThreatIndicator",
    "ToolEffectClass",
    "User",
    "UserPreference",
    "WorkflowRun",
    "WorkflowRunPhase",
    "case_findings",
]
