"""The one Report Check registry.

Each check has Vigil's own id, its module, the permission that gates its
source, and its rule. A settings check carries its scoped values beside that
rule: jurisdictions and kinds taken from the selection catalogue, or every
install, and a ceiling, floor or level. There is no field for quoted text and
no separate wording field. Outcomes are not stored here; they live on the
Report Record.

``LEGACY_CITATIONS`` is the citation text this module showed before values
were scoped. A record that stored no citation keeps that text. The live
registry is not a substitute for it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional

from core.reporting.selection import JURISDICTIONS, KINDS

# "statement": met by Provider Statements; ``bound`` names the rule
# (core/reporting/day1.py, _MODEL_RULES). Every held one applies, not the tightest.
Direction = Literal["ceiling", "floor", "level", "statement"]
ValueStatus = Literal["in_force", "proposed"]

_LEVEL_RANK = {"off": 0, "nobody": 0, "privileged": 1, "everyone": 2}

_NIST = "https://csrc.nist.gov/pubs/sp/800/63/b/4/final"
_CIS_6 = "https://cas.docs.cisecurity.org/en/latest/source/Controls6/"
_CISA = "https://www.cisa.gov/cybersecurity-performance-goals-2-0-cpg-2-0"
_CIS_5 = (
    "https://controls-assessment-specification.readthedocs.io/en/latest/"
    "control-5/control-5.3.html"
)
_AWS = (
    "https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-22"
)
_PCI = (
    "https://www.pcisecuritystandards.org/document_library/"
    "?category=pcidss&document=pci_dss"
)
_CFR = "https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-314"
_NYCRR = "https://www.dfs.ny.gov/cybersecurity/23-NYCRR-Part-500"
_HIPAA = "https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0945-AA22"
_STIG_LOCK = (
    "https://www.stigviewer.com/stigs/application_security_and_development/"
    "2025-09-09/finding/V-222432"
)
_STIG_DORMANT = (
    "https://www.stigviewer.com/stigs/application_security_and_development/"
    "2025-09-09/finding/V-222411"
)
_CJIS = (
    "https://www.dps.texas.gov/sites/default/files/documents/securityreview/"
    "documents/cjisSecurityPolicy_v6-1.pdf"
)
_FEDRAMP = (
    "https://fedramp.gov/2026/reference/controls/identification-and-authentication/"
)
_IRS = "https://www.irs.gov/pub/irs-pdf/p1075.pdf"
_BA = "https://www.ecfr.gov/current/title-45/section-164.308"
_GDPR = "https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679"
_DPF = "https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32023D1795"
_E8 = (
    "https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/"
    "essential-eight/essential-eight-maturity-model"
)
_IAM3 = (
    "https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-3"
)
_SESSIONS = "sessions.manage"

# The citation block a record stored before scoped values. Frozen: a later
# edit to the live values must not change what those records show.
_LEGACY_CJIS = (
    "https://le.fbi.gov/file-repository/cjis_security_policy_v6-0_20241227.pdf"
)
_LEGACY_CHECKED = "2026-11-23"
LEGACY_CITATIONS: dict[str, dict[str, str]] = {
    "settings.idle": {
        "cited_value": "15 minutes or fewer",
        "source_id": "NIST SP 800-63B-4",
        "clause": "AAL3 reauthentication",
        "link": _NIST,
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.length": {
        "cited_value": "12 hours or fewer",
        "source_id": "NIST SP 800-63B-4; CJIS Security Policy v6.0",
        "clause": "AAL3 reauthentication; IA-11",
        "link": f"{_NIST}; {_LEGACY_CJIS}",
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.lockout": {
        "cited_value": (
            "3 failures in a row, locked until an administrator releases it. "
            "Vigil counts failures with no time window, which is at least as "
            "strict as a 15-minute window."
        ),
        "source_id": (
            "DISA Application Security and Development STIG (2025-09-09); "
            "CJIS Security Policy v6.0"
        ),
        "clause": "V-222432; AC-7",
        "link": (
            "https://www.stigviewer.com/stigs/application_security_and_development/"
            f"2025-09-09/finding/V-222432; {_LEGACY_CJIS}"
        ),
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.dormancy": {
        "cited_value": "45 days or fewer",
        "source_id": "CIS Controls v8",
        "clause": "Safeguard 5.3",
        "link": _CIS_5,
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.unused": {
        "cited_value": (
            "45 days unused or fewer. No cited source sets a period for API "
            "tokens; this is the nearest one"
        ),
        "source_id": "AWS Security Hub",
        "clause": "IAM.22",
        "link": _AWS,
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.mfa_privileged": {
        "cited_value": "required for privileged accounts",
        "source_id": "NIST SP 800-53 Rev. 5, in FedRAMP Consolidated Rules for 2026",
        "clause": "IA-2(1)",
        "link": _FEDRAMP,
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.phishing_resistant": {
        "cited_value": "required for privileged accounts",
        "source_id": "FedRAMP Consolidated Rules for 2026",
        "clause": "IA-2(1) guidance",
        "link": _FEDRAMP,
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.mfa_everyone": {
        "cited_value": "required for every person",
        "source_id": "23 NYCRR 500; 16 CFR 314",
        "clause": "500.12; 314.4(c)(5)",
        "link": f"{_NYCRR}; {_CFR}",
        "date_checked": _LEGACY_CHECKED,
    },
    "settings.retention": {
        "cited_value": (
            "at least 3 years (1,095 days), for trails of cybersecurity events. "
            "A longer period in the same clause covers financial transactions, "
            "which this trail does not hold"
        ),
        "source_id": "23 NYCRR 500",
        "clause": "500.6(b)",
        "link": _NYCRR,
        "date_checked": _LEGACY_CHECKED,
    },
}


@dataclass(frozen=True)
class ReportModule:
    id: str
    permission: str


@dataclass(frozen=True)
class ScopedValue:
    """One cited value. Empty jurisdictions and kinds means every install.

    A part the source does not state stays unset. ``window_minutes`` is shown
    and not scored. ``release_gap`` is a stated gap on the cited value, not a failure.
    """

    jurisdictions: tuple[str, ...]
    kinds: tuple[str, ...]
    direction: Direction
    bound: int | str
    cited_value: str
    source_id: str
    clause: str
    link: str
    date_checked: str
    status: ValueStatus = "in_force"
    above: Optional[str] = None
    window_minutes: Optional[int] = None
    release_gap: Optional[str] = None
    written_alternative: bool = False


@dataclass(frozen=True)
class Resolved:
    """The in-force value to score, plus parts that are shown and not scored."""

    scored: Optional[ScopedValue]
    proposed: tuple[ScopedValue, ...]
    window: Optional[ScopedValue]
    gap: Optional[ScopedValue]


@dataclass(frozen=True)
class ReportCheck:
    id: str
    module: str
    permission: str
    rule: str
    values: tuple[ScopedValue, ...] = ()


def _scope(kind_id: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The kind and its own jurisdiction. PCI names no jurisdiction."""
    kind = next(row for row in KINDS if row.id == kind_id)
    if kind.jurisdiction is not None and kind.jurisdiction not in {
        row.id for row in JURISDICTIONS
    }:
        raise RuntimeError(kind.jurisdiction)
    places = (kind.jurisdiction,) if kind.jurisdiction else ()
    return places, (kind.id,)


def _cited(
    kind_id: Optional[str],
    *,
    direction: Direction,
    bound: int | str,
    cited_value: str,
    source_id: str,
    clause: str,
    link: str,
    date_checked: str,
    status: ValueStatus = "in_force",
    above: Optional[str] = None,
    window_minutes: Optional[int] = None,
    release_gap: Optional[str] = None,
    written_alternative: bool = False,
) -> ScopedValue:
    if kind_id is None:
        places: tuple[str, ...] = ()
        kinds: tuple[str, ...] = ()
    else:
        places, kinds = _scope(kind_id)
    return ScopedValue(
        places,
        kinds,
        direction,
        bound,
        cited_value,
        source_id,
        clause,
        link,
        date_checked,
        status,
        above,
        window_minutes,
        release_gap,
        written_alternative,
    )


_EVERY = None
# The rotation period the application identity checks count against (#6577).
_ROTATION = (
    _cited(
        _EVERY,
        direction="ceiling",
        bound=90,
        cited_value="90 days or fewer",
        source_id="CIS AWS Foundations Benchmark v3.0.0; AWS Security Hub",
        clause="1.14; IAM.3",
        link=_IAM3,
        date_checked="2026-12-20",
    ),
)
_PRIVILEGED = "required for privileged accounts"
_EVERYONE = "required for every person"

VISIBILITY = ReportModule("visibility", "integrations.read")
# Figures and lists, no outcomes. The page already requires platform.read.
FORECAST = ReportModule("history.forecast", "platform.read")
# The page already requires platform.read. The section is not hidden as a
# whole: a Manager holds audit.read and not sessions.manage, and still sees
# retention. Each check's own permission is applied when the record is read.
SETTINGS = ReportModule("settings", "platform.read")
COVERAGE = ReportModule("coverage", "detections.read")
# How the install is set to run, from the API's own settings. Day 1 only: the
# production and proof reports never pick it up.
DEPLOYMENT = ReportModule("deployment", "platform.write")
# Hosts CrowdStrike, Defender and Wazuh still list. Counts only.
ESTATE = ReportModule("estate", "integrations.read")
# Which AWS accounts and Regions Security Hub reaches. Counts only.
SECURITY_HUB = ReportModule("security_hub", "integrations.read")
# Known-exploited vulnerabilities (#5915): totals only, no CVE and no host.
KEV = ReportModule("kev", "integrations.read")
# Switch for KEV follow-through, and home of its frozen totals (#6002): counts only,
# no CVE, host, user or hunt result. The body is evidence["kev.follow_through"].
KEV_FOLLOW = ReportModule("kev.follow_through", "integrations.read")
# Each identity provider's admins without MFA, stale enabled accounts and
# application identities (#6168, #6577):
# counts only, no user, ID or name.
IDENTITY = ReportModule("identity", "integrations.read")
# The declared site against what a sensor lists. Counts and item states only.
SITE = ReportModule("site", "platform.read")
# Report Sections: figures and lists, no checks. Stored under evidence.
HISTORY_BEFORE = ReportModule("history.before", "findings.read")
HISTORY_RECHECK = ReportModule("history.recheck", "findings.read")
# Figures only. The body is evidence["history.capped_recheck"]. Same id as
# capped_recheck.MODULE_ID, which the driver already treats as its switch.
HISTORY_CAPPED = ReportModule("history.capped_recheck", "findings.read")
HISTORY_TUNING = ReportModule("history.tuning", "findings.read")
HISTORY = (HISTORY_BEFORE, HISTORY_RECHECK, HISTORY_TUNING)
# The Production Start Report. Day 1's build does not call these. Confidence
# and agreement are figures only: they have no checks.
RUNNING = ReportModule("production.running", "platform.read")
QUIET = ReportModule("production.quiet", "findings.read")
# Figures, no checks. The body is evidence["production.alerts"].
ALERTS = ReportModule("production.alerts", "findings.read")
# Figures, no checks. The body is evidence["production.tuning"].
TUNING = ReportModule("production.tuning", "findings.read")
CONFIDENCE = ReportModule("production.confidence", "platform.read")
AGREEMENT = ReportModule("production.agreement", "platform.read")
# Figures, no checks. The body is evidence["production.spend"].
SPEND = ReportModule("production.spend", "platform.read")
# Figures and a flag, no checks. Only a + 30 or on-demand Proof Report runs it.
DELIVERY = ReportModule("proof.delivery", "findings.read")
# Information only: no checks. Day 1's build does not call it. The page
# already requires platform.read, and each item keeps its own permission.
CHANGES = ReportModule("production.changes", "platform.read")
# Figures only, no checks. Day 1's build does not call it.
TIME = ReportModule("production.time", "findings.read")
# Proof Report only, + 30 edition and on demand. Figures, no checks.
TUNING_PROGRESS = ReportModule("proof.tuning_progress", "findings.read")
# Proof Report only, on the + 30 edition and an on-demand run. Figures, no checks.
# The page already requires platform.read; the Cases it counts need cases.read.
TRACK_RECORD = ReportModule("proof.track_record", "cases.read")
# Proof Report only, on the + 30 edition and an on-demand run. Figures, no checks.
VALUE = ReportModule("proof.value", "findings.read")
# Proof Report only, in both editions and on demand. Figures, no checks. Per-pair
# investigation verdicts need cases.read and the analysts' tickets automation.read.
PAIRING = ReportModule("proof.pairing", "findings.read")

# What a module that needs Production Start says when none is declared.
NOT_IN_PRODUCTION = "Not in production yet"

# Survey-fed Deployment Hardening checks, from the uploaded Deployment Survey
# (core/reporting/deployment_score.py). One per-item id may extend these with
# ".<name>"; the list below is what a report with no usable survey shows.
DEPLOYMENT_SURVEY_IDS: tuple[str, ...] = (
    "deployment.privileges",
    "deployment.docker_socket",
    "deployment.exposure",
    "deployment.release",
    "deployment.image_signature",
    "deployment.netpol",
    "deployment.netpol_enforced",
    "deployment.roles",
    "deployment.namespace_pss",
    "deployment.ingress_tls",
    "deployment.sa_token",
    "deployment.data_at_rest",
    "deployment.secret_files",
    "deployment.env_credentials",
    "deployment.time_sync",
    "deployment.runtime_api",
)
_DEPLOYMENT_RULE = (
    "Vigil's own reading of NIST SP 800-53 Rev. 5 {clause}, checked 2026-12-01. {rule}"
)
_SURVEY_RULE = "Vigil's own reading of {sources}, checked 2026-12-02. {rule}"
_SURVEY_RULE_1204 = _SURVEY_RULE.replace("2026-12-02", "2026-12-04")
_SURVEY_RULE_1206 = _SURVEY_RULE.replace("2026-12-02", "2026-12-06")
_PSS = "Kubernetes Pod Security Standards, Restricted profile"
_SP190 = "NIST SP 800-190 (Application Container Security Guide)"
_DISA = (
    "https://www.stigviewer.com/stigs/container_platform_security_requirements_guide/"
    "2025-09-10/finding/V-233127"
)
# DISA Container Platform SRG applies to installs that declare themselves DoD IT.
_DISA_VALUE = _cited(
    "dod_it",
    direction="statement",
    bound="restricted",
    cited_value=(
        "A container must be denied privileged system resources (host namespaces, "
        "sensitive host directories) unless approved"
    ),
    source_id="DISA Container Platform SRG (2025-09-10)",
    clause="SRG-APP-000243-CTR-000595 (V-233127)",
    link=_DISA,
    date_checked="2026-12-02",
)
# The DISA item asks for signature verification, which waits on #5144; the release
# check below compares digests only.
_DISA_SIGNED = _cited(
    "dod_it",
    direction="statement",
    bound="restricted",
    cited_value=(
        "The container platform must be capable of validating that container "
        "images are signed and that the signature is from a source the "
        "organization approves"
    ),
    source_id="DISA Container Platform SRG (2025-09-10)",
    clause="SRG-APP-000131-CTR-000285 (V-233065)",
    link=_DISA.replace("V-233127", "V-233065"),
    date_checked="2026-12-06",
)
_NOT_ENFORCED = "Reads the survey, not the cluster."
_NSA_K8S = "the NSA/CISA Kubernetes Hardening Guidance (v1.2, August 2022)"
_SC28 = "https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element=SC-28"
# Data at rest, by kind: each applies in full where its kind is selected.
_AT_REST = "data at rest is encrypted (protection of information at rest)"
_AT_REST_VALUES = (
    _cited(
        "criminal_justice_information",
        direction="statement",
        bound="at_rest",
        cited_value=_AT_REST,
        source_id="CJIS Security Policy v6.1",
        clause="SC-28",
        link=_CJIS,
        date_checked="2026-12-04",
    ),
    _cited(
        "federal_tax_information",
        direction="statement",
        bound="at_rest",
        cited_value=_AT_REST,
        source_id="IRS Publication 1075 (Rev. 11-2021)",
        clause="§3.3.1, SC-28",
        link=_IRS,
        date_checked="2026-12-04",
    ),
    _cited(
        "fedramp",
        direction="statement",
        bound="at_rest",
        cited_value=_AT_REST,
        source_id="FedRAMP Rev. 5 baselines",
        clause="SC-28",
        link=_SC28,
        date_checked="2026-12-04",
    ),
)

# Ids are not prefixes of each other: spec_for also matches "id.".
CHECKS: tuple[ReportCheck, ...] = (
    ReportCheck(
        "visibility.daemon",
        VISIBILITY.id,
        VISIBILITY.permission,
        "The background service is running.",
    ),
    ReportCheck(
        "visibility.model",
        VISIBILITY.id,
        VISIBILITY.permission,
        "A model is assigned and its provider is routable.",
    ),
    ReportCheck(
        "visibility.collection",
        VISIBILITY.id,
        VISIBILITY.permission,
        "At least one alert source is switched on, and every alert source is collected by scheduled collection or an enabled receiver.",
    ),
    ReportCheck(
        "visibility.source",
        VISIBILITY.id,
        VISIBILITY.permission,
        "A switched-on source is healthy. Last data and webhook labels are information.",
    ),
    ReportCheck(
        "settings.idle",
        SETTINGS.id,
        _SESSIONS,
        "A sign-in ends after the looser of the standard and privileged idle limits with no activity. 0 is no idle limit.",
        (
            _cited(
                _EVERY,
                direction="ceiling",
                bound=15,
                cited_value="15 minutes or fewer",
                source_id="NIST SP 800-63B-4",
                clause="AAL3 reauthentication",
                link=_NIST,
                date_checked="2026-11-10",
            ),
        ),
    ),
    ReportCheck(
        "settings.length",
        SETTINGS.id,
        _SESSIONS,
        "A sign-in ends after the overall limit whether or not it is in use.",
        (
            _cited(
                _EVERY,
                direction="ceiling",
                bound=720,
                cited_value="12 hours or fewer",
                source_id="NIST SP 800-63B-4",
                clause="AAL3 reauthentication",
                link=_NIST,
                date_checked="2026-11-10",
            ),
        ),
    ),
    ReportCheck(
        "settings.lockout",
        SETTINGS.id,
        _SESSIONS,
        "Failed sign-ins lock the account until an administrator releases it.",
        (
            _cited(
                "dod_it",
                direction="ceiling",
                bound=3,
                cited_value="3 failures or fewer",
                source_id="DISA Application Security and Development STIG",
                clause="V-222432, required by DoDI 8500.01 Encl. 2 §13.u",
                link=_STIG_LOCK,
                date_checked="2026-11-19",
                window_minutes=15,
            ),
            _cited(
                "criminal_justice_information",
                direction="ceiling",
                bound=5,
                cited_value="5 failures or fewer",
                source_id="CJIS Security Policy v6.1",
                clause="AC-7",
                link=_CJIS,
                date_checked="2026-11-19",
                release_gap=(
                    "Held until an administrator releases it. Vigil's lock also "
                    "ends at the person's own reset link."
                ),
            ),
        ),
    ),
    ReportCheck(
        "settings.dormancy",
        SETTINGS.id,
        _SESSIONS,
        "An account with no sign-in and no personal token use is deactivated.",
        (
            _cited(
                _EVERY,
                direction="ceiling",
                bound=45,
                cited_value="45 days or fewer",
                source_id="CIS Controls v8",
                clause="Safeguard 5.3",
                link=_CIS_5,
                date_checked="2026-11-15",
            ),
            _cited(
                "pci_dss_assessment",
                direction="ceiling",
                bound=90,
                cited_value="90 days or fewer",
                source_id="PCI DSS v4.0.1",
                clause="8.2.6",
                link=_PCI,
                date_checked="2026-11-19",
            ),
            _cited(
                "dod_it",
                direction="ceiling",
                bound=35,
                cited_value="35 days or fewer",
                source_id="DISA Application Security and Development STIG",
                clause="V-222411, required by DoDI 8500.01 Encl. 2 §13.u",
                link=_STIG_DORMANT,
                date_checked="2026-11-19",
                # Pointed to from the sweep's exclusions in services/api/dormancy.py.
                release_gap=(
                    "V-222411 is met at the number, but the sweep keeps three things. "
                    "A service account is not deactivated for being idle: its unused "
                    "tokens are revoked under the unused-credentials setting, and one "
                    "that signs in with a password has no idle limit. The last person "
                    "who can manage roles is kept, so the install keeps someone who "
                    "can restore access, and any other user manager is told. For 7 "
                    "days after a restore settles nobody is warned or deactivated for "
                    "being idle, and after that the warning comes first, so at the "
                    "default an account already idle can be deactivated up to about "
                    "14 days after the restore."
                ),
            ),
            _cited(
                "criminal_justice_information",
                direction="ceiling",
                bound=90,
                cited_value="90 days or fewer",
                source_id="CJIS Security Policy v6.1",
                clause="AC-2(3)(d)",
                link=_CJIS,
                date_checked="2026-11-19",
            ),
        ),
    ),
    ReportCheck(
        "settings.unused",
        SETTINGS.id,
        _SESSIONS,
        "A token left unused is revoked.",
        (
            _cited(
                _EVERY,
                direction="ceiling",
                bound=45,
                cited_value=(
                    "45 days unused or fewer. No cited source sets a period for "
                    "API tokens; this is the nearest one"
                ),
                source_id="AWS Security Hub",
                clause="IAM.22",
                link=_AWS,
                date_checked="2026-11-17",
            ),
        ),
    ),
    ReportCheck(
        "settings.mfa_privileged",
        SETTINGS.id,
        _SESSIONS,
        "Privileged accounts must use MFA.",
        (
            _cited(
                _EVERY,
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="CIS Controls v8.1",
                clause="Safeguard 6.5",
                link=_CIS_6,
                date_checked="2026-11-19",
            ),
            _cited(
                "dfs_limited_exemption",
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="23 NYCRR 500",
                clause="500.12(a)",
                link=_NYCRR,
                date_checked="2026-11-10",
                written_alternative=True,
            ),
            _cited(
                "non_corporate_commonwealth_entity",
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="Essential Eight (Nov 2023)",
                clause="Maturity Level Two, required by PSPF Release 2026 requirement 0101",
                link=_E8,
                date_checked="2026-11-22",
            ),
        ),
    ),
    ReportCheck(
        "settings.phishing_resistant",
        SETTINGS.id,
        _SESSIONS,
        "Privileged accounts must use a security key.",
        (
            _cited(
                "fedramp",
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="FedRAMP Consolidated Rules for 2026",
                clause="IA-2(1) guidance",
                link=_FEDRAMP,
                date_checked="2026-11-16",
            ),
        ),
    ),
    ReportCheck(
        "settings.phishing_resistant_everyone",
        SETTINGS.id,
        _SESSIONS,
        "Every person must use a security key.",
        (
            _cited(
                "non_corporate_commonwealth_entity",
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="Essential Eight (Nov 2023)",
                clause="Maturity Level Two, required by PSPF Release 2026 requirement 0101",
                link=_E8,
                date_checked="2026-11-22",
            ),
        ),
    ),
    ReportCheck(
        "settings.mfa_everyone",
        SETTINGS.id,
        _SESSIONS,
        "Every person must use MFA.",
        (
            _cited(
                _EVERY,
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="CISA Cybersecurity Performance Goals 2.0",
                clause="goal 3.F",
                link=_CISA,
                date_checked="2026-11-19",
            ),
            _cited(
                "cardholder_data_environment",
                direction="level",
                bound="everyone",
                cited_value=(
                    "required for every person, for non-console access. Accounts "
                    "running automated functions are outside it. A sign-in with "
                    "phishing-resistant factors alone is enough."
                ),
                source_id="PCI DSS v4.0.1",
                clause="8.4.2",
                link=_PCI,
                date_checked="2026-11-19",
            ),
            _cited(
                "ftc_financial_institution",
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="16 CFR 314",
                clause="314.4(c)(5)",
                link=_CFR,
                date_checked="2026-11-10",
                written_alternative=True,
            ),
            _cited(
                "dfs_covered_entity",
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="23 NYCRR 500",
                clause="500.12",
                link=_NYCRR,
                date_checked="2026-11-10",
                written_alternative=True,
            ),
            _cited(
                "hipaa",
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="HIPAA Security Rule NPRM",
                clause="RIN 0945-AA22",
                link=_HIPAA,
                date_checked="2026-11-22",
                status="proposed",
            ),
            _cited(
                "non_corporate_commonwealth_entity",
                direction="level",
                bound="everyone",
                cited_value=_EVERYONE,
                source_id="Essential Eight (Nov 2023)",
                clause="Maturity Level Two, required by PSPF Release 2026 requirement 0101",
                link=_E8,
                date_checked="2026-11-22",
            ),
        ),
    ),
    ReportCheck(
        "settings.retention",
        SETTINGS.id,
        "audit.read",
        "The audit trail is kept for a period that is in force.",
        (
            _cited(
                "dfs_covered_entity",
                direction="floor",
                bound=365 * 3,
                cited_value=(
                    "at least 3 years (1,095 days), for trails of cybersecurity "
                    "events. A longer period in the same clause covers financial "
                    "transactions, which this trail does not hold"
                ),
                source_id="23 NYCRR 500",
                clause="500.6(b)",
                link=_NYCRR,
                date_checked="2026-11-10",
            ),
            _cited(
                "federal_tax_information",
                direction="floor",
                bound=365 * 7,
                cited_value="at least 7 years (2,555 days)",
                source_id="IRS Publication 1075",
                clause="AU-11",
                link=_IRS,
                date_checked="2026-11-19",
            ),
        ),
    ),
    ReportCheck(
        "settings.model_processing",
        SETTINGS.id,
        "platform.read",
        "Every provider a model component's calls reach meets each in-force "
        "value for the selection, by the operator's Provider Statements. "
        "Model calls only.",
        (
            _cited(
                "hipaa",
                direction="statement",
                bound="hipaa",
                cited_value=(
                    "self-hosted, or a BAA signed with the provider and its "
                    "HIPAA-eligible account mode stated"
                ),
                source_id="45 CFR 164.308(b)",
                clause=(
                    "164.308(b)(1) for a covered entity or (b)(2) for a business "
                    "associate, each with (b)(3)"
                ),
                link=_BA,
                date_checked="2026-11-22",
            ),
            _cited(
                "federal_tax_information",
                direction="statement",
                bound="fti",
                cited_value=(
                    "processing and support region stated as the United States "
                    "and, for a provider that isn't self-hosted, a FedRAMP "
                    "authorization stated"
                ),
                source_id="IRS Publication 1075 (Rev. 11-2021)",
                clause="§2.C.7, §3.3.1",
                link=_IRS,
                date_checked="2026-11-19",
            ),
            # GDPR names no kind: the EU alone scopes it.
            ScopedValue(
                ("european_union",),
                (),
                "statement",
                "gdpr",
                (
                    "processing region stated in the EU/EEA, or a transfer basis "
                    "stated"
                ),
                "GDPR (Regulation (EU) 2016/679); Decision (EU) 2023/1795",
                "Arts 44–46, 49; Art. 1 (appeal C-703/25 P pending)",
                f"{_GDPR}; {_DPF}",
                "2026-11-19",
            ),
        ),
    ),
    ReportCheck(
        "coverage.technique",
        COVERAGE.id,
        COVERAGE.permission,
        "A technique is proven only when an active SIEM copy passes Runs and Sees.",
    ),
    ReportCheck(
        "coverage.blind_spot",
        COVERAGE.id,
        COVERAGE.permission,
        "A data source SIEM rules fail Sees on is a blind spot.",
    ),
    ReportCheck(
        "coverage.paper",
        COVERAGE.id,
        COVERAGE.permission,
        "A technique is covered on paper only when every deployed SIEM rule on it fails Runs or Sees.",
    ),
    ReportCheck(
        "coverage.run",
        COVERAGE.id,
        COVERAGE.permission,
        "A rule fails to run, or its data is silent.",
    ),
    ReportCheck(
        "coverage.quiet",
        COVERAGE.id,
        COVERAGE.permission,
        "Quiet fails a rule over its alerts-per-day limit.",
    ),
    ReportCheck(
        "coverage.noisy",
        COVERAGE.id,
        COVERAGE.permission,
        "Noisy fails a rule with far more alerts today than its usual.",
    ),
    ReportCheck(
        "coverage.silent",
        COVERAGE.id,
        COVERAGE.permission,
        "Silent fails a rule that fired regularly, then stopped.",
    ),
    ReportCheck(
        "estate.setup",
        ESTATE.id,
        ESTATE.permission,
        "CrowdStrike, Defender or Wazuh is set up. With none of them, the read is not checked.",
    ),
    ReportCheck(
        "estate.crowdstrike.unheard",
        ESTATE.id,
        ESTATE.permission,
        "CrowdStrike hosts last seen 7 days or more before the read. Needs a person when any, pass when none.",
    ),
    ReportCheck(
        "estate.crowdstrike.degraded",
        ESTATE.id,
        ESTATE.permission,
        "CrowdStrike hosts in reduced functionality mode. Fail when any, pass when none. A blank value is not counted.",
    ),
    ReportCheck(
        "estate.defender.unheard",
        ESTATE.id,
        ESTATE.permission,
        "Onboarded Defender machines whose last full report is 7 days or more before the read. Needs a person when any, pass when none.",
    ),
    ReportCheck(
        "estate.defender.degraded",
        ESTATE.id,
        ESTATE.permission,
        "Onboarded Defender machines reporting impaired communication or no sensor data. Fail when any, pass when none.",
    ),
    ReportCheck(
        "estate.wazuh.unheard",
        ESTATE.id,
        ESTATE.permission,
        "Wazuh agents last heard 7 days or more before the read, and never-connected agents once registration is 7 days old. The manager is not counted.",
    ),
    ReportCheck(
        "security_hub.setup",
        SECURITY_HUB.id,
        SECURITY_HUB.permission,
        "The AWS Security Hub integration is set up. If not, the read is not checked.",
    ),
    ReportCheck(
        "security_hub.home_region",
        SECURITY_HUB.id,
        SECURITY_HUB.permission,
        "The integration's Region is the finding aggregator's home Region. Needs a person when it is another Region; pass when it is the home Region. No aggregator visible from that Region is not checked. Linked Regions are counted, not listed.",
    ),
    ReportCheck(
        "security_hub.members",
        SECURITY_HUB.id,
        SECURITY_HUB.permission,
        "Member accounts by status: enabled reaches Vigil; created or invited is not yet reaching and needs a person. Removed, resigned, deleted, suspended and unmapped statuses are counted by name, never failed. No member visible to the credential is not checked.",
    ),
    ReportCheck(
        "kev.setup",
        KEV.id,
        KEV.permission,
        "A source is switched on: Wazuh 4.8 or a later 4.x with its indexer credential, CrowdStrike, or Microsoft Defender. With none, not checked.",
    ),
    ReportCheck(
        "kev.wazuh",
        KEV.id,
        KEV.permission,
        "Wazuh's last complete read, matched against Vigil's KEV copy. Fail when a covered host carries an entry a catalog marks Known for ransomware use; pass when the read finds none. A read that failed, has not run, or is over 7 days old is not checked.",
    ),
    ReportCheck(
        "kev.crowdstrike",
        KEV.id,
        KEV.permission,
        "CrowdStrike Spotlight's last complete read of open and reopened records, matched against Vigil's KEV copy. Fail when a host with a sensor carries an entry a catalog marks Known for ransomware use; pass when the read finds none. Suppressed records and assets with no sensor are not counted. A read that failed, has not run, or is over 7 days old is not checked.",
    ),
    ReportCheck(
        "kev.defender",
        KEV.id,
        KEV.permission,
        "Microsoft Defender's last complete advanced-hunting read, matched against Vigil's KEV copy. Fail when an onboarded device carries an entry a catalog marks Known for ransomware use; pass when the read finds none. Devices not onboarded are not counted. A read that failed, has not run, or is over 7 days old is not checked.",
    ),
    ReportCheck(
        "identity.setup",
        IDENTITY.id,
        IDENTITY.permission,
        "An identity provider is set up: Entra, Okta, AWS Security Hub or Google Security Command Center. With none, not checked.",
    ),
    ReportCheck(
        "identity.entra.admins_mfa",
        IDENTITY.id,
        IDENTITY.permission,
        "Enabled Entra admins (active and PIM-eligible assignments of privileged roles, groups expanded) with no MFA method registered, from Entra's registration report. Fail when any; not checked when any has no registration record yet; pass when each admin read has one. Guest admins are counted apart. Registered, not enforced.",
        (
            _cited(
                _EVERY,
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="CIS Controls v8.1",
                clause="Safeguard 6.5",
                link=_CIS_6,
                date_checked="2026-11-19",
            ),
        ),
    ),
    ReportCheck(
        "identity.entra.stale",
        IDENTITY.id,
        IDENTITY.permission,
        "Enabled Entra accounts with no successful sign-in (or, with none ever, created) within the period settings.dormancy cites for the selection. Members and guests are counted apart. Needs a person when any; pass when none. A read that stopped or is over 7 days old is not checked, never a partial count.",
    ),
    ReportCheck(
        "identity.okta.admins_mfa",
        IDENTITY.id,
        IDENTITY.permission,
        "Enabled Okta admins (every admin role, standard or custom, held directly or through a group) with no active MFA factor registered other than a security question or email, read from each admin's factors. Fail when any; pass when each admin read has one. A token that can't read admin roles, a read that stopped part way, or one over 7 days old is not checked. Registered, not enforced.",
        (
            _cited(
                _EVERY,
                direction="level",
                bound="privileged",
                above="everyone",
                cited_value=_PRIVILEGED,
                source_id="CIS Controls v8.1",
                clause="Safeguard 6.5",
                link=_CIS_6,
                date_checked="2026-11-19",
            ),
        ),
    ),
    ReportCheck(
        "identity.okta.stale",
        IDENTITY.id,
        IDENTITY.permission,
        "Enabled Okta accounts (ACTIVE, PASSWORD_EXPIRED, LOCKED_OUT, RECOVERY) with no last login (an empty one is read as never, then the account's creation) within the period settings.dormancy cites for the selection. Needs a person when any; pass when none. A read that stopped or is over 7 days old is not checked, never a partial count.",
    ),
    ReportCheck(
        "identity.entra.apps",
        IDENTITY.id,
        IDENTITY.permission,
        "Enabled service principals of apps registered in the tenant: how many have no owner (on the service principal or its app registration), no sign-in within the period settings.dormancy cites (from the beta service principal sign-in report), a live secret or certificate older than the cited rotation period, or no live one lasting past 30 days. Microsoft first-party apps, apps registered in another tenant and managed identities are counted apart. Needs a person when any condition counts one; pass when every answered condition is 0. A condition Entra refuses is not checked, never 0. A read that stopped, is over 7 days old, or was counted for other periods is not checked.",
        _ROTATION,
    ),
    ReportCheck(
        "identity.okta.apps",
        IDENTITY.id,
        IDENTITY.permission,
        "Active Okta apps and API service integrations: how many hold an active client secret created before the cited rotation period. Okta records no owner, last use or secret end date, so those conditions are not checked, never 0. Needs a person when any; pass when none. A read that stopped, is over 7 days old, or was counted for other periods is not checked.",
        _ROTATION,
    ),
    ReportCheck(
        "identity.aws.apps",
        IDENTITY.id,
        IDENTITY.permission,
        "IAM users with an active access key unused within the period settings.dormancy cites or older than the cited rotation period (from the credential report), and IAM roles unused within the period (from each role's last use). IAM records no owner, and access keys have no end date, so those conditions are not checked, never 0. The list is in the AWS console under IAM → Users and IAM → Roles. Needs a person when any condition counts one; pass when every answered condition is 0. A read that stopped, is over 7 days old, or was counted for other periods is not checked.",
        _ROTATION,
    ),
    ReportCheck(
        "identity.gcp.apps",
        IDENTITY.id,
        IDENTITY.permission,
        "User-managed service account keys in the project the saved service account key names: how many are older than the cited rotation period, expiring within 30 days, or unused within the period settings.dormancy cites (last use from Policy Intelligence's serviceAccountKeyLastAuthentication activity, or the key's creation with none). Google Cloud records no owner for a key, so that condition is not checked, never 0. The list is in the Google Cloud console under IAM & Admin → Service accounts. With no service account key saved, every condition is not checked. Needs a person when any condition counts one; pass when every answered condition is 0. A read that stopped, is over 7 days old, or was counted for other periods is not checked.",
        _ROTATION,
    ),
    ReportCheck(
        "site.crown_jewel_seen",
        SITE.id,
        SITE.permission,
        "Every crown jewel a read source can see, and every host a crown jewel declares it depends on, was heard from within 7 days of the read. A never-connected agent is listed, not heard.",
    ),
    ReportCheck(
        "site.crown_jewel_place",
        SITE.id,
        SITE.permission,
        "Every host of a seen crown jewel sits in the zone it names. An unseen crown jewel is not checked for place.",
    ),
    ReportCheck(
        "site.owner",
        SITE.id,
        SITE.permission,
        "Every zone and crown jewel has an owner naming an active team.",
    ),
    ReportCheck(
        "site.undeclared",
        SITE.id,
        SITE.permission,
        "Every host a read source lists falls in some zone. A fail gives a count per source, never a host.",
    ),
    ReportCheck(
        "site.role",
        SITE.id,
        SITE.permission,
        "Where a system of record states a role for a host with a declared role, the two agree: the role's name or one of its also names, ignoring case. A fail gives counts per source and against the run before, never a host.",
    ),
    ReportCheck(
        "site.decoy_coverage",
        SITE.id,
        SITE.permission,
        "Every crown jewel has a confirmed decoy on at least one path: its zone, what it depends on, or who administers it. A crown jewel with no declared path counts as uncovered. Not checked when no decoys are declared. A fail gives counts only, never a name.",
    ),
    ReportCheck(
        "site.decoy_confirmed",
        SITE.id,
        SITE.permission,
        "Every declared decoy is confirmed: a read tied to it within 90 days, and its reporter on the decoy lead list. Not checked when no decoys are declared. A fail gives counts only, never a name.",
    ),
    ReportCheck(
        "site.admin_access",
        SITE.id,
        SITE.permission,
        "Admin-type access (RDP, SSH, SMB, WinRM, RPC, VNC) to a crown jewel, in the kept site traffic over the report's window, came only from its declared administrators or an expected link naming the crown jewel and the service. A crown jewel that does not say who administers it, or one with an administrator declared by no address, is listed and fails nothing; so are blocked attempts and links whose direction is not known. Not checked when no source read any day in the window. Names declared items, never an address.",
    ),
    ReportCheck(
        "deployment.environment",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _DEPLOYMENT_RULE.format(
            clause="CM-6 (Configuration Settings)",
            rule="The install declares itself production: ENVIRONMENT is production.",
        ),
    ),
    ReportCheck(
        "deployment.dev_mode",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _DEPLOYMENT_RULE.format(
            clause="CM-7 (Least Functionality)",
            rule="Development mode, which bypasses sign-in, is off. Not produced once ENVIRONMENT is production: the backend refuses to start with it on.",
        ),
    ),
    ReportCheck(
        "deployment.csrf",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _DEPLOYMENT_RULE.format(
            clause="SI-11 (Error Handling) and CM-6",
            rule="CSRF protection is on, enforcing, and exempts no path beyond the built-in set. Not produced once ENVIRONMENT is production: the backend refuses to start otherwise.",
        ),
    ),
    ReportCheck(
        "deployment.cookie_secure",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _DEPLOYMENT_RULE.format(
            clause="CM-6",
            rule="Sign-in cookies are marked Secure: VIGIL_COOKIE_SECURE is on.",
        ),
    ),
    ReportCheck(
        "deployment.privileges",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources=f"the {_PSS}, NIST SP 800-53 Rev. 5 AC-6 (Least Privilege) and CM-7, and {_SP190} 3.4.3",
            rule="Each container of the survey meets the restricted profile: not root, all capabilities dropped (only NET_BIND_SERVICE may be added), no privilege escalation, the default seccomp profile, not privileged, no host namespaces and no host mounts. The MCP runner and agent shell are named exceptions: root with exactly SETUID, SETGID and KILL, to drop each call to its own uid. On Helm, two init containers are the only other root containers allowed: Redis's data-owner with exactly CHOWN and the agent shell's work-mode with exactly CHOWN and FOWNER, each only to re-own its volume before the main container starts. On Compose and start.sh the MCP runner also holds NET_ADMIN, only for the egress filter in its own network namespace. A fact the survey could not read is not checked.",
        ),
        (_DISA_VALUE,),
    ),
    ReportCheck(
        "deployment.docker_socket",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources=f"NIST SP 800-53 Rev. 5 AC-6 and CM-7, and {_SP190} 3.4.3",
            rule="No container mounts a Docker or Podman socket. The one exception is Medic's filtering proxy (medic-dockerproxy) on Compose, for which only its read-only socket mount, read-only root and internal-only networks are checked.",
        ),
        (_DISA_VALUE,),
    ),
    ReportCheck(
        "deployment.exposure",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources=f"NIST SP 800-53 Rev. 5 SC-7 (Boundary Protection) and CM-7, and {_SP190} 3.4.2",
            rule="Only the console port (6987) and the daemon webhook (8081, where the daemon runs) listen beyond loopback. On start.sh the survey reads the host's listeners on Vigil's own ports and the dependency containers' published ports. On Helm that is the Service type: only the console and webhook Services may be NodePort or LoadBalancer.",
        ),
    ),
    ReportCheck(
        "deployment.release",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1206.format(
            sources="NIST SP 800-53 Rev. 5 SI-7 (Software, Firmware, and Information Integrity), SI-7(1) and CM-14 (Signed Components), and NIST SP 800-190 4.1.5 and 4.2.2",
            rule="Compose and Helm: every digest a Vigil container runs is the index digest or a platform digest the supplied release list publishes for that image (Compose: the local image's registry digest; Helm: the digests its running pods hold). Only images the list marks as Vigil's are scored, matched by repository. A digest the list does not publish fails and names the image. A list for another version than the survey's, no list, an image not in the list, no registry digest (built from source, or loaded) and no running pod are not checked. start.sh: the checkout is at the list's commit with no local changes. The list is the operator's own upload: this compares against it, and its signature isn't checked yet.",
        ),
        (_DISA_SIGNED,),
    ),
    ReportCheck(
        "deployment.image_signature",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1206.format(
            sources="NIST SP 800-53 Rev. 5 SI-7 and CM-14, and NIST SP 800-190 4.1.5",
            rule="Whether the images and the release list carry a valid signature is not checked: Vigil has no offline signature check yet. No image is called signed here.",
        ),
        (_DISA_SIGNED,),
    ),
    ReportCheck(
        "deployment.netpol",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources=f"NIST SP 800-53 Rev. 5 SC-7 and the Kubernetes NetworkPolicy documentation, and {_SP190} 3.3.3",
            rule="Helm only. A NetworkPolicy selects every Vigil pod: the policy selectors the survey recorded are matched against each workload's pod labels, and an empty selector selects every pod. "
            + _NOT_ENFORCED,
        ),
    ),
    ReportCheck(
        "deployment.netpol_enforced",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources="the Kubernetes NetworkPolicy documentation (the cluster's network plugin must enforce policies)",
            rule="Helm only. Whether the cluster's network plugin enforces NetworkPolicy needs a person: the survey cannot show it.",
        ),
    ),
    ReportCheck(
        "deployment.roles",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources=f"NIST SP 800-53 Rev. 5 AC-6 and {_SP190} 3.3.1",
            rule="Helm only. The release's service accounts hold namespace-scoped roles only. A ClusterRoleBinding is named with its reason; a RoleBinding to a ClusterRole is still namespace scope.",
        ),
    ),
    ReportCheck(
        "deployment.namespace_pss",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE.format(
            sources="the Kubernetes Pod Security Admission documentation and the Pod Security Standards",
            rule="Helm only. The namespace's Pod Security enforce label is baseline or restricted. Below baseline fails; no label needs a person.",
        ),
    ),
    ReportCheck(
        "deployment.ingress_tls",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources=f"NIST SP 800-53 Rev. 5 SC-8 (Transmission Confidentiality) and SC-8(1), and {_NSA_K8S} p. 15",
            rule="Helm only. Each Ingress of the release carries TLS (`ingress.tls`). One without TLS, or no Ingress at all, needs a person: TLS may end at a load balancer or proxy the survey cannot see.",
        ),
    ),
    ReportCheck(
        "deployment.sa_token",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources=f"{_NSA_K8S} p. 12 and the Kubernetes documentation Configure Service Accounts for Pods",
            rule="Helm only. Service-account tokens are mounted only where the chart documents: Medic and the upgrade apply Job. Any other workload that mounts one (its pod's automountServiceAccountToken, else its account's, else the Kubernetes default, true) fails. A token the survey could not read is not checked.",
        ),
    ),
    ReportCheck(
        "deployment.data_at_rest",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources="NIST SP 800-53 Rev. 5 SC-28 (Protection of Information at Rest) and SC-28(1)",
            rule="Helm: every PersistentVolumeClaim of the release sits on a StorageClass whose provisioner states encryption by an allow-listed parameter. Otherwise it needs a person: some providers encrypt every disk without saying so. An external database is not checked: its data is outside the cluster. Compose and start.sh: a dm-crypt (LUKS) device sits under the filesystem holding Docker's data root (Linux), or FileVault is on (macOS). Otherwise it needs a person: encryption below the operating system cannot be seen from it. This confirms that encryption covers the data, not which cipher or module protects it. A Compose or start.sh result is kept across a Vigil upgrade.",
        ),
        _AT_REST_VALUES,
    ),
    ReportCheck(
        "deployment.secret_files",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources=f"NIST SP 800-53 Rev. 5 IA-5(7) (No Embedded Unencrypted Static Authenticators) and {_SP190} 4.1.4",
            rule="Compose and start.sh only. Vigil's secret files are readable by their owner only (no group or other bits): the checkout's .env, Medic's secret files, and the State Directory's secrets.enc, master.key, jwt_secret, redis_password, postgres_password, postgres_app_password, postgres_agent_password and .env. On Compose, jwt_secret, redis_password and the postgres_* files are read from the host's State Directory ($VIGIL_DIR, else ~/.vigil), where the host scripts write them; the rest from the backend's volume. Medic's api_key may also be group-readable (0640), as scripts/medic/enable-compose.sh sets it for Medic and the backend. The sources set no file mode; owner-only is Vigil's own reading. A file the survey could not stat is not checked.",
        ),
    ),
    ReportCheck(
        "deployment.env_credentials",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources="NIST SP 800-53 Rev. 5 IA-5 g. (protect authenticator content from unauthorized disclosure)",
            rule="Compose and start.sh only. No integration credential (a secret field of an integration form) and no database password (POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, POSTGRES_AGENT_PASSWORD) is set in the checkout's .env or the State Directory's .env: integration credentials belong in the encrypted store, database passwords in their owner-only files in the State Directory. The other keys Compose needs (Redis, Bifrost) are not counted. Only names are read, never values.",
        ),
    ),
    ReportCheck(
        "deployment.time_sync",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources="NIST SP 800-53 Rev. 5 SC-45 (System Time Synchronization) and SC-45(1) (Synchronization with an Authoritative Time Source)",
            rule="Compose and start.sh: the host clock is synchronised, to a source the survey names. Unsynchronised fails; synchronised to an unnamed source needs a person. Helm: not checked, it needs node access. A Compose or start.sh result is kept across a Vigil upgrade.",
        ),
    ),
    ReportCheck(
        "deployment.runtime_api",
        DEPLOYMENT.id,
        DEPLOYMENT.permission,
        _SURVEY_RULE_1204.format(
            sources=f"{_SP190} 3.4.3 and NIST SP 800-53 Rev. 5 SC-7",
            rule="Compose and start.sh: dockerd listens on its local socket only, or on TCP with tlsverify (mutual TLS). Read from dockerd's command line and the hosts and tlsverify keys of /etc/docker/daemon.json only. Helm: not checked, it needs node access. A Compose or start.sh result is kept across a Vigil upgrade.",
        ),
    ),
    ReportCheck(
        "production.running.service",
        RUNNING.id,
        RUNNING.permission,
        "The background service is running. Off is not checked: nothing is collected.",
    ),
    ReportCheck(
        "production.running.triage",
        RUNNING.id,
        RUNNING.permission,
        "Automatic triage is on in this process. When the setting was not supplied, the check is not checked.",
    ),
    ReportCheck(
        "production.running.source",
        RUNNING.id,
        RUNNING.permission,
        "At least one alert source is switched on, the same way Day 1 visibility judges it. With none, the check needs a person.",
    ),
    ReportCheck(
        "production.quiet",
        QUIET.id,
        QUIET.permission,
        "A switched-on alert source passes when a new alert arrived in the window's last 24 hours. None in that day, or none ever, needs a person. An unhealthy source needs a person. The check names the record it read.",
    ),
)

MODULES = {
    VISIBILITY.id: VISIBILITY,
    SETTINGS.id: SETTINGS,
    COVERAGE.id: COVERAGE,
    DEPLOYMENT.id: DEPLOYMENT,
    ESTATE.id: ESTATE,
    SECURITY_HUB.id: SECURITY_HUB,
    KEV.id: KEV,
    KEV_FOLLOW.id: KEV_FOLLOW,
    IDENTITY.id: IDENTITY,
    SITE.id: SITE,
    HISTORY_BEFORE.id: HISTORY_BEFORE,
    HISTORY_RECHECK.id: HISTORY_RECHECK,
    HISTORY_CAPPED.id: HISTORY_CAPPED,
    HISTORY_TUNING.id: HISTORY_TUNING,
    FORECAST.id: FORECAST,
    RUNNING.id: RUNNING,
    QUIET.id: QUIET,
    ALERTS.id: ALERTS,
    TUNING.id: TUNING,
    CONFIDENCE.id: CONFIDENCE,
    AGREEMENT.id: AGREEMENT,
    SPEND.id: SPEND,
    CHANGES.id: CHANGES,
    TIME.id: TIME,
    TUNING_PROGRESS.id: TUNING_PROGRESS,
    DELIVERY.id: DELIVERY,
    TRACK_RECORD.id: TRACK_RECORD,
    VALUE.id: VALUE,
    PAIRING.id: PAIRING,
}

# The Proof Report's own set: no settings checks.
# Tuning progress follows the capped re-check: it reads that body.
PROOF_MODULES = (
    HISTORY_CAPPED.id,
    TUNING_PROGRESS.id,
    TIME.id,
    SPEND.id,
    DELIVERY.id,
    TRACK_RECORD.id,
    PAIRING.id,
    VALUE.id,
)
# Left out of the + 7 edition. On-demand runs, which have no edition, keep them.
PROOF_30_ONLY = frozenset({TUNING_PROGRESS.id, DELIVERY.id, TRACK_RECORD.id, VALUE.id})


def spec_for(check_id: str) -> ReportCheck:
    """The registry entry a produced check id belongs to."""
    for spec in CHECKS:
        if check_id == spec.id or check_id.startswith(spec.id + "."):
            return spec
    raise KeyError(check_id)


def scope_label(value: ScopedValue) -> str:
    """The source's own scope, in catalogue sentences."""
    if not value.jurisdictions and not value.kinds:
        return "every install"
    jurisdictions = {row.id: row.sentence for row in JURISDICTIONS}
    kinds = {row.id: row.sentence for row in KINDS}
    words = [jurisdictions[item] for item in value.jurisdictions]
    words.extend(kinds[item] for item in value.kinds)
    return "; ".join(words)


def _held(value: ScopedValue, jurisdictions: set[str], kinds: set[str]) -> bool:
    return set(value.jurisdictions) <= jurisdictions and set(value.kinds) <= kinds


def _in_force(
    values: tuple[ScopedValue, ...],
    jurisdictions: set[str],
    kinds: set[str],
    include,
) -> list[ScopedValue]:
    """In-force values the selection holds in full.

    A scoped value replaces the every-install one even when the bounds are equal.
    """
    held = [
        value
        for value in values
        if value.status == "in_force"
        and include(value)
        and _held(value, jurisdictions, kinds)
    ]
    scoped = [value for value in held if value.jurisdictions or value.kinds]
    if scoped:
        return scoped
    return held


def _names(value: ScopedValue, selected: set[str]) -> int:
    return len((set(value.jurisdictions) | set(value.kinds)) & selected)


def _tighter_bound(candidate: ScopedValue, best: ScopedValue) -> bool:
    if candidate.direction != best.direction:
        return False
    if candidate.direction == "ceiling":
        return int(candidate.bound) < int(best.bound)
    if candidate.direction == "floor":
        return int(candidate.bound) > int(best.bound)
    if candidate.direction == "level":
        return _LEVEL_RANK[str(candidate.bound)] > _LEVEL_RANK[str(best.bound)]
    raise RuntimeError(candidate.direction)


def _same_bound(candidate: ScopedValue, best: ScopedValue) -> bool:
    return candidate.direction == best.direction and candidate.bound == best.bound


def _pick(
    candidates: list[ScopedValue], selected: set[str], tighter, same
) -> Optional[ScopedValue]:
    """Tightest bound. A tie names more of the selection, else registry order."""
    best: Optional[ScopedValue] = None
    for candidate in candidates:
        if best is None or tighter(candidate, best):
            best = candidate
            continue
        if tighter(best, candidate) or not same(candidate, best):
            continue
        if _names(candidate, selected) > _names(best, selected):
            best = candidate
    return best


def applicable(
    check_id: str, jurisdictions: list[str], kinds: list[str]
) -> tuple[ScopedValue, ...]:
    """Every in-force value of a statement check the selection holds in full.

    Each one applies: a provider has to meet all of them.
    """
    chosen_j, chosen_k = set(jurisdictions), set(kinds)
    return tuple(
        value
        for value in spec_for(check_id).values
        if value.status == "in_force" and _held(value, chosen_j, chosen_k)
    )


def resolve(check_id: str, jurisdictions: list[str], kinds: list[str]) -> Resolved:
    """The Applicable Value for one settings check, plus shown-only parts."""
    spec = spec_for(check_id)
    chosen_j = set(jurisdictions)
    chosen_k = set(kinds)
    selected = chosen_j | chosen_k
    values = spec.values
    scored = _pick(
        _in_force(values, chosen_j, chosen_k, lambda value: True),
        selected,
        _tighter_bound,
        _same_bound,
    )
    window = _pick(
        _in_force(
            values,
            chosen_j,
            chosen_k,
            lambda value: value.window_minutes is not None,
        ),
        selected,
        lambda candidate, best: int(candidate.window_minutes or 0)
        < int(best.window_minutes or 0),
        lambda candidate, best: candidate.window_minutes == best.window_minutes,
    )
    gap = _pick(
        _in_force(
            values, chosen_j, chosen_k, lambda value: value.release_gap is not None
        ),
        selected,
        lambda candidate, best: False,
        lambda candidate, best: True,
    )
    proposed = tuple(
        value
        for value in values
        if value.status == "proposed" and _held(value, chosen_j, chosen_k)
    )
    return Resolved(scored, proposed, window, gap)
