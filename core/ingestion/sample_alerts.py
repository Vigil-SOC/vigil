"""Sample alerts a fresh install can load to see triage work before any data
source is connected.

They are ordinary findings in the database, so the daemon triages them like
any other alert (its enrichment backfill picks up stored findings that were
never triaged). Every one carries ``data_source = SAMPLE_DATA_SOURCE`` and is
cleared by that mark, so a load and a clear never touch real alerts.

Each set mixes a short intrusion story with the routine noise a SOC sees, at
every severity, so the queue shows both verdicts. ``office`` matches
``data/site-examples/office`` and ``plant`` matches ``data/site-examples/plant``.
Addresses are from the documentation ranges (RFC 5737, RFC 3849) and names are
examples.

This module also holds the one definition of practice data (epic #7196): alerts
that are not the site's own. Vigil triages and shows them, but no learned record
or figure about the site counts them.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, List, Literal, Optional, get_args

from core.time import utcnow

SAMPLE_DATA_SOURCE = "vigil-sample"
# services/daemon/probes.py:PROBE_DATA_SOURCE; core cannot import services.
PROBE_DATA_SOURCE = "probe"
# The practice sources: findings with one of these are not the site's data.
PRACTICE_SOURCES = (SAMPLE_DATA_SOURCE, PROBE_DATA_SOURCE)
_PRACTICE_IN = "(" + ", ".join(f"'{s}'" for s in PRACTICE_SOURCES) + ")"


def is_practice_source(data_source: Optional[str]) -> bool:
    return data_source in PRACTICE_SOURCES


def practice_finding_sql(alias: str = "findings") -> str:
    """SQL true when the finding row ``alias`` is practice."""
    return f"({alias}.data_source IN {_PRACTICE_IN})"


def practice_case_sql(case_id: str) -> str:
    """SQL true when the case whose id is the expression ``case_id`` is practice:
    it holds at least one finding and every finding on it is practice (the rule
    ``delete_findings_from_source`` uses). Read live, so a real finding merged in
    later makes the case real."""
    return (
        f"(EXISTS (SELECT 1 FROM case_findings pcf WHERE pcf.case_id = {case_id})"
        " AND NOT EXISTS (SELECT 1 FROM case_findings pcf"
        " JOIN findings pf ON pf.finding_id = pcf.finding_id"
        f" WHERE pcf.case_id = {case_id}"
        f" AND (pf.data_source IS NULL OR pf.data_source NOT IN {_PRACTICE_IN})))"
    )


def is_practice_case(session: Any, case_id: Any) -> bool:
    from sqlalchemy import text

    return bool(
        session.execute(
            text(f"SELECT {practice_case_sql('CAST(:case_id AS varchar)')}"),
            {"case_id": str(case_id)},
        ).scalar()
    )


def is_practice_run(session: Any, trigger_context: Optional[Dict[str, Any]]) -> bool:
    """A run is practice when it was stamped so (started in demo mode) or its
    ``case_id`` names a practice case."""
    ctx = trigger_context if isinstance(trigger_context, dict) else {}
    if ctx.get("practice") is True:
        return True
    case_id = ctx.get("case_id")
    return bool(case_id) and is_practice_case(session, case_id)


def is_practice_action(
    session: Any, case_ids: List[str], trigger_context: Optional[Dict[str, Any]]
) -> bool:
    """An act (an approval row) is practice when every case it is on is practice,
    or, on no case, when its run is. A run stamped practice makes its acts practice
    whatever they name. A practice act is decided but never carried out (#7216)."""
    ctx = trigger_context if isinstance(trigger_context, dict) else {}
    if ctx.get("practice") is True:
        return True
    if case_ids:
        return all(is_practice_case(session, c) for c in case_ids)
    return is_practice_run(session, ctx)


def practice_action_sql(alias: str = "approval_actions") -> str:
    """SQL form of ``is_practice_action`` for the approval row ``alias``. A decided
    practice act is stamped (``execution_result.state`` or ``parameters.practice``)
    with the Python test's answer; otherwise its cases are ``parameters.case_ids``
    (else ``case_id``), else its run's ``case_id``."""
    p = f"{alias}.parameters"
    ctx = (
        "(SELECT pr.trigger_context FROM workflow_runs pr WHERE pr.run_id = "
        f"COALESCE({alias}.workflow_run_id, {p}->>'run_id'))"
    )
    ids = (
        f"(CASE WHEN jsonb_typeof({p}->'case_ids') = 'array'"
        f" AND jsonb_array_length({p}->'case_ids') > 0 THEN {p}->'case_ids'"
        f" WHEN COALESCE({p}->>'case_id', '') <> ''"
        f" THEN jsonb_build_array({p}->>'case_id') END)"
    )
    run_case = f"({ctx}->>'case_id')"
    return (
        f"(COALESCE({p}->>'practice', '') = 'true'"
        f" OR COALESCE({alias}.execution_result->>'state', '') = 'practice'"
        f" OR COALESCE({ctx}->>'practice', '') = 'true'"
        f" OR ({ids} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM"
        f" jsonb_array_elements_text({ids}) pc(case_id)"
        f" WHERE NOT {practice_case_sql('pc.case_id')}))"
        f" OR ({ids} IS NULL AND COALESCE({run_case}, '') <> ''"
        f" AND {practice_case_sql(run_case)}))"
    )


# (minutes before load, fields). finding_id and external_id are fixed, so a
# second load while the first is still there skips instead of duplicating.
_SAMPLES: List[Dict[str, Any]] = [
    {
        "key": "phish-click",
        "minutes_ago": 118,
        "severity": "medium",
        "title": "User clicked a link in a reported phishing email",
        "description": (
            "j.ortiz@example.corp opened hxxps://invoice-portal.example.net/view "
            "from an email that two other users reported as phishing. The proxy "
            "allowed the request."
        ),
        "anomaly_score": 0.71,
        "mitre": {"T1566.002": 0.86, "T1204.001": 0.64},
        "entities": {
            "usernames": ["j.ortiz"],
            "hostnames": ["fin-lt-0142"],
            "src_ips": ["192.0.2.41"],
            "domains": ["invoice-portal.example.net"],
        },
    },
    {
        "key": "impossible-travel",
        "minutes_ago": 96,
        "severity": "high",
        "title": "Sign-in from two countries 12 minutes apart",
        "description": (
            "j.ortiz signed in from 198.51.100.23 (Lisbon) twelve minutes after a "
            "sign-in from the office network. MFA was approved on the second "
            "sign-in."
        ),
        "anomaly_score": 0.88,
        "mitre": {"T1078.004": 0.81},
        "entities": {
            "usernames": ["j.ortiz"],
            "src_ips": ["198.51.100.23", "192.0.2.41"],
        },
    },
    {
        "key": "inbox-rule",
        "minutes_ago": 90,
        "severity": "high",
        "title": "New inbox rule forwards finance mail to an outside address",
        "description": (
            "A rule created on j.ortiz's mailbox moves mail containing "
            "'invoice' or 'payment' to RSS Feeds and forwards it to "
            "billing-desk@example.net."
        ),
        "anomaly_score": 0.9,
        "mitre": {"T1114.003": 0.92, "T1564.008": 0.73},
        "entities": {
            "usernames": ["j.ortiz"],
            "src_ips": ["198.51.100.23"],
            "domains": ["example.net"],
        },
    },
    {
        "key": "encoded-powershell",
        "minutes_ago": 74,
        "severity": "critical",
        "title": "Encoded PowerShell launched by Excel",
        "description": (
            "EXCEL.EXE started powershell.exe -enc on fin-lt-0142. The decoded "
            "command downloads a script from 203.0.113.80 and runs it in memory."
        ),
        "anomaly_score": 0.97,
        "mitre": {"T1059.001": 0.95, "T1027": 0.82, "T1105": 0.77},
        "entities": {
            "usernames": ["j.ortiz"],
            "hostnames": ["fin-lt-0142"],
            "dest_ips": ["203.0.113.80"],
            "processes": ["EXCEL.EXE", "powershell.exe"],
        },
    },
    {
        "key": "backup-admin-share",
        "minutes_ago": 62,
        "severity": "low",
        "title": "Admin share access from the backup server",
        "description": (
            "svc-backup on bkp-01 read C$ on 14 file servers during the nightly "
            "backup window, as it does every night."
        ),
        "anomaly_score": 0.32,
        "mitre": {"T1021.002": 0.41},
        "entities": {
            "usernames": ["svc-backup"],
            "hostnames": ["bkp-01"],
            "src_ips": ["192.0.2.10"],
        },
    },
    {
        "key": "vuln-scan",
        "minutes_ago": 48,
        "severity": "low",
        "title": "Port scan from the vulnerability scanner",
        "description": (
            "192.0.2.15 (scan-01) probed 1,024 ports across the server subnet. "
            "The scan matches the weekly scheduled job."
        ),
        "anomaly_score": 0.28,
        "mitre": {"T1046": 0.52},
        "entities": {"hostnames": ["scan-01"], "src_ips": ["192.0.2.15"]},
    },
    {
        "key": "failed-logins",
        "minutes_ago": 31,
        "severity": "medium",
        "title": "Burst of failed sign-ins on a service account",
        "description": (
            "svc-reporting failed to sign in 46 times in five minutes from "
            "app-03. The password was rotated this morning and the job still "
            "uses the old one."
        ),
        "anomaly_score": 0.55,
        "mitre": {"T1110.001": 0.58},
        "entities": {
            "usernames": ["svc-reporting"],
            "hostnames": ["app-03"],
            "src_ips": ["192.0.2.33"],
        },
    },
    {
        "key": "large-upload",
        "minutes_ago": 12,
        "severity": "high",
        "title": "15 MB upload to a newly registered domain",
        "description": (
            "fin-lt-0142 uploaded 15.2 MB over HTTPS to files.example.net, a "
            "domain first seen today, shortly after the PowerShell download."
        ),
        "anomaly_score": 0.84,
        "mitre": {"T1567.002": 0.79, "T1041": 0.61},
        "entities": {
            "hostnames": ["fin-lt-0142"],
            "dest_ips": ["203.0.113.80"],
            "domains": ["files.example.net"],
        },
    },
]

# A plant (data/site-examples/plant): a vendor's remote session reaches an
# operations workstation, which scans the controllers and writes setpoints
# over Modbus/TCP, beside the plant's routine traffic.
_PLANT_SAMPLES: List[Dict[str, Any]] = [
    {
        "key": "plant-vendor-vpn",
        "minutes_ago": 125,
        "severity": "medium",
        "title": "Vendor remote session on the jump host outside the support window",
        "description": (
            "The vendor account v.lund signed in to jump-01 over the VPN from "
            "203.0.113.45 at 02:10. The vendor's agreed support window is "
            "weekdays 08:00-17:00."
        ),
        "anomaly_score": 0.62,
        "mitre": {"T0822": 0.74, "T1133": 0.7},
        "entities": {
            "usernames": ["v.lund"],
            "hostnames": ["jump-01"],
            "src_ips": ["203.0.113.45"],
            "dest_ips": ["198.51.100.5"],
        },
    },
    {
        "key": "plant-rdp-ops",
        "minutes_ago": 108,
        "severity": "high",
        "title": "RDP from the jump host to an operations workstation",
        "description": (
            "v.lund opened an RDP session from jump-01 (198.51.100.5) to "
            "ops-ws-03 (198.51.100.24). Vendor sessions normally end on the "
            "historian replica."
        ),
        "anomaly_score": 0.81,
        "mitre": {"T0886": 0.78, "T1021.001": 0.8},
        "entities": {
            "usernames": ["v.lund"],
            "hostnames": ["jump-01", "ops-ws-03"],
            "src_ips": ["198.51.100.5"],
            "dest_ips": ["198.51.100.24"],
        },
    },
    {
        "key": "plant-modbus-scan",
        "minutes_ago": 84,
        "severity": "high",
        "title": "Modbus device identification sweep of the control network",
        "description": (
            "ops-ws-03 sent Modbus/TCP Read Device Identification (function 43) "
            "to every address in 198.51.100.64/27 on port 502. Only the HMI and "
            "the engineering workstation talk to the controllers."
        ),
        "anomaly_score": 0.86,
        "mitre": {"T0846": 0.84, "T0888": 0.71},
        "entities": {
            "hostnames": ["ops-ws-03"],
            "src_ips": ["198.51.100.24"],
            "dest_ips": ["198.51.100.70", "198.51.100.71"],
        },
    },
    {
        "key": "plant-modbus-write",
        "minutes_ago": 66,
        "severity": "critical",
        "title": "Modbus write to a controller from outside the control zone",
        "description": (
            "ops-ws-03 (198.51.100.24, operations zone) sent Modbus/TCP Write "
            "Multiple Registers (function 16) to plc-02 (198.51.100.71:502), "
            "changing holding registers 40010-40012, the filler's temperature "
            "setpoints. No maintenance window is open."
        ),
        "anomaly_score": 0.98,
        "mitre": {"T0855": 0.93, "T0836": 0.9},
        "entities": {
            "usernames": ["v.lund"],
            "hostnames": ["ops-ws-03", "plc-02"],
            "src_ips": ["198.51.100.24"],
            "dest_ips": ["198.51.100.71"],
        },
    },
    {
        "key": "plant-ews-download",
        "minutes_ago": 240,
        "severity": "low",
        "title": "Program download to a controller from the engineering workstation",
        "description": (
            "ews-01 (198.51.100.45) downloaded a new program to plc-01 "
            "(198.51.100.70) during maintenance window MW-2231, as planned by "
            "Controls Engineering."
        ),
        "anomaly_score": 0.35,
        "mitre": {"T0843": 0.48},
        "entities": {
            "hostnames": ["ews-01", "plc-01"],
            "src_ips": ["198.51.100.45"],
            "dest_ips": ["198.51.100.70"],
        },
    },
    {
        "key": "plant-hmi-poll",
        "minutes_ago": 52,
        "severity": "low",
        "title": "HMI polling rate to the controllers doubled",
        "description": (
            "hmi-01 (198.51.100.40) now reads holding registers (function 3) "
            "from plc-01 and plc-02 every 500 ms instead of every second, since "
            "yesterday's HMI project update."
        ),
        "anomaly_score": 0.3,
        "mitre": {"T0801": 0.33},
        "entities": {
            "hostnames": ["hmi-01", "plc-01", "plc-02"],
            "src_ips": ["198.51.100.40"],
            "dest_ips": ["198.51.100.70", "198.51.100.71"],
        },
    },
    {
        "key": "plant-historian-sync",
        "minutes_ago": 37,
        "severity": "low",
        "title": "Historian replication to the DMZ",
        "description": (
            "hist-01 (198.51.100.20) pushed 2.1 GB to hist-dmz-01 "
            "(198.51.100.8) over HTTPS, the nightly replication the office "
            "reports read from."
        ),
        "anomaly_score": 0.22,
        "mitre": {"T1041": 0.2},
        "entities": {
            "hostnames": ["hist-01", "hist-dmz-01"],
            "src_ips": ["198.51.100.20"],
            "dest_ips": ["198.51.100.8"],
        },
    },
    {
        "key": "plant-office-report",
        "minutes_ago": 18,
        "severity": "medium",
        "title": "Office laptop reached the operations zone",
        "description": (
            "corp-lt-07 (2001:db8:100::27) connected to hist-01 "
            "(198.51.100.20) on 443 through the plant firewall. Office reports "
            "are meant to read the DMZ replica, hist-dmz-01."
        ),
        "anomaly_score": 0.58,
        "mitre": {"T0886": 0.4},
        "entities": {
            "hostnames": ["corp-lt-07", "hist-01"],
            "src_ips": ["2001:db8:100::27"],
            "dest_ips": ["198.51.100.20"],
        },
    },
]

SampleKind = Literal["office", "plant"]
SAMPLE_KINDS: tuple = get_args(SampleKind)
_SETS: Dict[str, List[Dict[str, Any]]] = {"office": _SAMPLES, "plant": _PLANT_SAMPLES}


def sample_count(kind: str) -> int:
    return len(_SETS[kind])


def sample_finding_id(key: str) -> str:
    return f"sample-{key}"


def sample_ids(kind: str) -> List[str]:
    return [sample_finding_id(s["key"]) for s in _SETS[kind]]


def build_sample_alerts(
    kind: str = "office", now: Optional[datetime] = None
) -> List[Dict[str, Any]]:
    """Rows for ``DatabaseService.bulk_create_findings``, timed back from ``now``."""
    now = now or utcnow()
    rows = []
    for sample in _SETS[kind]:
        rows.append(
            {
                "finding_id": sample_finding_id(sample["key"]),
                "external_id": sample["key"],
                "data_source": SAMPLE_DATA_SOURCE,
                "timestamp": now - timedelta(minutes=sample["minutes_ago"]),
                "severity": sample["severity"],
                "title": sample["title"],
                "description": sample["description"],
                "anomaly_score": sample["anomaly_score"],
                "mitre_predictions": dict(sample["mitre"]),
                "entity_context": {k: list(v) for k, v in sample["entities"].items()},
            }
        )
    return rows
