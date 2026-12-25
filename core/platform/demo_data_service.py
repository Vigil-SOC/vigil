"""Demo data service for Vigil SOC demo mode."""

import logging
import random
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from core.storage.service import FindingLinkResult, FindingUnlinkResult

logger = logging.getLogger(__name__)

# The in-memory case list is one object shared by every request. Linking and
# unlinking take this lock so one call cannot replace a list another call just
# appended to.
_link_lock = threading.Lock()

MITRE_TECHNIQUES = {
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1071.001": "Web Protocols",
    "T1071.004": "DNS",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares",
    "T1078.001": "Default Accounts",
    "T1078.002": "Domain Accounts",
    "T1003.001": "LSASS Memory",
    "T1003.002": "Security Account Manager",
    "T1055.001": "DLL Injection",
    "T1055.012": "Process Hollowing",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1047": "WMI",
    "T1053.005": "Scheduled Task",
    "T1547.001": "Registry Run Keys",
    "T1574.001": "DLL Search Order Hijacking",
    "T1041": "Exfiltration Over C2 Channel",
    "T1567.002": "Exfiltration to Cloud Storage",
    "T1027": "Obfuscated Files",
    "T1070.004": "File Deletion",
}

DATA_SOURCES = ["flow", "edr", "siem", "dns", "proxy", "firewall", "email", "endpoint"]
CLUSTERS = [
    "c-beaconing-001",
    "c-lateral-movement-002",
    "c-exfiltration-003",
    "c-credential-theft-004",
    "c-ransomware-005",
    "c-phishing-006",
    "c-c2-communication-007",
    "c-persistence-008",
]
SEVERITIES = ["critical", "high", "medium", "low"]
SEVERITY_WEIGHTS = [0.1, 0.25, 0.4, 0.25]


def generate_ip() -> str:
    if random.random() < 0.6:
        return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
    return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def generate_hostname() -> str:
    prefixes = ["ws", "srv", "dc", "web", "db", "app", "dev", "prod"]
    return f"{random.choice(prefixes)}-{random.randint(1, 999):03d}"


def generate_username() -> str:
    names = ["john", "jane", "bob", "alice", "admin", "service", "backup"]
    return f"{random.choice(names)}{random.randint(1, 99)}"


def generate_mitre_predictions() -> Dict[str, float]:
    num_techniques = random.randint(1, 4)
    techniques = random.sample(list(MITRE_TECHNIQUES.keys()), num_techniques)
    return {tech: round(random.uniform(0.5, 0.99), 3) for tech in techniques}


def generate_entity_context() -> Dict[str, Any]:
    context = {}
    if random.random() < 0.8:
        context["src_ips"] = [generate_ip() for _ in range(random.randint(1, 3))]
    if random.random() < 0.6:
        context["dest_ips"] = [generate_ip() for _ in range(random.randint(1, 2))]
    if random.random() < 0.7:
        context["hostnames"] = [
            generate_hostname() for _ in range(random.randint(1, 2))
        ]
    if random.random() < 0.5:
        context["usernames"] = [generate_username()]
    if random.random() < 0.3:
        context["file_hashes"] = [uuid.uuid4().hex for _ in range(random.randint(1, 2))]
    return context


class DemoDataService:
    """Service that provides demo/sample data for demo mode."""

    _instance = None
    _findings: List[Dict] = []
    _cases: List[Dict] = []
    _initialized = False

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if not DemoDataService._initialized:
            self._generate_demo_data()
            DemoDataService._initialized = True

    def _generate_finding(self, days_back: int = 30) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc) - timedelta(
            days=random.randint(0, days_back),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59),
        )
        severity = random.choices(SEVERITIES, weights=SEVERITY_WEIGHTS)[0]
        mitre_preds = generate_mitre_predictions()

        techniques = list(mitre_preds.keys())
        if techniques:
            primary = techniques[0]
            desc = f"Detected {MITRE_TECHNIQUES.get(primary, 'Unknown')} ({primary}) activity"
        else:
            desc = "Anomalous activity detected"

        return {
            "finding_id": f"f-{timestamp.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}",
            "timestamp": timestamp.isoformat(),
            "data_source": random.choice(DATA_SOURCES),
            "anomaly_score": round(random.uniform(0.3, 0.99), 3),
            "severity": severity,
            "mitre_predictions": mitre_preds,
            "entity_context": generate_entity_context(),
            "cluster_id": random.choice(CLUSTERS) if random.random() < 0.7 else None,
            "description": desc,
            "demo": True,
        }

    def _generate_case(self, findings: List[Dict]) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        num_findings = min(random.randint(2, 5), len(findings))
        selected = random.sample(findings, num_findings)
        finding_ids = [f["finding_id"] for f in selected]

        severities = [f["severity"] for f in selected]
        if "critical" in severities:
            priority = "critical"
        elif "high" in severities:
            priority = "high"
        else:
            priority = "medium"

        clusters = [f.get("cluster_id") for f in selected if f.get("cluster_id")]
        title_cluster = clusters[0] if clusters else "suspicious-activity"

        return {
            "case_id": f"case-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}",
            "title": f"Investigation: {title_cluster.replace('c-', '').replace('-', ' ').title()}",
            "description": f"Demo case with {num_findings} correlated findings",
            "finding_ids": finding_ids,
            "status": random.choice(["open", "investigating", "closed"]),
            "priority": priority,
            "assignee": (
                generate_username() + "@company.com" if random.random() < 0.5 else ""
            ),
            "tags": [
                "demo",
                random.choice(
                    ["malware", "lateral-movement", "exfiltration", "phishing"]
                ),
            ],
            "notes": [],
            "timeline": [
                {"timestamp": now.isoformat(), "event": "Case created (demo mode)"}
            ],
            "activities": [],
            "resolution_steps": [],
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
            "demo": True,
        }

    def _generate_demo_data(self, num_findings: int = 25, num_cases: int = 5):
        """Generate demo findings and cases."""
        logger.info(f"Generating demo data: {num_findings} findings, {num_cases} cases")
        random.seed(42)  # Consistent demo data
        DemoDataService._findings = [
            self._generate_finding() for _ in range(num_findings)
        ]
        DemoDataService._cases = [
            self._generate_case(DemoDataService._findings) for _ in range(num_cases)
        ]
        DemoDataService._cases += self._case_in_question(DemoDataService._findings)
        logger.info("Demo data generated successfully")

    def _case_in_question(self, findings: List[Dict]) -> List[Dict]:
        """A closed case whose agent's false alarm is in question from a linked
        open case (#7172), answered on the case page like a database one."""
        now = datetime.now(timezone.utc)
        raiser, closed = self._generate_case(findings), self._generate_case(findings)
        raiser.update(
            title="Investigation: Credential Theft On Finance Hosts",
            status="investigating",
            description="Demo case whose run found the earlier close was wrong",
        )
        at = (now - timedelta(hours=2)).isoformat()
        closed.update(
            title="Investigation: Unusual Logon From Finance Host",
            status="closed",
            closed_at=(now - timedelta(days=3)).isoformat(),
            description="Demo case closed by an agent as a false alarm",
            # The closure view the case page reads, with its challenge (#7170).
            closure={
                "closure_category": "false_positive",
                "outcome": "false_alarm",
                "false_positive_cause": None,
                "closed_by": "Triage agent",
                "closed_by_kind": "agent",
                "closed_at": (now - timedelta(days=3)).isoformat(),
                "verdict": "A scheduled backup job logging on from a known host.",
                "verdict_by": "Triage agent",
                "verdict_state": "given",
                "person_conclusion": False,
                "challenge": {
                    "conclusion": "attack_confirmed",
                    "raised_at": at,
                    "stood_category": "false_alarm",
                    "evidence": [
                        {
                            "text": "The same account logged on from this host "
                            f"during the credential theft on {raiser['case_id']}, "
                            "outside the backup window.",
                            "finding_ids": raiser["finding_ids"][:1],
                            "run_id": None,
                            "at": at,
                        }
                    ],
                    "finding_ids": raiser["finding_ids"][:1],
                    "runs": [],
                    "answered": None,
                    "from_case": raiser["case_id"],
                    "from_case_hidden": False,
                    "ended": None,
                },
            },
        )
        return [raiser, closed]

    def answer_challenge(
        self,
        case_id: str,
        *,
        raised_at: str,
        answer: str,
        reason: str,
        by: str,
        category: Optional[str] = None,
        close: bool = True,
    ) -> Optional[Dict]:
        """A person's Keep or Change to a demo case's challenge, kept in memory
        (#7172). Returns the answer, or None when the case carries no open
        challenge with that ``raised_at``."""
        from core.cases.closure import api_category, exact_outcome

        case = self.get_case(case_id)
        closure = (case or {}).get("closure") or {}
        challenge = closure.get("challenge")
        if (
            not challenge
            or challenge.get("answered")
            or challenge.get("raised_at") != raised_at
        ):
            return None
        stood = closure.get("outcome") or closure.get("closure_category")
        if answer == "change" and category in (stood, closure.get("closure_category")):
            return None
        answered = {
            "answer": answer,
            "at": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
            "by": by,
            "replaced": stood if answer == "change" else None,
            "category": category if answer == "change" else None,
        }
        updated = {**closure, "challenge": {**challenge, "answered": answered}}
        if answer == "change" and category:
            updated.update(
                closure_category=api_category(category),
                outcome=exact_outcome(category),
                closed_by=by,
                closed_by_kind="analyst",
                verdict=reason,
                verdict_by=by,
                person_conclusion=True,
            )
        self.update_case(
            case_id,
            closure=updated,
            status="closed" if answer == "keep" or close else "open",
        )
        return answered

    def get_findings(self, limit: int = 10000, offset: int = 0) -> List[Dict]:
        return DemoDataService._findings[offset : offset + limit]

    def get_finding(self, finding_id: str) -> Optional[Dict]:
        for f in DemoDataService._findings:
            if f.get("finding_id") == finding_id:
                return f
        return None

    def get_cases(self, limit: int = 10000) -> List[Dict]:
        return DemoDataService._cases[:limit]

    def get_case(self, case_id: str) -> Optional[Dict]:
        for c in DemoDataService._cases:
            if c.get("case_id") == case_id:
                return c
        return None

    def create_finding(self, finding_data: Dict) -> Optional[Dict]:
        finding_data["demo"] = True
        DemoDataService._findings.append(finding_data)
        return finding_data

    def create_case(
        self,
        title: str,
        finding_ids: List[str],
        priority: str = "medium",
        description: str = "",
        status: str = "open",
        case_id: Optional[str] = None,
    ) -> Optional[Dict]:
        now = datetime.now(timezone.utc)
        case = {
            "case_id": case_id
            or f"case-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}",
            "title": title,
            "description": description,
            "finding_ids": finding_ids,
            "status": status,
            "priority": priority,
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
            "tags": ["demo"],
            "demo": True,
            "notes": [],
            "timeline": [{"timestamp": now.isoformat(), "event": "Case created"}],
            "activities": [],
            "resolution_steps": [],
        }
        DemoDataService._cases.append(case)
        return case

    def update_finding(self, finding_id: str, **updates) -> bool:
        for f in DemoDataService._findings:
            if f.get("finding_id") == finding_id:
                f.update(updates)
                return True
        return False

    def write_ai_enrichment(
        self, finding_id: str, ai_enrichment: Dict[str, Any], *, daemon: bool, **updates
    ) -> bool:
        from core.storage.service import keep_first_verdict, merge_ai_enrichment

        for f in DemoDataService._findings:
            if f.get("finding_id") == finding_id:
                if "first_verdict_at" in updates:
                    f["first_verdict_at"] = keep_first_verdict(
                        f.get("first_verdict_at"), updates.pop("first_verdict_at")
                    )
                f.update(updates)
                f["ai_enrichment"] = merge_ai_enrichment(
                    f.get("ai_enrichment"), ai_enrichment, daemon=daemon
                )
                return True
        return False

    def update_case(self, case_id: str, **updates) -> bool:
        for c in DemoDataService._cases:
            if c.get("case_id") == case_id:
                now = datetime.now(timezone.utc).isoformat()
                # When a close happened, for the seal's refusal and mark (#6967).
                if updates.get("status") == "closed" != c.get("status"):
                    c["closed_at"] = now
                c.update(updates)
                c["updated_at"] = now
                return True
        return False

    def _touch(self, case: Dict) -> None:
        case["updated_at"] = datetime.now(timezone.utc).isoformat()

    def add_finding_to_case(self, case_id: str, finding_id: str):
        """Link one finding. An id already on the case is left as it is.

        An id that names no demo finding is not written, same as a database
        link of an unknown id.
        """
        with _link_lock:
            for case in DemoDataService._cases:
                if case.get("case_id") != case_id:
                    continue
                ids = case.setdefault("finding_ids", [])
                if finding_id in ids:
                    return FindingLinkResult(ok=True, attached=False)
                if self.get_finding(finding_id) is None:
                    return FindingLinkResult(ok=False, finding_missing=True)
                ids.append(finding_id)
                self._touch(case)
                return FindingLinkResult(ok=True, attached=True)
            return FindingLinkResult(ok=False, case_missing=True)

    def add_findings_to_case(self, case_id: str, finding_ids: List[str]):
        """Link many findings. None when the case is missing.

        Ids that name no demo finding are reported in ``added`` and not stored.
        """
        with _link_lock:
            for case in DemoDataService._cases:
                if case.get("case_id") != case_id:
                    continue
                ids = case.setdefault("finding_ids", [])
                seen = set(ids)
                added: List[str] = []
                failed: List[str] = []
                stored = False
                for fid in finding_ids:
                    if fid in seen:
                        failed.append(fid)
                        continue
                    seen.add(fid)
                    added.append(fid)
                    if self.get_finding(fid) is not None:
                        ids.append(fid)
                        stored = True
                if stored:
                    self._touch(case)
                return {"added": added, "failed": failed}
            return None

    def remove_finding_from_case(self, case_id: str, finding_id: str):
        """Unlink one finding. Detached only when it was on the case."""
        with _link_lock:
            for case in DemoDataService._cases:
                if case.get("case_id") != case_id:
                    continue
                ids = case.setdefault("finding_ids", [])
                if finding_id not in ids:
                    return FindingUnlinkResult(ok=True, detached=False)
                ids.remove(finding_id)
                self._touch(case)
                return FindingUnlinkResult(ok=True, detached=True)
            return FindingUnlinkResult(ok=False, case_missing=True)

    def delete_case(self, case_id: str) -> bool:
        for i, c in enumerate(DemoDataService._cases):
            if c.get("case_id") == case_id:
                DemoDataService._cases.pop(i)
                return True
        return False

    def reset(self):
        """Regenerate demo data."""
        DemoDataService._initialized = False
        self._generate_demo_data()
        DemoDataService._initialized = True


def get_demo_data_service() -> DemoDataService:
    """The process-wide demo set; generated on first call."""
    return DemoDataService()
