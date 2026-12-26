"""The nightly leak check (#6995, epic #6988 decision 10): a hidden-identity person
walks every route and sees no seeded real value; every route not open to them refuses.

    python3 scripts/leak_check.py --table SRC/clients/web/src/services/generated/permissions.generated.ts \\
        -- docker exec -i deeptempo-backend
    python3 scripts/leak_check.py --table ... -- kubectl -n NS exec -i deploy/RELEASE-vigil-backend --

Everything after ``--`` runs a command in the backend's container. This file is piped
to its Python there (``--inside``), so the check seeds through the backend's own code,
reads its own wording (HIDDEN_ROUTE, SEARCH_HIDDEN), and calls the API on the
container's loopback: the same on Compose, on a cut network and on Helm. For a
throwaway stack only: it writes users, findings, cases, a site and demo mode off.

1. Seed real values in every v1 shape (fields, prose, raw event, ``ip_<addr>`` keys,
   IPv6, defanged, upper case, ``DOMAIN\\user``, URL-encoded, an Entra fact, a site
   ``cidr:`` zone) across an open case, a restricted case and no case; the open
   case's comment, task, evidence and indicator name them in prose. Never the hidden
   person's own name or address: their account routes show those by design.
2. A role holding Analyst's permissions minus ``entities.clear``; one person in it,
   signed in with a session and with their API token. Each walks:
   - covered: every ``get`` in HIDDEN_IDENTITY_ROUTES (the generated table read from
     the source tree the stack was built from), path IDs filled from the seed. Red on a
     seeded value in any form, a raw event not marked hidden, a 5xx, or a walk that
     never saw a seeded finding (it would prove nothing). A route whose reply holds a
     pseudonym hides: it must refuse ``?search=`` with SEARCH_HIDDEN.
   - uncovered: one method of every path in the running backend's OpenAPI spec not in
     that table. Red unless 403 with ``detail`` == HIDDEN_ROUTE.
3. An agent: a person-origin run token for the same person on ``/internal/tools/invoke``
   ``list_findings`` must get a seeded real value back.
4. Second pass (#7117): Hide external IPs too is turned on through the backend's own
   code, and the covered routes are walked again for both. The external seed (EXTERNAL,
   in no declared zone, readable in pass 1) and the zone-covered 203.0.113.50 must be
   gone, every address a ``internal · IP-`` or ``external · IP-`` pseudonym with no zone
   or role word, and at least one of each seen: a pass that shows nothing is red. The
   setting is put back as it was. An image that predates the setting (the nightly Compose
   leg runs the latest beta's backend) has no pass 2: that is a ``::warning::`` and the
   run says so on its last line, never a silent pass.
5. A display role (#7119): a view-only role marked as a wall display, one person in it,
   with the install setting still off. Their covered walk, and a saved view whose filter
   holds seeded addresses, must show the same as pass 2: every address, internal and
   external, a pseudonym. An image that predates display roles skips it, with a warning.
6. What they write (#7124): pseudonyms they read, written back in a comment, a title
   and a description, over REST and the plugin's tools, are stored as the case's own
   values, read back as the same pseudonyms, and a save left unchanged changes nothing.
   A token naming nothing on the case, a restricted case's host included, is stored
   as typed and labelled; an alert titled with one is stored as is.
7. What they pivot on (#7127): a pseudonym of one user and one address, asked of the
   open case and of its alert, lists the other case and alerts holding them and never
   the restricted case, and no reply shows a seeded value. A pseudonym from another
   record, a made-up one and a holder's all answer the same empty list; a restricted
   case they can't read answers 404.
9. More by field (#7131): an EDR device ID (a CrowdStrike-shaped finding), a flat import's
   raw row (a phishing subject and an internal hostname), the path and query of internal
   URLs in prose, and a stored chat whose tool result holds a city, coordinates and a
   machine ID the assistant repeats. All gone, an external URL intact, and a
   ``DEVICE-`` pseudonym and a hidden path seen: a walk that saw none is red.
8. A run on the open case (#7129): its ledger holds a tool result naming values no
   alert or case does. They read the run's routes (the covered walk, and its call read
   below) as pseudonyms; a directive naming a pseudonym is queued with the real
   value, one naming nothing on the run is refused, and a holder's runs unchanged.
8. More value types (#7130): a profile path (C:\\Users\\<name>\\, /home/<name>/), an
   account SID, a MAC address in any spelling, a phone number in a phone-named field,
   an AWS ARN's account and IAM names, an Azure subscription ID, each written in a
   title, a description, a JSON key and the raw event, in a case variant and URL-encoded.
   The same walk must see SID-, MAC-, PHONE-, ACCT- and SUB- pseudonyms, and a role name
   in an ARN and a well-known SID (S-1-5-18) left readable.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, unquote

# ---- Host side ---------------------------------------------------------------


def table_routes(path: Path) -> list:
    text = path.read_text()
    block = re.search(r"HIDDEN_IDENTITY_ROUTES[^\[]*\[(.*?)\]\)", text, re.S)
    if not block:
        sys.exit(f"::error::no HIDDEN_IDENTITY_ROUTES in {path}")
    return re.findall(r'"([^"]+)"', block.group(1))


def host(argv: list) -> int:
    if "--" not in argv:
        sys.exit(__doc__)
    split = argv.index("--")
    p = argparse.ArgumentParser()
    p.add_argument("--table", required=True, type=Path)
    args = p.parse_args(argv[:split])
    routes = table_routes(args.table)
    cmd = argv[split + 1 :] + ["python", "-", "--inside", json.dumps(routes)]
    source = Path(__file__).read_bytes()
    return subprocess.run(cmd, input=source).returncode


# ---- Inside the backend's container ------------------------------------------

API = "http://127.0.0.1:6987"
PLACEHOLDER = "leak-check"
METHODS = ("get", "post", "put", "patch", "delete")
# Pseudonyms the reply edge writes (core/auth/hidden_identities.py).
PSEUDONYM = re.compile(
    r"\b(?:USER|HOST|IP|EMAIL|DEVICE|SID|MAC|PHONE|ACCT|SUB)-[A-Z2-7]{8}\b"
)
# The kinds #7130 adds; each must be seen in a reply, or its seed proved nothing.
NEW_PREFIXES = ("SID", "MAC", "PHONE", "ACCT", "SUB")
NEW_PSEUDONYM = re.compile(r"\b(SID|MAC|PHONE|ACCT|SUB)-[A-Z2-7]{8}\b")
DEFANGED = (
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[at]", "@"),
    ("(at)", "@"),
    ("[@]", "@"),
    ("[:]", ":"),
)

DEVICE = "f0a1b2c3d4e5f60718293a4b5c6d7e8f"  # CrowdStrike's entity_context.device_id
MACHINE = "mdeaaaa1111bbbb2222cccc3333dddd4444eeee"  # Defender's machine_id, in a chat
CITY = "reykjavik"
# An external URL: readable by every hidden person, unchanged.
EXTERNAL_URL = "https://docs.example.org/guide/public-page?ref=ok"

# Every real value seeded: what a hidden person must never read, in any spelling.
REAL = {
    "users": [
        "jsmith",
        "corp\\jsmith",
        "svc_backup",
        "adm-kowalski",
        "rawuser_zed",
        "restricted_ruth",
        "ioc_only_user",  # an IOC recorded on the case, in no alert (#7120)
        "ledger_only_user",  # in a run's tool result alone (#7129)
        # Only in a profile path or an ARN: the new patterns must find them (#7130).
        "pathuser_nadia",
        "pathuser_olek",
        "iamuser_pat",
        "samlsession_bob",
    ],
    "hosts": [
        "wks-0042",
        "fileserver01.corp.example",
        "rawonly-host-77",
        "rhost-secret-01",
        "ioc-only-host-55",
        "ledger-only-host-88",  # in a run's tool result alone (#7129)
        "intranet-wiki-03",  # the host of an internal URL (#7131)
        "mailgw-int-12.corp.example",  # only in a flat import's raw row (#7131)
    ],
    "ips": [
        "10.20.3.4",
        "192.168.77.12",
        "fd12:3456::42",
        "100.64.5.6",
        "203.0.113.50",
        "10.99.88.77",
        "10.66.0.9",
        "10.20.3.9",  # the host of an internal URL (#7131)
    ],
    "emails": [
        "j.doe@corp.example",
        "svc_backup@corp.example",
        "jordan.smithers@corp.example",
    ],
    "sids": ["s-1-5-21-1004336348-1177238915-682003330-1105"],
    # One MAC in its three spellings.
    "macs": ["00:1a:2b:3c:4d:5e", "00-1a-2b-3c-4d-5e", "001a.2b3c.4d5e"],
    "phones": ["+14155550123"],  # hidden as the value of a phone-named field
    "accounts": ["123456789012"],  # an AWS account ID
    "subscriptions": ["5f3a9c1e-7b24-4d68-9e0a-2c1b8d4f6a73"],  # an Azure one
    "entra": ["jordan smithers", "priya ramanathan", "principal payroll architect"],
    # #7131: an EDR device ID, a city and its coordinates, a raw row's phishing
    # subject, and what follows the host of an internal URL.
    "devices": [DEVICE, MACHINE],
    "places": [CITY, "64.1466", "-21.9426"],
    "raw row": ["urgent: verify your payroll login"],
    "url paths": ["salaries-q3", "topsecret-q", "keys-rotation"],
}
SEEDED = [v for vs in REAL.values() for v in vs]
# Left readable on purpose: a role name in an ARN, a well-known SID (#7130).
KEPT = ("role/keepvisiblerole", "s-1-5-18")
# Public, in no declared zone: readable until the setting hides it, so not in SEEDED.
# Not a documentation range (198.51.100.0/24): Python counts those as private.
EXTERNAL = "8.8.4.4"
# An address pseudonym; ``internal · IP-…`` or ``external · IP-…`` once all IPs are hidden.
IP_PSEUDONYM = re.compile(r"\bIP-[A-Z2-7]{8}\b")
SEARCH_FOR = "jsmith"
EXPORT_PATH = "/iocs/export"
EXPORTS = ("json", "csv", "stix")


def has_setting() -> bool:
    """Whether this backend's image has Hide external IPs too (it may predate it)."""
    try:
        from core.auth import hidden_settings  # noqa: F401
    except ImportError:
        return False
    return True


def has_display() -> bool:
    """Whether this backend's image has display roles (it may predate them)."""
    from core.storage.models import Role

    return hasattr(Role, "is_display")


def set_hide_external(on: bool) -> None:
    """Turn Hide external IPs too on or off through the backend's own code."""
    from core.auth import hidden_settings
    from core.storage.config_service import get_config_service

    ok = get_config_service("leak-check").set_system_config(
        hidden_settings.KEY, {"hide_external_ips": on}, "leak check", config_type="auth"
    )
    if not ok or hidden_settings.hide_external_ips() != on:
        sys.exit(f"::error::could not set hide_external_ips to {on}")


def seed(tag: str) -> dict:
    """Write the seed through the backend's own code; return what the walk needs."""
    from datetime import timedelta

    from core.auth import mcp_credential_service, tool_principal
    from core.auth.auth_service import AuthService
    from core.auth.permissions import CATALOG, ENTITIES_CLEAR, builtin_reader
    from core.cases import case_records_service
    from core.cases.case_collaboration_service import CaseCollaborationService
    from core.cases.case_evidence_service import CaseEvidenceService
    from core.cases.case_ioc_service import CaseIOCService
    from core.config import DEMO_MODE_KEY
    from core.memory.entity_keys import entity_key
    from core.secrets import get_secret
    from core.site import SITE_APPLIED_KEY, applied_site, parse_site
    from core.storage.config_service import get_config_service
    from core.storage.connection import get_db_manager
    from core.storage.models import EntityFact, Role, SavedView
    from core.storage.service import DatabaseService
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow
    from sqlalchemy import text

    db = get_db_manager()
    if db._engine is None:
        db.initialize()
    config = get_config_service("leak-check")
    # The seed must be what the API serves, not generated samples.
    config.set_system_config(DEMO_MODE_KEY, {"enabled": False}, "leak check")
    # The plugin's tools are walked too (#7124): /mcp answers only when it is on.
    from core.integrations.mcp import surface

    surface.set_enabled(True, "leak check")
    original = False
    if has_setting():
        from core.auth import hidden_settings

        original = hidden_settings.hide_external_ips()
        set_hide_external(False)  # pass 1 reads external addresses

    # A site: a zone over a public range (internal only by the zone), roles.
    files = [
        (
            "leak-check.md",
            (
                "---\n"
                "zones:\n"
                "  - {name: servers, selectors: ['cidr:10.20.0.0/16']}\n"
                "  - {name: partner-edge, selectors: ['cidr:203.0.113.0/24']}\n"
                "roles:\n"
                "  - {name: LaptopComputer, selectors: ['host:wks-0042']}\n"
                "  - {name: PrivilegedUserAccount, selectors: ['user:adm-kowalski']}\n"
                "---\n"
            ),
        )
    ]
    ok = config.set_system_config(
        SITE_APPLIED_KEY,
        {
            "directory": None,
            "revision": f"leak-check-{tag}",
            "hash": tag,
            "state": "ok",
            "reason": "leak check",
            "applied_at": utcnow().isoformat(),
            "items": parse_site(files),
            "files": [{"file": n, "text": t} for n, t in files],
            "rejected": None,
        },
        "leak check",
        config_type="intent",
    )
    if not ok or not applied_site(fresh=True).get("revision"):
        sys.exit("::error::the site was not applied")

    password = f"Aa1!{tag}{tag}"
    with unit_of_work() as session:
        perms = {
            k: v
            for k, v in CATALOG["builtins"]["role-analyst"].items()
            if k != ENTITIES_CLEAR
        }
        role = Role(
            role_id=f"role-custom-leak-{tag}",
            name=f"Leak check {tag}",
            description="Analyst without entities.clear",
            permissions=perms,
            is_system_role=False,
        )
        session.add(role)
        session.flush()
        person = AuthService.create_user(
            f"leakcheck-{tag}",
            f"leakcheck-{tag}@example.com",
            password,
            "Leak Check",
            role.role_id,
            session=session,
        )
        owner = AuthService.create_user(
            f"leakowner-{tag}",
            f"leakowner-{tag}@example.com",
            password,
            "Leak Owner",
            "role-analyst",
            session=session,
        )
        if person is None or owner is None:
            sys.exit("::error::could not create the seed's accounts")
        ids = (
            person.user_id,
            person.username,
            person.principal_id,
            owner.principal_id,
            owner.username,
        )
    user_id, username, principal, owner_principal, owner_name = ids
    display = None
    if has_display():
        # View-only: read permissions, no entities.clear. Marked a wall display.
        with unit_of_work() as session:
            role = Role(
                role_id=f"role-custom-leakwall-{tag}",
                name=f"Leak check wall {tag}",
                description="Read-only wall display",
                permissions={
                    k: True
                    for k in CATALOG["builtins"]["role-analyst"]
                    if k.endswith(".read")
                },
                is_system_role=False,
                is_display=True,
            )
            session.add(role)
            session.flush()
            wall = AuthService.create_user(
                f"leakwall-{tag}",
                f"leakwall-{tag}@example.com",
                password,
                "Leak Wall",
                role.role_id,
                session=session,
            )
            if wall is None:
                sys.exit("::error::could not create the display account")
            now = utcnow()
            # A saved filter holding addresses, internal and external.
            session.add(
                SavedView(
                    view_id=f"view-leak-{tag}",
                    screen="cases",
                    name="Leak check view",
                    query=f"severity=high&ip=10.20.3.4&ip={EXTERNAL}&ip=203.0.113.50",
                    principal_id=wall.principal_id,
                    created_at=now,
                    updated_at=now,
                )
            )
            display = wall.username

    raw_event = {
        "version": 1,
        "telemetry_kind": "generic_log",
        "schema_id": "generic",
        "records": [
            {
                "user": "rawuser_zed",
                "host": "rawonly-host-77",
                "src_ip": "10.99.88.77",
                "CORP\\jsmith": "logon",
                "mac": "00-1A-2B-3C-4D-5E",
                "path": "C:\\Users\\pathuser_nadia\\Desktop",
            }
        ],
        "raw": "rawuser_zed@rawonly-host-77 from 10.99.88.77 /home/pathuser_olek/x",
    }
    entra = {
        "entity": "user:corp\\jsmith",
        "source": "Entra",
        "fields": {
            "display name": "Jordan Smithers",
            "title": "Principal Payroll Architect",
            "manager": "Priya Ramanathan",
            "user principal name": "jordan.smithers@corp.example",
            "directory roles": ["Global Administrator"],
        },
    }
    findings = {
        "open": dict(
            title=(
                "Logon by CORP\\jsmith from 10[.]20[.]3[.]4 to WKS-0042; "
                "C:\\Users\\pathuser_nadia\\Desktop\\invoice.exe, "
                "+14155550123 called"
            ),
            description=(
                "ADM-KOWALSKI and Jordan Smithers (Principal Payroll Architect, reports "
                "to Priya Ramanathan) used fileserver01.corp.example; mail went to "
                "svc_backup[at]corp[.]example and j.doe@corp.example. IPv6 FD12:3456::42 "
                "and fd12[:]3456[:][:]42. Seen in http://portal/q?u=CORP%5Cjsmith&m="
                "j.doe%40corp.example&ip=10%2E20%2E3%2E4&h=fileserver01%2Ecorp%2Eexample. "
                # Profile paths (either slash, a case variant, URL-encoded), a
                # command line with known values, SIDs, MACs, an ARN, an Azure ID.
                "Dropped c:\\USERS\\PathUser_Nadia\\AppData\\x.dll and "
                "/home/pathuser_olek/.ssh/id_rsa (C%3A%5CUsers%5Cpathuser_nadia%5Cx); "
                "profiles C:\\Users\\Public\\x and /Users/Shared/y are built in. "
                "net use \\\\fileserver01.corp.example\\c$ /user:CORP\\jsmith. "
                "SID S-1-5-21-1004336348-1177238915-682003330-1105 "
                "(%53-1-5-21-1004336348-1177238915-682003330-1105), "
                "well-known S-1-5-18. MAC 00:1A:2B:3C:4D:5E, 00-1a-2b-3c-4d-5e, "
                "001a.2b3c.4d5e. Called from +14155550123. "
                "arn:aws:iam::123456789012:user/eng/iamuser_pat acted via "
                "arn:aws:sts::123456789012:assumed-role/KeepVisibleRole/samlsession_bob "
                "(arn%3Aaws%3Aiam%3A%3A123456789012%3Auser%2Fiamuser_pat); "
                "/subscriptions/5F3A9C1E-7B24-4D68-9E0A-2C1B8D4F6A73/resourceGroups/rg. "
                "Wiki http://intranet-wiki-03/hr/salaries-q3?q=topsecret-q and "
                "hxxp://10[.]20[.]3[.]9/admin/keys-rotation#top; vendor notes at "
                f"{EXTERNAL_URL}."
            ),
            entity_context={
                "usernames": ["jsmith", "CORP\\jsmith", "adm-kowalski"],
                "user": "svc_backup",
                "hostnames": [
                    "WKS-0042",
                    "fileserver01.corp.example",
                    "intranet-wiki-03",
                ],
                "src_ips": ["10.20.3.4"],
                "dest_ips": ["fd12:3456::42"],
                "emails": ["j.doe@corp.example", "svc_backup@corp.example"],
                "enrichment": {
                    "ip_10.20.3.4": {"asn": "private"},
                    "sid_S-1-5-21-1004336348-1177238915-682003330-1105": {"n": 1},
                    "mac_00:1a:2b:3c:4d:5e": {"vendor": "example"},
                    "arn_arn:aws:iam::123456789012:user/iamuser_pat": {"n": 1},
                    "owner": {"mobile phone": "+14155550123"},
                    "process": {
                        "command_line": "net use \\\\fileserver01.corp.example\\c$ "
                        "/user:CORP\\jsmith"
                    },
                    "ip_fd12:3456::42": {"asn": "private"},
                    "ip_FD12:3456::42": {"note": "upper case key"},
                },
                "identity": {"facts": [entra]},
                "source_evidence": raw_event,
            },
        ),
        # A CrowdStrike-shaped finding (adapter: entity_context.device_id) (#7131).
        "edr": dict(
            title="Detection on WKS-0042",
            description="Falcon detection; the sensor is the same device as before.",
            entity_context={
                "device_id": DEVICE,
                "hostnames": ["WKS-0042"],
                "source_evidence": raw_event,
            },
        ),
        # A flat import stores its whole row under raw_features (#7131).
        "flat": dict(
            title="Imported row 14",
            description="From a CSV import.",
            entity_context={
                "raw_features": {
                    "subject": "Urgent: verify your payroll login",
                    "relay": "mailgw-int-12.corp.example",
                },
            },
        ),
        "restricted": dict(
            title="restricted_ruth on rhost-secret-01 (10.66.0.9)",
            description="Only the case's readers know restricted_ruth.",
            entity_context={
                "usernames": ["restricted_ruth", "CORP\\jsmith"],
                "hostnames": ["rhost-secret-01"],
                "src_ips": ["10.66.0.9"],
                "source_evidence": raw_event,
            },
        ),
        # The same user and address on a second case (#7127).
        "second": dict(
            title="Second logon by CORP\\jsmith from 10.20.3.4",
            description="Same account again.",
            entity_context={
                "usernames": ["CORP\\jsmith"],
                "src_ips": ["10.20.3.4"],
                "source_evidence": raw_event,
            },
        ),
        "loose": dict(
            title=f"Beacon from 192.168.77.12 to 203.0.113.50 via {EXTERNAL}",
            description="Shared space 100.64.5.6; FD12:3456::42; CORP\\JSMITH.",
            entity_context={
                "source_ips": ["192.168.77.12", "100.64.5.6"],
                "ips": ["203.0.113.50", "FD12:3456::42", EXTERNAL],
                "users": ["CORP\\jsmith"],
                "source_evidence": raw_event,
            },
        ),
    }
    data, now = DatabaseService(), utcnow()
    ids = {}
    for name, f in findings.items():
        fid = f"f-leak-{tag}-{name}"
        made = data.create_finding(
            fid, {}, 0.9, now, "leak-check", severity="high", **f
        )
        if made is None:
            sys.exit(f"::error::could not create finding {fid}")
        ids[name] = fid
    cases = {
        "open": f"case-leak-{tag}-open",
        "restricted": f"case-leak-{tag}-restricted",
        "second": f"case-leak-{tag}-second",
    }
    data.create_case(
        cases["open"], "Leak check: open", [ids["open"], ids["edr"], ids["flat"]]
    )
    data.create_case(cases["second"], "Leak check: second", [ids["second"]])
    data.create_case(
        cases["restricted"],
        "Leak check: restricted",
        [ids["restricted"]],
        readers=[owner_principal],
    )
    # What people write on a case names values in prose, with no field beside
    # them (#6997): a comment, a task, evidence, an indicator's context.
    prose = (
        "jsmith on WKS-0042 (10.20.3.4) mailed j.doe@corp.example from "
        "fileserver01.corp.example"
    )
    with builtin_reader():
        CaseCollaborationService().add_comment(cases["open"], owner_name, prose)
        CaseEvidenceService().add_evidence(
            cases["open"], "log", "Logon by jsmith", owner_name, description=prose
        )
        CaseIOCService().add_ioc(cases["open"], "ip", "10.20.3.4", context=prose)
        # Recorded straight on the case: no linked alert makes these known (#7120).
        CaseIOCService().add_ioc(cases["open"], "user", "ioc_only_user")
        CaseIOCService().add_ioc(cases["open"], "host", "ioc-only-host-55")
        with unit_of_work() as session:
            case_records_service.add_task(
                session,
                cases["open"],
                title="Interview svc_backup's owner",
                description=prose,
                assignee=None,
                priority="medium",
                due_date=None,
                checklist_items=None,
                signed_in=owner_name,
            )
    with unit_of_work() as session:  # the Entra fact as a run on the case stores it
        session.add(
            EntityFact(
                entity_key=entity_key("user", "CORP\\jsmith"),
                source="entra",
                case_id=cases["open"],
                facts=entra["fields"],
                fetched_at=now,
                expires_at=now + timedelta(days=1),
            )
        )

    # A triage row for the open alert, and an approval on the open case: both
    # name a seeded host in a title with no field beside it (#7128).
    from core.response.approval_service import ActionType, ApprovalService
    from core.storage.intake_queue import insert_intake_trigger

    if insert_intake_trigger(kind="detection", finding_id=ids["open"]) is None:
        sys.exit("::error::could not queue the triage row")
    approval = ApprovalService().create_action(
        ActionType.ISOLATE_HOST,
        "Isolate WKS-0042",
        "WKS-0042 logged on as CORP\\jsmith and reached 10.20.3.4",
        "wks-0042",
        "jsmith's host beaconed to fileserver01.corp.example",
        [ids["open"]],
        parameters={"case_id": cases["open"], "note": "adm-kowalski asked"},
    )

    # A run on the open case, started by the person. Its ledger holds one tool result
    # naming two values that no alert or case does (#7129).
    run_id = str(uuid.uuid4())
    geo = {
        "city": CITY.title(),
        "lat": 64.1466,
        "lon": -21.9426,
        "country": "IS",
        "machine_id": MACHINE,
    }
    result = (
        '<vigil:tool_result source="list_findings">\n1 row\n'
        + json.dumps(
            [
                {
                    "usernames": ["ledger_only_user"],
                    "hostnames": ["ledger-only-host-88"],
                    **geo,
                }
            ]
        )
        + "\n</vigil:tool_result>"
    )
    call_event = {
        "ref": "r1",
        "turn": 1,
        "call_id": "c1",
        "tool": "list_findings",
        "arguments": "{}",
        "result": result,
        "ok": True,
        "failure": None,
    }

    def ledger(run: str, kind: str, context: dict, call: dict) -> None:
        with unit_of_work() as session:
            session.execute(
                text(
                    "INSERT INTO workflow_runs (run_id, workflow_id, workflow_source, "
                    "workflow_name, status, triggered_by, triggered_by_principal_id, "
                    "trigger_context, started_at) VALUES (:run, :wf, "
                    "'agent', 'leak check', 'running', :user, :principal, "
                    "CAST(:ctx AS jsonb), timezone('utc', now()))"
                ),
                {
                    "run": run,
                    "wf": f"agent-run-{kind}",
                    "user": username,
                    "principal": principal,
                    "ctx": json.dumps({"run_kind": kind, **context}),
                },
            )
            for seq, event, payload in (
                (0, "run", {"run_kind": kind}),
                (1, "call", call),
            ):
                session.execute(
                    text(
                        "INSERT INTO agent_events (run_id, seq, ts, run_kind, kind, "
                        "payload, schema_version) VALUES (CAST(:run AS uuid), :seq, "
                        "now(), :kind, :event, CAST(:payload AS jsonb), 1)"
                    ),
                    {
                        "run": run,
                        "seq": seq,
                        "kind": kind,
                        "event": event,
                        "payload": json.dumps(payload),
                    },
                )

    ledger(run_id, "compose", {"case_id": cases["open"]}, call_event)

    # A stored chat of the person's own: its tool result holds a city, coordinates and
    # a machine ID, and the assistant repeats the city and the ID (#7131).
    from core.chat import conversation_service
    from core.llm.chat_layers import run_id_for

    conversation = f"leak-chat-{tag}"
    if not conversation_service.ensure_conversation(
        conversation, user_id, first_user_text="Where was that sign-in from?"
    ):
        sys.exit("::error::could not create the seed's conversation")
    for role, content in (
        ("user", "Where was that sign-in from?"),
        (
            "assistant",
            f"It came from {CITY.title()} on device {MACHINE}; the country is IS.",
        ),
    ):
        conversation_service.append_message(conversation, role, content)
    chat_call = {
        **call_event,
        "ref": "r1",
        "tool": "ip_geolocation",
        "result": '<vigil:tool_result source="ip_geolocation">\n1 row\n'
        + json.dumps([geo])
        + "\n</vigil:tool_result>",
    }
    ledger(run_id_for(conversation), "chat", {}, chat_call)

    token = mcp_credential_service.mint(user_id, "leak check")
    run = tool_principal.mint(
        username, timedelta(minutes=10), person_id=principal, origin="person"
    )
    return {
        "username": username,
        "owner": owner_name,
        "password": password,
        "api_token": token.token,
        "run_token": run,
        "internal": get_secret("AGENT_INTERNAL_TOKEN") or "",
        "findings": ids,
        "cases": cases,
        "approval": approval.action_id,
        "run_id": run_id,
        "conversation": conversation,
        "hide_external_was": original,  # put back after pass 2
        "display": display,
        "password_display": password,
    }


def call(method: str, path: str, token: str = "", body=None, auth=None):
    """(status, text). No redirects followed: a redirect is an answer too."""

    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method.upper(),
        headers={
            "Content-Type": "application/json",
            "X-CSRF-Token": "leak",
            "Cookie": "csrf_token=leak",
            **({"Authorization": auth or f"Bearer {token}"} if token or auth else {}),
        },
    )
    try:
        with urllib.request.build_opener(Stay).open(req, timeout=120) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def strings(node) -> list:
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        return [s for n in node for s in strings(n)]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in [str(k), *strings(v)]]
    return [str(node)]


def readable(text: str) -> str:
    """Every string in a reply, as a person could read it: JSON unescaped, URL-decoded,
    lower case, defanged forms undone."""
    try:
        text = "\n".join(strings(json.loads(text)))
    except ValueError:
        pass
    for _ in range(3):
        text = unquote(text)
    text = text.lower()
    for a, b in DEFANGED:
        text = text.replace(a, b)
    return text


def leaked(text: str, values=SEEDED) -> list:
    seen = readable(text)
    return [
        v
        for v in values
        if re.search(rf"(?<![a-z0-9]){re.escape(v)}(?![a-z0-9])", seen)
    ]


def evidence(node) -> list:
    """Every ``source_evidence`` value in a reply."""
    if isinstance(node, list):
        return [e for n in node for e in evidence(n)]
    if isinstance(node, dict):
        own = [v for k, v in node.items() if k == "source_evidence" and v is not None]
        return own + [e for v in node.values() for e in evidence(v)]
    return []


def detail_of(text: str):
    try:
        return json.loads(text).get("detail")
    except (ValueError, AttributeError):
        return None


def fill(path: str, seeded: dict, param_values: bool) -> list:
    """The path with each ``{param}`` filled: every seeded finding or case ID where
    the walk reads them, a placeholder anywhere else."""
    names = re.findall(r"\{(\w+)\}", path)
    if not param_values or not names:
        return [re.sub(r"\{\w+\}", PLACEHOLDER, path)]
    pool = {
        "finding_id": list(seeded["findings"].values()),
        "case_id": list(seeded["cases"].values()),
        "action_id": [seeded["approval"]],
        "run_id": [seeded["run_id"]],
        "conversation_id": [seeded["conversation"]],
        "ref": ["r1"],
        "seq": ["1"],
    }
    out = [path]
    for name in names:
        out = [
            p.replace("{" + name + "}", v)
            for p in out
            for v in pool.get(name, [PLACEHOLDER])
        ]
    # The case IOC export is walked in each of its three formats (#7120).
    return (
        [f"{p}?format={f}" for p in out for f in EXPORTS]
        if path.endswith(EXPORT_PATH)
        else out
    )


def walk_all_ips(
    who: str, paths: list, seeded: dict, token: str, errors: list, label: str
) -> None:
    """GET each path as ``token``: no address in any form, every one an
    `internal · IP-…` or `external · IP-…` pseudonym, and at least one of each seen."""
    kinds = {"internal": 0, "external": 0}
    for route in paths:
        for path in fill(route, seeded, True):
            code, text = call("GET", path, token)
            if code >= 500:
                errors.append(f"{label}, {who}: GET {path} answered HTTP {code}")
            for value in leaked(text, [*SEEDED, EXTERNAL]):
                errors.append(
                    f"{label}, {who}: GET {path} (HTTP {code}) shows {value!r}"
                )
            try:
                said = "\n".join(strings(json.loads(text)))
            except ValueError:
                said = text
            for m in IP_PSEUDONYM.finditer(said):
                before = said[max(0, m.start() - 11) : m.start()]
                kind = before[:8]
                # `internal · IP-…`: no zone or role word between them
                if before[8:] == " · " and kind in kinds:
                    kinds[kind] += 1
                else:
                    errors.append(
                        f"{label}, {who}: GET {path} has an address reading "
                        f"{(before + m.group(0))!r}, not `internal · IP-…` "
                        "or `external · IP-…`"
                    )
    for kind, count in kinds.items():
        if not count:
            errors.append(
                f"{label}, {who}: no covered reply held a `{kind} · IP-` "
                "pseudonym: the pass showed nothing"
            )
    print(
        f"{label}, {who}: covered walk done; internal pseudonyms "
        f"{kinds['internal']}, external {kinds['external']}",
        flush=True,
    )


def written(seeded: dict, session: str, errors: list) -> None:
    """The hidden person writes the pseudonyms they read (#7124): what is stored,
    and what they read back. Stored text is read through the backend's own code."""
    from core.auth.hidden_identities import UNRESOLVED, token
    from core.cases.case_collaboration_service import CaseCollaborationService
    from core.memory.entity_keys import entity_key
    from core.storage.service import DatabaseService
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow

    case_id = seeded["cases"]["open"]
    api = seeded["api_token"]
    data = DatabaseService()

    def stored_case(field: str) -> str:
        return getattr(data.get_case(case_id), field, None) or ""

    def stored_comment(comment_id) -> str:
        with unit_of_work() as s:
            rows = CaseCollaborationService().get_case_comments(case_id, session=s)
            return next(c.content for c in rows if c.comment_id == comment_id)

    def check(ok: bool, what: str) -> None:
        if not ok:
            errors.append(f"written: {what}")

    # The display forms of the open case's own host and address, as they read them.
    code, text = call("GET", f"/api/findings/{seeded['findings']['open']}", session)
    title = json.loads(text).get("title", "") if code == 200 else ""
    host = re.search(r"HOST-[A-Z2-7]{8} \([^)]*\)", title)
    addr = re.search(r"internal(?: \u00b7 [^\u00b7]*)? \u00b7 IP-[A-Z2-7]{8}", title)
    if not (host and addr):
        errors.append(
            f"written: the open finding's title shows no pseudonyms: {title!r}"
        )
        return
    host, addr = host.group(0), addr.group(0)
    bare = host.split(" ")[0]
    # Another case's host, and one nobody has: both are "off the case".
    off = f"HOST-{token(entity_key('host', 'rhost-secret-01'))}"
    made = "HOST-AAAAAAAA"
    prose = f"Pivot on {host} from {addr}; also {bare}"
    ghosts = f"{off} and {made}"

    # ---- REST ----------------------------------------------------------
    code, text = call(
        "POST",
        f"/api/cases/{case_id}/comments",
        session,
        body={"content": f"{prose}. {ghosts}"},
    )
    cid = json.loads(text).get("comment_id") if code == 200 else None
    check(cid is not None, f"REST comment refused: HTTP {code} {text[:200]}")
    if cid is None:
        return
    keep = stored_comment(cid)
    check("WKS-0042" in keep and "10.20.3.4" in keep, f"REST comment kept {keep!r}")
    check(
        not leaked(f"{off} {made}")
        and keep.count(f"{off} (") == 1
        and keep.count(f"{made} (") == 1
        and keep.count(UNRESOLVED) == 2,
        f"REST comment's off-case tokens read {keep!r}",
    )
    check(
        "rhost-secret-01" not in keep.lower(),
        "REST comment resolved another case's host",
    )
    code, text = call("GET", f"/api/cases/{case_id}/comments", session)
    read = next(
        (c["content"] for c in json.loads(text)["comments"] if c["comment_id"] == cid),
        "",
    )
    check(
        host in read and addr in read and not leaked(read), f"REST reader sees {read!r}"
    )
    code, _ = call(
        "PUT", f"/api/cases/{case_id}/comments/{cid}", session, body={"content": read}
    )
    check(
        code == 200 and stored_comment(cid) == keep,
        "REST comment edit unchanged changed the text",
    )
    # A holder reads the real values.
    code, text = call("GET", f"/api/cases/{case_id}/comments", seeded["holder"])
    check(
        "WKS-0042" in text and host not in text,
        "a holder of entities.clear reads a pseudonym",
    )

    # Title and description: saved unchanged after reading them pseudonymised.
    code, _ = call(
        "PATCH",
        f"/api/v1/cases/{case_id}",
        session,
        body={"title": f"Pivot on {host}", "description": f"{prose}. {made}"},
    )
    check(code == 200, f"REST title edit refused: HTTP {code}")
    title0, desc0 = stored_case("title"), stored_case("description")
    check(title0 == "Pivot on WKS-0042", f"REST title stored {title0!r}")
    code, text = call("GET", f"/api/v1/cases/{case_id}", session)
    shown = json.loads(text) if code == 200 else {}
    check(
        host in shown.get("title", "") and not leaked(text),
        "REST case read shows real values",
    )
    code, text = call(
        "PATCH",
        f"/api/v1/cases/{case_id}",
        session,
        body={
            "title": shown.get("title"),
            "description": shown.get("description"),
            "expected": {
                "title": shown.get("title"),
                "description": shown.get("description"),
            },
        },
    )
    check(code == 200, f"REST unchanged save with expected: HTTP {code} {text[:200]}")
    check(
        (stored_case("title"), stored_case("description")) == (title0, desc0),
        "REST unchanged save changed the title or description",
    )

    # ---- the plugin's tools ----------------------------------------------
    def tool(name: str, args: dict, token_: str):
        ok, out = mcp_call(token_, name, args)
        return json.loads(out) if ok and out.startswith(("{", "[")) else {"raw": out}

    out = tool(
        "add_case_comment", {"case_id": case_id, "content": f"{prose}. {made}"}, api
    )
    pid = out.get("comment_id")
    check(pid is not None, f"plugin comment refused: {out}")
    if pid is not None:
        pkeep = stored_comment(pid)
        check(
            "WKS-0042" in pkeep and "10.20.3.4" in pkeep,
            f"plugin comment kept {pkeep!r}",
        )
        check(
            f"{made} ({UNRESOLVED})" in pkeep, f"plugin off-case token read {pkeep!r}"
        )
        check(not leaked(json.dumps(out)), "plugin comment reply shows a real value")
    out = tool(
        "update_case",
        {"case_id": case_id, "title": f"Plugin: {host}", "add_note": prose},
        api,
    )
    check(
        out.get("success") is not False and "error" not in out,
        f"plugin update_case: {out}",
    )
    check(
        stored_case("title") == "Plugin: WKS-0042",
        f"plugin title stored {stored_case('title')!r}",
    )
    out = tool("update_case", {"case_id": case_id, "status": "closed"}, api)
    check("error" in out, f"a hidden caller closed the case without cases.close: {out}")

    # ---- an alert is not theirs: its text is stored as is ---------------
    odd = f"{made} beacon to {host}"
    fid = f"f-leak-{case_id[-8:]}-odd"
    data.create_finding(
        fid,
        {},
        0.5,
        utcnow(),
        "leak-check",
        severity="low",
        title=odd,
        description=odd,
        entity_context={},
    )
    check(
        data.get_finding(fid).title == odd,
        "an alert's pseudonym-shaped title was resolved",
    )


def pivoted(seeded: dict, session: str, errors: list) -> None:
    """The hidden person asks where a pseudonym shows up (#7127)."""
    from core.auth.hidden_identities import token
    from core.memory.entity_keys import entity_key

    case_open, case_second = seeded["cases"]["open"], seeded["cases"]["second"]
    case_secret = seeded["cases"]["restricted"]
    find_open, find_second = seeded["findings"]["open"], seeded["findings"]["second"]
    find_loose = seeded["findings"]["loose"]
    find_secret = seeded["findings"]["restricted"]

    def check(ok: bool, what: str) -> None:
        if not ok:
            errors.append(f"pivot: {what}")

    def ask(pseudonym: str, who: str = session, **record):
        query = "&".join(
            f"{k}={quote(v)}" for k, v in {"pseudonym": pseudonym, **record}.items()
        )
        code, text = call("GET", f"/api/pivot/entity?{query}", who)
        return code, text, (json.loads(text) if code == 200 else {})

    # The display forms as they read them on the open alert.
    code, text = call("GET", f"/api/findings/{find_open}", session)
    shown = json.loads(text).get("entity_context", {}) if code == 200 else {}
    jsmith = entity_key("user", "CORP\\jsmith")
    user_tok = f"USER-{token(jsmith)}"
    user = next((u for u in shown.get("usernames", []) if u.startswith(user_tok)), "")
    addr = next((a for a in shown.get("src_ips", []) if "IP-" in a), "")
    if not (user and addr):
        errors.append(
            f"pivot: the open alert shows no pseudonym to ask about: {shown!r}"
        )
        return

    empty = {"cases": [], "findings": [], "has_more": False}
    for what, pseudonym, want_case, want_find in (
        ("user", user, {case_second}, {find_second, find_loose}),
        ("address", addr, {case_second}, {find_second}),
    ):
        for record in ({"finding_id": find_open}, {"case_id": case_open}):
            code, text, body = ask(pseudonym, **record)
            tag = f"{what} from {next(iter(record))}"
            check(code == 200, f"{tag}: HTTP {code} {text[:200]}")
            check(not leaked(text), f"{tag}: shows {leaked(text)}: {text[:600]}")
            cases = {c["case_id"] for c in body.get("cases", [])}
            finds = {f["finding_id"] for f in body.get("findings", [])}
            check(want_case <= cases, f"{tag}: the other case is missing: {cases}")
            check(want_find <= finds, f"{tag}: the other alerts are missing: {finds}")
            check(
                case_open not in cases and find_open not in finds,
                f"{tag}: lists the record asked about",
            )
            check(
                case_secret not in text and find_secret not in text,
                f"{tag}: names the restricted case or its alert",
            )
            check(body.get("has_more") is False, f"{tag}: has_more on a short list")

    # A pseudonym of another record's value, a made-up one, a bare token and the
    # same with an unreadable record: one empty answer, no oracle.
    ruth = f"USER-{token(entity_key('user', 'restricted_ruth'))}"
    for what, pseudonym in (
        ("another record's", ruth),
        ("made up", "USER-AAAAAAAA"),
        ("a bare token", user_tok.split("-")[1]),
        ("prose", f"seen {user} twice"),
    ):
        code, text, body = ask(pseudonym, finding_id=find_open)
        check(
            code == 200 and body == empty,
            f"{what} pseudonym answered {code} {text[:200]}",
        )
    code, text = call(
        "GET",
        f"/api/pivot/entity?pseudonym={quote(ruth)}&case_id={case_secret}",
        session,
    )
    check(code == 404 and not leaked(text), f"a restricted case answered HTTP {code}")
    code, text = call(
        "GET", f"/api/pivot/entity?pseudonym={quote(user)}&case_id=case-nope", session
    )
    check(code == 404, f"a missing case answered HTTP {code}")
    code, _ = call("GET", f"/api/pivot/entity?pseudonym={quote(user)}", session)
    check(code == 422, f"no record answered HTTP {code}, not 422")
    # A holder of entities.clear reads real values: no pseudonym to ask about.
    code, text, body = ask(user, who=seeded["holder"], finding_id=find_open)
    check(
        code == 200 and body == empty, f"a holder's pivot answered {code} {text[:200]}"
    )


def steered(seeded: dict, session: str, errors: list) -> None:
    """The person reads and steers a run on the open case (#7129). The values its
    ledger alone names are pseudonyms in every read; a directive naming one is
    queued with the real value, one naming nothing on the run is refused, and the
    holder (the case owner) reads and writes real values."""
    from sqlalchemy import text

    from core.auth.hidden_identities import token
    from core.memory.entity_keys import entity_key
    from core.storage.unit_of_work import unit_of_work

    run, real = seeded["run_id"], "ledger-only-host-88"
    ledger = [real, "ledger_only_user"]
    base = f"/api/workflows/runs/{run}"
    pseudonym = f"HOST-{token(entity_key('host', real))}"

    # The run's own reads: hidden for the person, by session or token; real for the holder.
    for who, tok in (
        ("session", session),
        ("API token", seeded["api_token"]),
        ("holder", seeded["holder"]),
    ):
        for path in (base, f"{base}/calls/r1", f"/api/v1/agent-runs/{run}"):
            code, body = call("GET", path, tok)
            shown = leaked(body, ledger)
            if code != 200:
                errors.append(
                    f"run: {who} GET {path} answered HTTP {code}: {body[:200]}"
                )
            elif who != "holder" and shown:
                errors.append(f"run: {who} GET {path} shows {shown}")
        code, body = call("GET", f"{base}/calls/r1", tok)
        if who == "holder" and not leaked(body, ledger):
            errors.append("run: the holder's call read does not show the real values")
        if who != "holder" and not PSEUDONYM.search(body):
            errors.append(
                f"run: {who}'s call read holds no pseudonym: nothing was hidden"
            )

    def steer(tok: str, words: str, fields=None):
        body = {"kind": "note", "text": words, **({"fields": fields} if fields else {})}
        return call("POST", f"/api/v1/agent-runs/{run}/directives", tok, body=body)

    def queued() -> str:
        with unit_of_work() as db:
            rows = db.execute(
                text(
                    "SELECT payload::text FROM agent_directives WHERE run_id = CAST(:r AS uuid)"
                ),
                {"r": run},
            ).all()
        return "\n".join(r[0] for r in rows)

    code, body = steer(
        session, f"check {pseudonym} again", {"entity_key": f"host:{pseudonym}"}
    )
    held = queued()
    if code != 202:
        errors.append(
            f"run: a directive naming {pseudonym} was refused: HTTP {code} {body[:200]}"
        )
    elif (
        f"check {real} again" not in held
        or f"host:{real}" not in held
        or pseudonym in held
    ):
        errors.append(
            f"run: the directive did not reach the queue with {real!r}: {held[:300]}"
        )
    nobody = f"HOST-{token(entity_key('host', 'no-such-host-1'))}"
    code, body = steer(session, f"check {nobody}")
    if code != 400 or nobody in queued():
        errors.append(
            f"run: a directive naming {nobody} (nothing on the run) was not refused: HTTP {code} {body[:200]}"
        )
    code, body = steer(seeded["holder"], f"check {real} directly")
    if code != 202 or f"check {real} directly" not in queued():
        errors.append(
            f"run: the holder's directive was not queued as typed: HTTP {code} {body[:200]}"
        )


def mcp_call(token_: str, name: str, args: dict):
    """(ok, text) of one plugin tool over /mcp, as a client with an API token."""
    headers = {
        "Authorization": f"Bearer {token_}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    def rpc(body: dict, extra: dict = {}):
        req = urllib.request.Request(
            API + "/mcp", data=json.dumps(body).encode(), headers={**headers, **extra}
        )
        with urllib.request.build_opener().open(req, timeout=120) as r:
            return r.headers, r.read().decode()

    def answer(raw: str) -> dict:
        line = next((ln[5:] for ln in raw.splitlines() if ln.startswith("data:")), raw)
        return json.loads(line)

    hdr, raw = rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "leak-check", "version": "1"},
            },
        }
    )
    sid = {"mcp-session-id": hdr["mcp-session-id"]} if hdr.get("mcp-session-id") else {}
    try:
        rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    except urllib.error.HTTPError:
        pass
    _, raw = rpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
        sid,
    )
    result = answer(raw).get("result") or {}
    return not result.get("isError"), "".join(
        c.get("text", "") for c in result.get("content", [])
    )


def all_ips_pass(covered: list, seeded: dict, session: str) -> list:
    """Pass 2 (#7117): with Hide external IPs too on, the covered routes for the
    person's session and token show no address, in any form. The setting is put
    back as it was."""
    errors: list = []
    set_hide_external(True)
    try:
        for who, token in (("session", session), ("API token", seeded["api_token"])):
            walk_all_ips(who, covered, seeded, token, errors, "all IPs")
    finally:
        set_hide_external(seeded["hide_external_was"])
    return errors


def display_pass(covered: list, seeded: dict) -> list:
    """Pass 3 (#7119): a display role's walk with the install setting off: the same
    result as pass 2, and its saved view opens with its filter's addresses hidden."""
    code, body = call(
        "POST",
        "/api/auth/login",
        body={
            "username_or_email": seeded["display"],
            "password": seeded["password_display"],
        },
    )
    token = json.loads(body).get("access_token") if code == 200 else None
    if not token:
        return [
            f"display: the display person could not sign in: HTTP {code} {body[:200]}"
        ]
    errors: list = []
    set_hide_external(False)
    walk_all_ips(
        "session",
        [*covered, "/api/saved-views?screen=cases"],
        seeded,
        token,
        errors,
        "display",
    )
    code, text = call("GET", "/api/saved-views?screen=cases", token)
    if code != 200 or "Leak check view" not in text:
        errors.append(f"display: the saved view did not open: HTTP {code} {text[:200]}")
    return errors


def inside(routes: list) -> int:
    from core.auth.permissions import HIDDEN_ROUTE, SEARCH_HIDDEN

    errors: list = []
    tag = f"{int(time.time()) % 10**8:08d}"
    seeded = seed(tag)
    print(
        f"seeded {len(SEEDED)} real values in {len(seeded['findings'])} findings "
        f"({', '.join(seeded['findings'])}), person {seeded['username']}",
        flush=True,
    )
    time.sleep(11)  # the backend re-reads the applied site every 10 s

    code, body = call(
        "POST",
        "/api/auth/login",
        body={"username_or_email": seeded["username"], "password": seeded["password"]},
    )
    session = json.loads(body).get("access_token") if code == 200 else None
    if not session:
        print(f"::error::the hidden person could not sign in: HTTP {code} {body[:300]}")
        return 1
    code, spec = call("GET", "/openapi.json", session)
    if code != 200:
        print(f"::error::no OpenAPI spec: HTTP {code} {spec[:300]}")
        return 1
    paths = json.loads(spec)["paths"]
    covered = sorted(r.split(" ", 1)[1] for r in routes if r.startswith("get "))
    open_set = set(routes)
    # One method per path among those not open to them: a path with one method open
    # and another not is walked by the closed one.
    uncovered = []
    for path, ops in sorted(paths.items()):
        closed = [m for m in METHODS if m in ops and f"{m} {path}" not in open_set]
        if closed:
            uncovered.append((path, closed[0]))
    print(
        f"route table: {len(covered)} covered GETs; spec: {len(uncovered)} uncovered "
        "paths",
        flush=True,
    )

    for who, token in (("session", session), ("API token", seeded["api_token"])):
        saw_findings, saw_evidence, refused, hiding = set(), 0, 0, 0
        saw_external = saw_triage = saw_approval = False
        saw_more = dict.fromkeys(("DEVICE-", "[path hidden]", "[city hidden]"), False)
        saw_url = False
        saw_new, saw_kept = set(), set()
        for route in covered:
            for path in fill(route, seeded, True):
                code, text = call("GET", path, token)
                if code >= 500:
                    errors.append(
                        f"{who}: GET {path} answered HTTP {code}: {text[:200]}"
                    )
                for value in leaked(text):
                    errors.append(f"{who}: GET {path} (HTTP {code}) shows {value!r}")
                try:
                    reply = json.loads(text)
                except ValueError:
                    reply = None
                for ev in evidence(reply):
                    saw_evidence += 1
                    if not (isinstance(ev, dict) and ev.get("status") == "hidden"):
                        errors.append(
                            f"{who}: GET {path} shows a raw event not marked hidden"
                        )
                if code == 200 and leaked(text, [EXTERNAL]):
                    saw_external = True
                if code == 200:
                    for mark in saw_more:
                        saw_more[mark] |= mark in text
                    saw_url |= EXTERNAL_URL in text
                if code == 200:  # the new kinds hidden, the rest left readable (#7130)
                    saw_new |= {m.group(1) for m in NEW_PSEUDONYM.finditer(text)}
                    saw_kept |= {k for k in KEPT if k in text.lower()}
                if code == 200 and route == "/api/triage":
                    saw_triage |= seeded["findings"]["open"] in text
                if code == 200 and route.startswith("/api/approvals"):
                    saw_approval |= seeded["approval"] in text
                if code == 200:
                    saw_findings |= {
                        f for f in seeded["findings"].values() if f in text
                    }
                # A reply holding pseudonyms is a hiding route: search is refused there.
                if code == 200 and "{" not in route and PSEUDONYM.search(text):
                    hiding += 1
                    # `search` (findings) and `query` (the case list, #6997).
                    for param in ("search", "query"):
                        q = f"{path}?{param}={quote(SEARCH_FOR)}"
                        sc, st = call("GET", q, token)
                        if sc == 403 and detail_of(st) == SEARCH_HIDDEN:
                            refused += 1
                        else:
                            errors.append(
                                f"{who}: GET {q} was not refused (HTTP {sc}): "
                                f"{st[:200]}"
                            )
        missing = set(seeded["findings"].values()) - saw_findings
        # The restricted case's finding may be kept from them; not seeing it is fine.
        missing.discard(seeded["findings"]["restricted"])
        if missing:
            errors.append(
                f"{who}: the covered walk never saw {sorted(missing)}: it proves nothing"
            )
        for seen, what in ((saw_triage, "triage row"), (saw_approval, "approval")):
            if not seen:
                errors.append(
                    f"{who}: the covered walk never saw the seeded {what}: it proves nothing"
                )
        if not saw_evidence:
            errors.append(
                f"{who}: no covered reply held a raw event: it proves nothing"
            )
        for mark, seen in saw_more.items():
            if not seen:
                errors.append(
                    f"{who}: no covered reply held {mark!r}: #7131's walk proves nothing"
                )
        if not saw_url:
            errors.append(f"{who}: no covered reply kept {EXTERNAL_URL} as written")
        if not saw_external:
            errors.append(
                f"{who}: no covered reply showed {EXTERNAL}: with the setting off it "
                "stays readable, so the second pass would prove nothing"
            )
        if not hiding:
            errors.append(
                f"{who}: no covered reply held a pseudonym: nothing was hidden"
            )
        for kind in NEW_PREFIXES:
            if kind not in saw_new:
                errors.append(f"{who}: no covered reply held a {kind}- pseudonym")
        for kept in set(KEPT) - saw_kept:
            errors.append(f"{who}: no covered reply left {kept!r} readable")
        print(
            f"{who}: covered walk done; findings seen {len(saw_findings)}, raw events "
            f"{saw_evidence}, hiding routes {hiding} ({refused} refused search)",
            flush=True,
        )

        answered = 0
        for path, method in uncovered:
            p = fill(path, seeded, False)[0]
            code, text = call(method, p, token, body=None if method == "get" else {})
            if code != 403 or detail_of(text) != HIDDEN_ROUTE:
                answered += 1
                errors.append(
                    f"{who}: {method.upper()} {p} was not refused: HTTP {code} "
                    f"{text[:160]!r}"
                )
        print(
            f"{who}: uncovered walk done; {len(uncovered) - answered} of "
            f"{len(uncovered)} refused",
            flush=True,
        )

    # The agent working for the same person reads real values.
    code, text = call(
        "POST",
        "/internal/tools/invoke",
        auth=f"Bearer {seeded['internal']}",
        body={
            "tool": "list_findings",
            "args": {"data_source": "leak-check", "limit": 20},
            "bounds": {"max_rows": 20, "timeout_ms": 60000},
            "principal": seeded["run_token"],
        },
    )
    real = leaked(text)
    if code != 200 or not real:
        errors.append(
            f"agent: list_findings for {seeded['username']} got no real value "
            f"(HTTP {code}): {text[:300]}"
        )
    print(
        f"agent: list_findings answered HTTP {code} with {len(real)} real values",
        flush=True,
    )

    code, body = call(
        "POST",
        "/api/auth/login",
        body={"username_or_email": seeded["owner"], "password": seeded["password"]},
    )
    seeded["holder"] = json.loads(body).get("access_token", "") if code == 200 else ""
    before = len(errors)
    written(seeded, session, errors)
    print(f"written: {len(errors) - before} problems", flush=True)
    before = len(errors)
    pivoted(seeded, session, errors)
    print(f"pivot: {len(errors) - before} problems", flush=True)
    before = len(errors)
    steered(seeded, session, errors)
    print(f"run: {len(errors) - before} problems", flush=True)

    skipped = ""
    if not has_setting():
        skipped = "; second pass SKIPPED: this image predates Hide external IPs too"
        print(f"::warning::{skipped[2:]}", flush=True)
    else:
        errors += all_ips_pass(covered, seeded, session)
        if seeded["display"]:
            errors += display_pass(covered, seeded)
            set_hide_external(seeded["hide_external_was"])
        else:
            skipped = "; display pass SKIPPED: this image predates display roles"
            print(f"::warning::{skipped[2:]}", flush=True)

    for e in errors:
        print(f"::error::{e}")
    print(
        f"leak check: {'FAILED, ' + str(len(errors)) + ' problems' if errors else 'passed'}"
        f"{skipped}"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--inside":
        sys.exit(inside(json.loads(sys.argv[2])))
    sys.exit(host(sys.argv[1:]))
