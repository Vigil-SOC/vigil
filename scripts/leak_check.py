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
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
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
PSEUDONYM = re.compile(r"\b(?:USER|HOST|IP|EMAIL)-[A-Z2-7]{8}\b")
DEFANGED = (
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[at]", "@"),
    ("(at)", "@"),
    ("[@]", "@"),
    ("[:]", ":"),
)

# Every real value seeded: what a hidden person must never read, in any spelling.
REAL = {
    "users": [
        "jsmith",
        "corp\\jsmith",
        "svc_backup",
        "adm-kowalski",
        "rawuser_zed",
        "restricted_ruth",
    ],
    "hosts": [
        "wks-0042",
        "fileserver01.corp.example",
        "rawonly-host-77",
        "rhost-secret-01",
    ],
    "ips": [
        "10.20.3.4",
        "192.168.77.12",
        "fd12:3456::42",
        "100.64.5.6",
        "203.0.113.50",
        "10.99.88.77",
        "10.66.0.9",
    ],
    "emails": [
        "j.doe@corp.example",
        "svc_backup@corp.example",
        "jordan.smithers@corp.example",
    ],
    "entra": ["jordan smithers", "priya ramanathan", "principal payroll architect"],
}
SEEDED = [v for vs in REAL.values() for v in vs]
# Public, in no declared zone: readable until the setting hides it, so not in SEEDED.
# Not a documentation range (198.51.100.0/24): Python counts those as private.
EXTERNAL = "8.8.4.4"
# An address pseudonym; ``internal · IP-…`` or ``external · IP-…`` once all IPs are hidden.
IP_PSEUDONYM = re.compile(r"\bIP-[A-Z2-7]{8}\b")
SEARCH_FOR = "jsmith"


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

    db = get_db_manager()
    if db._engine is None:
        db.initialize()
    config = get_config_service("leak-check")
    # The seed must be what the API serves, not generated samples.
    config.set_system_config(DEMO_MODE_KEY, {"enabled": False}, "leak check")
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
            }
        ],
        "raw": "rawuser_zed@rawonly-host-77 from 10.99.88.77",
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
            title="Logon by CORP\\jsmith from 10[.]20[.]3[.]4 to WKS-0042",
            description=(
                "ADM-KOWALSKI and Jordan Smithers (Principal Payroll Architect, reports "
                "to Priya Ramanathan) used fileserver01.corp.example; mail went to "
                "svc_backup[at]corp[.]example and j.doe@corp.example. IPv6 FD12:3456::42 "
                "and fd12[:]3456[:][:]42. Seen in http://portal/q?u=CORP%5Cjsmith&m="
                "j.doe%40corp.example&ip=10%2E20%2E3%2E4&h=fileserver01%2Ecorp%2Eexample"
            ),
            entity_context={
                "usernames": ["jsmith", "CORP\\jsmith", "adm-kowalski"],
                "user": "svc_backup",
                "hostnames": ["WKS-0042", "fileserver01.corp.example"],
                "src_ips": ["10.20.3.4"],
                "dest_ips": ["fd12:3456::42"],
                "emails": ["j.doe@corp.example", "svc_backup@corp.example"],
                "enrichment": {
                    "ip_10.20.3.4": {"asn": "private"},
                    "ip_fd12:3456::42": {"asn": "private"},
                    "ip_FD12:3456::42": {"note": "upper case key"},
                },
                "identity": {"facts": [entra]},
                "source_evidence": raw_event,
            },
        ),
        "restricted": dict(
            title="restricted_ruth on rhost-secret-01 (10.66.0.9)",
            description="Only the case's readers know restricted_ruth.",
            entity_context={
                "usernames": ["restricted_ruth"],
                "hostnames": ["rhost-secret-01"],
                "src_ips": ["10.66.0.9"],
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
    }
    data.create_case(cases["open"], "Leak check: open", [ids["open"]])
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

    token = mcp_credential_service.mint(user_id, "leak check")
    run = tool_principal.mint(
        username, timedelta(minutes=10), person_id=principal, origin="person"
    )
    return {
        "username": username,
        "password": password,
        "api_token": token.token,
        "run_token": run,
        "internal": get_secret("AGENT_INTERNAL_TOKEN") or "",
        "findings": ids,
        "cases": cases,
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
    }
    out = [path]
    for name in names:
        out = [
            p.replace("{" + name + "}", v)
            for p in out
            for v in pool.get(name, [PLACEHOLDER])
        ]
    return out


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
        saw_external = False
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
        if not saw_evidence:
            errors.append(
                f"{who}: no covered reply held a raw event: it proves nothing"
            )
        if not saw_external:
            errors.append(
                f"{who}: no covered reply showed {EXTERNAL}: with the setting off it "
                "stays readable, so the second pass would prove nothing"
            )
        if not hiding:
            errors.append(
                f"{who}: no covered reply held a pseudonym: nothing was hidden"
            )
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
