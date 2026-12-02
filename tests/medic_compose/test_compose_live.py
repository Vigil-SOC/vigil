"""Medic on a running Compose stack: C3 §7 checks 4, 7, 10, 11 and the S6 goal.

Opt-in (it builds three images and runs a stack for ~5 minutes):

    VIGIL_MEDIC_COMPOSE_LIVE=1 python -m pytest tests/medic_compose -p no:cacheprovider

It runs `scripts/medic/enable-compose.sh --secrets-only` for real, builds the
three Medic images and hands the secret files to their users as the full run
does, then brings up the real Compose files plus the Medic overlay plus
`compose.test.yml` under its own project (`medic-s6`, or
VIGIL_MEDIC_COMPOSE_PROJECT_S6). Backend, agents, daemon, Redis, Postgres and
Bifrost are stubs on their real networks and ports; the Medic services are the
real images. Every probe runs from inside the Medic container. The project is
torn down at the end, and nothing outside it is touched.

The full run also makes the gateway's service account inside the backend (V1),
which needs the real backend and Postgres: test_enable_live.py covers it.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import subprocess
import time
from pathlib import Path

import pytest

from tests.medic_compose.compose import (
    ENABLE,
    HAVE_COMPOSE,
    MEDIC_NET_MEMBERS,
    MEDIC_NETWORKS,
    MEDIC_PRIVATE_MEMBERS,
    clean_env,
    compose_cmd,
    compose_project,
)

HERE = Path(__file__).resolve().parent
PROJECT_ENV = "VIGIL_MEDIC_COMPOSE_PROJECT_S6"
SERVICES = (
    "medic",
    "medic-gateway",
    "medic-dockerproxy",
    "backend",
    "agent-worker",
    "agent-serve",
    "soc-daemon",
    "redis",
    "postgres",
    "bifrost",
)
RULE = "pipeline.agent-worker-not-ready"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.slow,
    pytest.mark.skipif(
        os.environ.get("VIGIL_MEDIC_COMPOSE_LIVE") != "1",
        reason="live Compose test: set VIGIL_MEDIC_COMPOSE_LIVE=1",
    ),
    pytest.mark.skipif(not HAVE_COMPOSE, reason="needs Docker with Compose v2"),
]


class Stack:
    def __init__(self, home: Path) -> None:
        # Before any docker or enable-compose.sh call this suite makes.
        self.project = compose_project(PROJECT_ENV, "medic-s6")
        self.canary = "S6CANARY" + secrets.token_hex(8)
        self.token = "S6TOKEN" + secrets.token_hex(8)
        self.secrets_dir = home / "medic-secrets"
        self.env = clean_env(
            home,
            # enable-compose.sh's full run drives compose itself (V1): if this
            # suite ever runs it, it acts on this project, not a developer's.
            COMPOSE_PROJECT_NAME=self.project,
            VIGIL_MEDIC_COMPOSE_OVERRIDE=str(HERE / "compose.test.yml"),
            VIGIL_MEDIC_SECRETS_DIR=str(self.secrets_dir),
            MEDIC_S6_STUB_DIR=str(HERE),
            MEDIC_S6_CANARY=self.canary,
            AGENT_INTERNAL_TOKEN=self.token,
            # C8: the flag is the master switch and defaults to off.
            VIGIL_MEDIC_ENABLED="true",
            VIGIL_MEDIC_DOCKER_GID=os.environ.get("VIGIL_MEDIC_DOCKER_GID", ""),
        )
        if not self.env["VIGIL_MEDIC_DOCKER_GID"]:
            del self.env["VIGIL_MEDIC_DOCKER_GID"]
        self.base = [
            *compose_cmd("medic", "daemon", files=(HERE / "compose.test.yml",)),
            "-p",
            self.project,
        ]

    def compose(self, *args: str, check: bool = True, timeout: float = 900):
        return subprocess.run(
            [*self.base, *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=check,
            timeout=timeout,
        )

    def cid(self, service: str) -> str:
        return self.compose("ps", "-q", service).stdout.strip()

    def docker(self, *args: str, input: str | None = None, check: bool = True):
        return subprocess.run(
            ["docker", *args],
            input=input,
            capture_output=True,
            text=True,
            check=check,
            env=self.env,
            timeout=120,
        )

    def medic_python(self, code: str) -> str:
        return self.docker(
            "exec", "-i", self.cid("medic"), "python", "-", input=code
        ).stdout

    def health(self, service: str) -> str:
        return self.docker(
            "inspect", "-f", "{{.State.Health.Status}}", self.cid(service)
        ).stdout.strip()


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("home"))
    enable = subprocess.run(
        [str(ENABLE), "--secrets-only"],
        check=False,
        env=s.env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert enable.returncode == 0, enable.stdout + enable.stderr
    s.enable_output = enable.stdout
    # The stub backend takes a password login only, so this stack is a site
    # enabled before tokens: --secrets-only mints nothing and leaves the token
    # file an empty placeholder, which the gateway reads as absent (#4429).
    pw = s.secrets_dir / "viewer_password"
    pw.write_text(secrets.token_hex(32) + "\n")
    # V1: enable-compose.sh writes Medic's settings to compose.env (the
    # gateway's Viewer account, this host's socket group) and every compose
    # command with Medic on passes it, as test_enable_live.py's stack does.
    s.base[2:4] = ["--env-file", str(s.secrets_dir / "compose.env")]
    s.compose("down", "-v", "--remove-orphans", check=False)
    s.compose("build", "medic", "medic-gateway", "medic-dockerproxy")
    if os.uname().sysname == "Linux":
        # What the full run does on Linux: each secret file is read by one
        # service's user. Docker Desktop's file sharing needs none of it.
        s.docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "-v",
            f"{s.secrets_dir}:/s",
            "--entrypoint",
            "sh",
            "vigil-medic-gateway:local",
            "-c",
            "chown 10002:10002 /s/viewer_password && chown 10001:10001 /s/api_key",
        )
    try:
        s.compose("up", "-d", "--no-build", *SERVICES)
        s.started = time.monotonic()
        yield s
    finally:
        logs = s.compose("logs", "--no-color", check=False).stdout
        (tmp_path_factory.getbasetemp() / "medic-s6-compose.log").write_text(logs)
        s.compose("down", "-v", "--remove-orphans", check=False)


def host_addresses() -> list[str]:
    """The host's IPv4 addresses other than loopback (Linux; elsewhere the
    daemon runs in a VM and the gateways stand for the host)."""
    if os.uname().sysname != "Linux":
        return []
    out = subprocess.run(
        ["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=True
    ).stdout
    addrs = [line.split()[3].split("/")[0] for line in out.splitlines()]
    return [a for a in addrs if not a.startswith("127.")]


def _wait(what: str, fn, timeout: float, every: float = 5.0):
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > deadline:
            pytest.fail(f"timed out after {timeout:.0f}s waiting for {what}")
        time.sleep(every)


@pytest.fixture(scope="module")
def healthy(stack):
    """All three Medic services healthy; Medic within 2 minutes of `up` (S6)."""
    _wait("medic healthy", lambda: stack.health("medic") == "healthy", 120)
    stack.medic_healthy_after = time.monotonic() - stack.started
    for name in ("medic-gateway", "medic-dockerproxy"):
        _wait(f"{name} healthy", lambda n=name: stack.health(n) == "healthy", 90)
    return stack


@pytest.fixture(scope="module")
def probe(healthy):
    s = healthy
    nets = json.loads(s.docker("inspect", s.cid("backend"), s.cid("redis")).stdout)
    ips = {}
    for c in nets + json.loads(
        s.docker("inspect", s.cid("bifrost"), s.cid("postgres")).stdout
    ):
        name = c["Config"]["Labels"]["com.docker.compose.service"]
        for net, info in c["NetworkSettings"]["Networks"].items():
            if net.endswith("deeptempo-network"):
                ips[name] = info["IPAddress"]
    assert set(ips) == {"backend", "redis", "bifrost", "postgres"}
    # Every host address Medic might reach: the address each Medic bridge would
    # have (its subnet's first host, which the host no longer takes), the
    # deeptempo-network gateway, and each of the host's own IPv4 addresses.
    nets = {
        net: json.loads(s.docker("network", "inspect", f"{s.project}_{net}").stdout)[0]
        for net in (*MEDIC_NETWORKS, "deeptempo-network")
    }
    gateways = set(host_addresses())
    for info in nets.values():
        for cfg in info["IPAM"]["Config"] or []:
            if cfg.get("Gateway"):
                gateways.add(cfg["Gateway"])
            if ":" not in cfg.get("Subnet", ":"):
                gateways.add(str(next(ipaddress.ip_network(cfg["Subnet"]).hosts())))
    # With no host address Docker may hand the first host to a member (the
    # soc-daemon stub listens on 8081/9090): a member is not the host.
    gateways -= {
        c["IPv4Address"].split("/")[0]
        for net in MEDIC_NETWORKS
        for c in (nets[net]["Containers"] or {}).values()
        if c.get("IPv4Address")
    }
    s.medic_bridges = {
        net: nets[net]["Options"].get("com.docker.network.bridge.name")
        or f"br-{nets[net]['Id'][:12]}"
        for net in MEDIC_NETWORKS
    }
    # compose.test.yml publishes the backend stub on 0.0.0.0, a random port, as
    # the real backend publishes 6987.
    published = int(
        s.compose("port", "backend", "6987").stdout.strip().rsplit(":", 1)[1]
    )
    args = {
        "gateways": sorted(gateways),
        "host_ports": [published, 6987, 8081, 9090, 11434, 22],
        "deeptempo_ips": ips,
        "ports": [6987, 6379, 8080, 5432, 22, 80, 443],
        "canary": s.canary,
        "token": s.token,
        "container_id": s.cid("agent-worker"),
    }
    out = s.docker(
        "exec",
        "-i",
        s.cid("medic"),
        "python",
        "-",
        json.dumps(args),
        input=(HERE / "probe.py").read_text(),
    ).stdout
    return json.loads(out)


def backend_seen(s: Stack) -> list[dict]:
    out = s.docker(
        "exec",
        s.cid("backend"),
        "python",
        "-c",
        "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:6987/__seen').read().decode())",
    ).stdout
    return json.loads(out)["seen"]


# --- the stack itself -------------------------------------------------------


def test_enable_prints_the_manual_step(healthy) -> None:
    # V1: the full run makes the gateway's Viewer service account itself;
    # --secrets-only says that is still to come. Either way the step left to
    # the operator is the compose command.
    assert "Viewer service account" in healthy.enable_output
    assert "--profile medic" in healthy.enable_output


def test_medic_healthy_within_two_minutes(healthy) -> None:
    assert healthy.medic_healthy_after <= 120


@pytest.mark.parametrize(
    "net, expected",
    [("medic-net", MEDIC_NET_MEMBERS), ("medic-private", MEDIC_PRIVATE_MEMBERS)],
)
def test_medic_networks_are_internal_and_hold_the_members(healthy, net, expected):
    s = healthy
    info = json.loads(s.docker("network", "inspect", f"{s.project}_{net}").stdout)[0]
    assert info["Internal"] is True
    members = {
        json.loads(s.docker("inspect", cid).stdout)[0]["Config"]["Labels"][
            "com.docker.compose.service"
        ]
        for cid in info["Containers"]
    }
    assert members == expected


_FROM_AGENT = """
import json, socket
out = {}
for h, p in [("medic-dockerproxy", 8472), ("medic-gateway", 8471)]:
    try:
        socket.create_connection((h, p), timeout=3).close()
        out[f"{h}:{p}"] = "connected"
    except socket.gaierror:
        out[f"{h}:{p}"] = "dns"
    except OSError as e:
        out[f"{h}:{p}"] = type(e).__name__
print(json.dumps(out))
"""


@pytest.mark.parametrize("member", ["agent-worker", "agent-serve", "soc-daemon"])
def test_agents_cant_use_medics_proxy_or_gateway(healthy, member) -> None:
    # S6-9: the agents handle attacker-influenced content; Medic's Docker proxy
    # and its Viewer session (outbound :8471) are on medic-private, which they
    # aren't on. The gateway's inbound :8470 is on deeptempo-network for the
    # backend by design (S5-3), so every Vigil container reaches it; X2's
    # X-Medic-Key guards it.
    s = healthy
    out = json.loads(
        s.docker("exec", "-i", s.cid(member), "python", "-", input=_FROM_AGENT).stdout
    )
    assert all(v != "connected" for v in out.values()), out


def test_medic_runs_as_10001_read_only(healthy) -> None:
    info = json.loads(healthy.docker("inspect", healthy.cid("medic")).stdout)[0]
    assert info["Config"]["User"] == "10001:10001"
    assert info["HostConfig"]["ReadonlyRootfs"] is True
    assert info["HostConfig"]["CapDrop"] == ["ALL"]
    assert info["HostConfig"]["NanoCpus"] == 1_000_000_000
    assert info["HostConfig"]["Memory"] == 1 << 30
    assert not info["NetworkSettings"]["Ports"]


# --- C3 check 7 -------------------------------------------------------------


def test_check7_no_route_to_backend_redis_bifrost_postgres(probe) -> None:
    assert all(v == "dns" for v in probe["by_name"].values()), probe["by_name"]
    reached = {k: v for k, v in probe["by_ip"].items() if v == "connected"}
    assert not reached, reached


def test_check7_no_internet(probe) -> None:
    # Internal networks must not forward external DNS either (an exfil channel).
    assert probe["internet_dns"] == "failed"
    assert all(v != "connected" for v in probe["internet"].values()), probe["internet"]


def test_check7_no_route_to_the_host_through_the_bridge(probe, healthy) -> None:
    reached = {k: v for k, v in probe["host_gateway"].items() if v == "connected"}
    assert probe["host_gateway"] and not reached, reached
    if os.uname().sysname == "Linux":
        # The host side: no IPv4 address on either Medic bridge, so nothing
        # bound to 0.0.0.0 on the host listens where Medic's networks can reach.
        on_bridge = {
            net: subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "dev", dev],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            for net, dev in healthy.medic_bridges.items()
        }
        assert not any(on_bridge.values()), on_bridge


def test_medic_reaches_its_members(probe) -> None:
    assert all(v == "connected" for v in probe["members"].values()), probe["members"]


# --- C3 check 11 ------------------------------------------------------------


def test_check11_no_route_to_reset_confirm(probe, healthy) -> None:
    assert probe["reset_confirm_via_gateway"]["status"] in (403, 405)
    assert probe["reset_confirm_gateway_inbound_port"] != "connected"
    assert probe["by_name"]["backend:6987"] == "dns"
    assert not [r for r in backend_seen(healthy) if "password-reset" in r["path"]]


# --- C3 check 10 ------------------------------------------------------------


def test_check10_gateway_refuses_every_bypass_shape(probe, healthy) -> None:
    assert all(code in (400, 403, 405) for code in probe["bypass"].values()), probe[
        "bypass"
    ]
    paths = {(r["method"], r["path"].split("?")[0]) for r in backend_seen(healthy)}
    # Only the gateway's own login (and refresh) and the one allowed read got through.
    assert paths <= {
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/refresh"),
        ("GET", "/api/federation/sources"),
    }, paths


def test_gateway_logged_in_with_the_generated_password(probe) -> None:
    # The stub backend accepts only the password enable-compose.sh wrote, so this
    # proves the secret file reached the gateway (uid 10002) and nothing else did.
    assert json.loads(probe["gw_status"]["body"])["state"] == "ok"


def test_check10_client_auth_headers_are_stripped(probe, healthy) -> None:
    assert probe["allowed"]["status"] == 200
    reads = [
        r
        for r in backend_seen(healthy)
        if r["path"].startswith("/api/federation/sources")
    ]
    assert reads
    for r in reads:
        headers = {k.lower(): v for k, v in r["headers"].items()}
        assert healthy.canary not in json.dumps(headers)
        assert "cookie" not in headers
        assert headers["authorization"].startswith("Bearer eyJ")  # the gateway's own


# --- C3 check 4 -------------------------------------------------------------


def test_check4_docker_proxy(probe) -> None:
    p = probe["proxy"]
    # Exec is refused for every container (it is off the proxy's list); a restart
    # only for this project's soc-daemon, so agent-worker's is refused too.
    assert p["restart"] == 403 and p["exec"] == 403
    assert p["archive"] == 403 and p["export"] == 403 and p["attach_ws"] == 403
    assert p["list"] == 200 and p["inspect"] == 200
    assert "Env" not in p["inspect_config_keys"]
    assert p["inspect_has_token"] is False


# --- the S6 goal: a /readyz fault becomes a chained, redacted incident ------

_INCIDENTS = """
import json
from services.medic.store import open_reader
from services.medic.app import config
import os, sys
with open_reader(config.data_dir(os.environ, sys.platform)) as r:
    rows = [json.loads(x) for (x,) in r.execute("SELECT record FROM records ORDER BY seq")]
print(json.dumps([x for x in rows if x.get("type") == "incident_opened"]))
"""

_SCAN = """
import os, sys
canary = sys.argv[1].encode()
hits = []
for root, _, files in os.walk("/var/lib/vigil-medic"):
    for f in files:
        p = os.path.join(root, f)
        with open(p, "rb") as fh:
            if canary in fh.read():
                hits.append(p)
print(hits)
"""


def test_readyz_fault_opens_a_chained_redacted_incident(probe, healthy) -> None:
    s = healthy
    s.docker("exec", s.cid("agent-worker"), "touch", "/tmp/not-ready")
    flipped = time.monotonic()
    opened = _wait(
        "incident_opened",
        lambda: [
            i
            for i in json.loads(s.medic_python(_INCIDENTS))
            if i["body"]["rule"]["id"] == RULE
        ],
        360,
        every=15,
    )
    # The rule holds for 2 minutes before it opens anything.
    assert time.monotonic() - flipped >= 120
    assert len(opened) == 1
    assert opened[0]["body"]["lane"] == {"value": 3, "reason": "rule"}
    assert opened[0]["body"]["install_shape"] == "compose"
    verify = s.docker(
        "exec", s.cid("medic"), "python", "-m", "services.medic.store", "verify"
    )
    assert verify.returncode == 0, verify.stdout
    scan = s.docker(
        "exec", "-i", s.cid("medic"), "python", "-", s.canary, input=_SCAN
    ).stdout.strip()
    assert scan == "[]", scan
    logs = (
        s.docker("logs", s.cid("medic")).stdout
        + s.docker("logs", s.cid("medic")).stderr
    )
    assert s.canary not in logs
    gw_logs = s.docker("logs", s.cid("medic-gateway"))
    assert s.canary not in gw_logs.stdout + gw_logs.stderr
