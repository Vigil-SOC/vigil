"""Egress filter for the servers the runner starts (Compose).

Every server shares the runner's network, so without this one could reach
Bifrost through the Docker host (host.docker.internal), the daemon's status
listeners on mcp-network, or anything else on a private address. With
MCP_RUNNER_EGRESS_FILTER=1 the runner owns its network namespace's filter table:
sockets of any uid but root (every server; never the runner itself) reach
loopback (Docker's DNS) and public addresses, plus the hosts named in
MCP_RUNNER_EGRESS_ALLOW and the egress proxy / AWS credential endpoint the
runner forwards. Every other private, link-local or shared address is refused.

Needs NET_ADMIN and iptables in the image. Helm leaves this off and renders a
NetworkPolicy instead (mcp-runner-networkpolicy.yaml).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import subprocess
from typing import Iterable, List, Set
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

CHAIN = "VIGIL_MCP_EGRESS"
# Every uid but root: the servers. A positive match leaves socketless packets
# (the kernel's own RSTs and ICMP) alone.
SERVER_UIDS = "1-2147483647"

BLOCKED_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/3",
]
BLOCKED_V6 = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]

# Env the runner forwards to servers that may name a private host they need.
_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
_ECS_RELATIVE_HOST = "169.254.170.2"


def enabled() -> bool:
    return os.environ.get("MCP_RUNNER_EGRESS_FILTER", "").strip() == "1"


def _allow_names() -> List[str]:
    names = os.environ.get("MCP_RUNNER_EGRESS_ALLOW", "").replace(",", " ").split()
    for var in _PROXY_VARS:
        for value in (os.environ.get(var), os.environ.get(var.lower())):
            host = urlsplit(value).hostname if value and "://" in value else None
            if host:
                names.append(host)
    full = os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI")
    if full and urlsplit(full).hostname:
        names.append(urlsplit(full).hostname)
    if os.environ.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"):
        names.append(_ECS_RELATIVE_HOST)
    return names


def _resolve(names: Iterable[str]) -> Set[ipaddress._BaseNetwork]:
    """CIDRs and addresses as given; hostnames by their current addresses. A
    name that does not resolve (a profile service not running) is skipped."""
    nets: Set[ipaddress._BaseNetwork] = set()
    for name in names:
        try:
            nets.add(ipaddress.ip_network(name, strict=False))
            continue
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
        except OSError:
            logger.info("MCP egress allow: %s does not resolve; skipped", name)
            continue
        for info in infos:
            nets.add(ipaddress.ip_network(info[4][0].split("%")[0]))
    return nets


def _ruleset(blocked: List[str], allowed: Iterable[str]) -> str:
    lines = [
        "*filter",
        ":INPUT ACCEPT [0:0]",
        ":FORWARD ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        f":{CHAIN} - [0:0]",
        f"-A OUTPUT -m owner --uid-owner {SERVER_UIDS} -j {CHAIN}",
        f"-A {CHAIN} -o lo -j RETURN",
        f"-A {CHAIN} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
    ]
    lines += [f"-A {CHAIN} -d {net} -j RETURN" for net in sorted(allowed)]
    lines += [f"-A {CHAIN} -d {net} -j REJECT" for net in blocked]
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def _restore(binary: str, rules: str) -> None:
    # One atomic replace of the filter table: no window without the rules.
    done = subprocess.run(
        [binary], input=rules.encode(), capture_output=True, timeout=10
    )
    if done.returncode != 0:
        raise OSError(f"{binary}: {done.stderr.decode('utf-8', 'replace').strip()}")


def _has_global_v6() -> bool:
    try:
        with open("/proc/net/if_inet6") as f:
            # Fields: address, ifindex, prefix length, scope, flags, name.
            return any(line.split()[3] == "00" for line in f if line.strip())
    except OSError:
        return False


def apply() -> None:
    """(Re)write the rules, re-resolving allowed names. OSError when a table
    cannot be written; IPv6 only matters, and only fails this, when the
    namespace has a global IPv6 address (Docker networks are IPv4 by default)."""
    nets = _resolve(_allow_names())
    v4 = [str(n) for n in nets if n.version == 4]
    v6 = [str(n) for n in nets if n.version == 6]
    _restore("iptables-restore", _ruleset(BLOCKED_V4, v4))
    try:
        _restore("ip6tables-restore", _ruleset(BLOCKED_V6, v6))
    except (OSError, subprocess.SubprocessError) as exc:
        if _has_global_v6():
            raise OSError(f"IPv6 rules not applied: {exc}") from exc
        logger.info("MCP egress filter: no IPv6 here; IPv6 rules skipped (%s)", exc)


def refresh() -> None:
    """Before a server starts: pick up allowed names that resolve now (a
    profile service started after the runner). A failure keeps the rules
    already in place, which still refuse private addresses."""
    if not enabled():
        return
    try:
        apply()
    except (OSError, subprocess.SubprocessError) as exc:
        logger.error(
            "MCP egress filter: refresh failed, keeping the last rules (%s)", exc
        )
