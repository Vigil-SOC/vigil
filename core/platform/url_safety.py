from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple
from urllib.parse import urlparse, urlsplit, urlunparse

# Hosts we trust unconditionally — official public LLM provider APIs.
# Anything not in this set is treated as a custom URL and is only
# allowed when ``allow_custom=True`` AND none of its resolved IPs are
# in a blocked range.
DEFAULT_ALLOWED_PROVIDER_HOSTS = frozenset(
    {
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
    }
)


class UrlSafetyError(ValueError):
    """Raised when a URL fails safety validation."""


@dataclass(frozen=True)
class SafeUrl:
    """A URL that has passed validation.

    ``sanitized`` is the URL with userinfo, query string, and fragment
    stripped — callers should use this rather than the original. The
    caller is still responsible for appending fixed paths (e.g.
    ``/models``) on top of ``sanitized``.

    ``is_allowlisted_host`` lets the caller decide whether to forward
    sensitive headers (e.g. a bearer token): only forward to known
    hosts so user-supplied credentials never leak to attacker-chosen
    destinations.
    """

    sanitized: str
    host: str
    port: int
    scheme: str
    is_allowlisted_host: bool


def _resolve_host(host: str) -> Iterable[str]:
    """Resolve a hostname (or IP literal) to one or more IPs.

    Returns an iterable of stringified addresses. Raises
    ``UrlSafetyError`` if the host cannot be resolved.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise UrlSafetyError(f"could not resolve host: {host}") from exc
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.add(addr)
            yield addr


def _is_blocked_ip(ip_str: str) -> Tuple[bool, str]:
    """Return ``(blocked, reason)``.

    Blocks all loopback / private / link-local / multicast / reserved /
    unspecified ranges plus the AWS/GCP/Azure metadata service IP.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"unparseable IP: {ip_str}"

    # Collapse an IPv4-mapped IPv6 literal (e.g. ::ffff:169.254.169.254) to
    # its embedded IPv4 before classifying: on Linux it connects as real
    # IPv4, so it must face the same range/metadata checks as the bare v4.
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped

    if str(ip) in ("169.254.169.254", "fd00:ec2::254"):
        return True, "cloud metadata address"
    if ip.is_loopback:
        return True, "loopback address"
    if ip.is_private:
        return True, "private address"
    if ip.is_link_local:
        return True, "link-local address"
    if ip.is_multicast:
        return True, "multicast address"
    if ip.is_reserved:
        return True, "reserved address"
    if ip.is_unspecified:
        return True, "unspecified address"
    return False, ""


def validate_provider_url(
    url: str,
    *,
    allow_custom: bool = True,
    allow_loopback: bool = False,
    allowed_hosts: Iterable[str] = DEFAULT_ALLOWED_PROVIDER_HOSTS,
    allowed_schemes: Iterable[str] = ("http", "https"),
) -> SafeUrl:
    """Validate a user-supplied provider URL and return a sanitized form.

    Raises ``UrlSafetyError`` if the URL is malformed, uses a disallowed
    scheme, contains userinfo or a fragment, resolves to a blocked IP
    range, or (when ``allow_custom=False``) is not in ``allowed_hosts``.

    The returned ``sanitized`` URL has its userinfo, query string, and
    fragment removed. Callers should append fixed provider paths
    (``/models``, ``/api/tags``, ...) onto ``sanitized`` rather than
    onto the original input.

    ``allow_loopback=True`` permits a self-hosted provider on a
    loopback/private/link-local address (the cloud-metadata IP stays
    blocked). Pass it only for an admin-gated, provider-type-scoped call.
    """
    if not url or not isinstance(url, str):
        raise UrlSafetyError("url is required")

    parsed = urlparse(url.strip())

    if parsed.scheme not in set(allowed_schemes):
        raise UrlSafetyError(f"scheme not allowed: {parsed.scheme or '(missing)'}")

    if not parsed.hostname:
        raise UrlSafetyError("url is missing a host")

    if parsed.username or parsed.password:
        raise UrlSafetyError("url must not include userinfo")

    if parsed.fragment:
        raise UrlSafetyError("url must not include a fragment")

    host = parsed.hostname.lower()
    allowed_set = {h.lower() for h in allowed_hosts}
    is_allowlisted = host in allowed_set

    # Public-allowlist hosts skip DNS-based blocking — the host name
    # itself is the trust anchor. (We still strip userinfo and query
    # string below.) Anything else requires both ``allow_custom`` and
    # passing the IP-range check.
    if not is_allowlisted:
        if not allow_custom:
            raise UrlSafetyError(f"host not in allowlist: {host}")

        for addr in _resolve_host(host):
            blocked, reason = _is_blocked_ip(addr)
            # allow_loopback opts a self-hosted provider (Ollama, vLLM,
            # LM Studio on localhost / the LAN) past the loopback/private/
            # link-local block, but the cloud-metadata address — the actual
            # SSRF target — stays blocked regardless.
            if blocked and allow_loopback and reason != "cloud metadata address":
                continue
            if blocked:
                raise UrlSafetyError(f"resolved address {addr} is disallowed: {reason}")

    # Reconstruct a sanitized URL (no userinfo, no query, no fragment).
    # Keep the path so the caller can use the original base path; we
    # strip the query string explicitly because the disclosure showed
    # that ``base_url=http://x/foo?proof=`` produced a request to
    # ``/foo?proof=/models`` after the appended ``/models``.
    sanitized = urlunparse(
        (
            parsed.scheme,
            parsed.netloc.split("@")[-1],  # drop userinfo if anything slipped through
            parsed.path or "",
            "",  # params
            "",  # query
            "",  # fragment
        )
    )

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    return SafeUrl(
        sanitized=sanitized,
        host=host,
        port=port,
        scheme=parsed.scheme,
        is_allowlisted_host=is_allowlisted,
    )


_SELF_HOSTED_REASONS = frozenset(
    {"loopback address", "private address", "link-local address"}
)


def destination_refusal(url: str) -> Optional[str]:
    """Why an integration may not connect to ``url``, or None.

    The ``allow_loopback=True`` policy without its URL-shape rules: a self-hosted
    service on a loopback/private/link-local address is fine, the cloud-metadata
    address is not. A host that does not resolve here passes (a proxy may
    resolve it); the connection itself then fails or goes through the proxy.
    """
    try:
        host = urlsplit(str(url).strip()).hostname
        addrs = list(_resolve_host(host)) if host else []
    except ValueError:  # UrlSafetyError, a bad IPv6 literal, an IDNA error
        return None
    for addr in addrs:
        blocked, reason = _is_blocked_ip(addr)
        if blocked and reason not in _SELF_HOSTED_REASONS:
            return f"{host} resolves to {addr}, a disallowed {reason}"
    return None


def refuse_destination(url: str) -> None:
    """Raise ``UrlSafetyError`` when :func:`destination_refusal` has a reason."""
    if reason := destination_refusal(url):
        raise UrlSafetyError(reason)


def guard_request(request) -> None:
    """httpx ``request`` event hook: every request, redirect hops included."""
    refuse_destination(str(request.url))


async def guard_request_async(request) -> None:
    """``guard_request`` for an AsyncClient, resolving off the event loop."""
    await asyncio.to_thread(refuse_destination, str(request.url))


def refuse_non_public(url: str) -> None:
    """Raise ``UrlSafetyError`` unless every address ``url``'s host resolves to
    is public. Stricter than :func:`refuse_destination`: no self-hosted
    allowance, and a host that does not resolve is refused."""
    public_addresses(urlsplit(str(url).strip()).hostname or "")


def public_addresses(host: str) -> list:
    """Every address ``host`` resolves to, when all are public; else raises
    ``UrlSafetyError``. Shared address space (100.64.0.0/10, where some clouds
    keep their metadata service) and anything else not global is refused."""
    if not host:
        raise UrlSafetyError("url is missing a host")
    addrs = list(_resolve_host(host))
    for addr in addrs:
        blocked, reason = _is_blocked_ip(addr)
        if not blocked and not ipaddress.ip_address(addr).is_global:
            blocked, reason = True, "non-public address"
        if blocked:
            raise UrlSafetyError(f"resolved address {addr} is disallowed: {reason}")
    return addrs


async def guard_public_request_async(request) -> None:
    """httpx ``request`` hook for an AsyncClient that may reach public hosts only."""
    await asyncio.to_thread(refuse_non_public, str(request.url))
