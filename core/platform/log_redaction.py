"""Redaction for values that must be named in a log line but never spelled out."""

import re
from urllib.parse import urlsplit, urlunsplit


def redact_url(url: str) -> str:
    """The URL with any userinfo (``user:password@``) removed.

    Scheme, host, port and path are kept, so the line still says where a client
    connected. A string that does not parse as a URL is replaced outright rather
    than echoed, since it may be a bare credential.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:  # IPv6 literal lost its brackets in .hostname
            host = f"[{host}]"
        netloc = f"{host}:{parts.port}" if parts.port else host
    except ValueError:
        return "<unparseable url>"
    if not parts.scheme or not netloc:
        return "<unparseable url>"
    # Query and fragment can carry tokens too (e.g. ?password=...).
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def mask_email(address: str) -> str:
    """``alice@example.com`` -> ``a***@example.com``: enough to tell addresses apart in ops."""
    local, sep, domain = address.partition("@")
    if not sep or not local:
        return "***"
    return f"{local[0]}***@{domain}"


_URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
_SUMMARY_MAX = 240


def safe_summary(text: str, limit: int = _SUMMARY_MAX) -> str:
    """An error message fit for a log line, a stored error or the UI: one line,
    any URL without its credentials, query or fragment, at most ``limit`` chars."""
    text = _URL.sub(lambda m: redact_url(m.group(0)), text)
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
