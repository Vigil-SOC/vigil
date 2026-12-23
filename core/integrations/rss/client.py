"""One read of a public RSS 2.0 or Atom feed, and the checks on its settings.

Shared by the collector (``services/api/rss_facts.py``) and Test. Feed text is
the publisher's: a failure names a class, never what the feed said. Only public
https destinations are reached, checked at save and again on every request.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import re
import xml.etree.ElementTree as ET  # nosec B405 - DTDs are refused before parsing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import httpx

from core.platform.url_safety import (
    UrlSafetyError,
    guard_public_request_async,
    public_addresses,
    validate_provider_url,
)
from core.time import utcnow

MIN_INTERVAL = 300
DEFAULT_INTERVAL = 900
MAX_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 500
TIMEOUT = 10.0
MAX_RETRY_AFTER = 6 * 3600
TITLE_MAX = 300
SUMMARY_MAX = 2000
LINK_MAX = 2048
KEY_MAX = 512
VALIDATOR_MAX = 256

ATOM = "{http://www.w3.org/2005/Atom}"
_TAG = re.compile(r"<[^>]*>")
_SPACE = re.compile(r"\s+")


class RssError(Exception):
    """A read that failed; ``error_kind`` is what ``kind_of`` reports."""

    def __init__(self, message: str, kind: str = "unknown", retry_after: int = 0):
        super().__init__(message)
        self.error_kind = kind
        self.retry_after = retry_after


@dataclass
class Feed:
    format: str  # "rss" or "atom"
    title: str
    entries: List[Dict[str, Any]] = field(default_factory=list)
    etag: Optional[str] = None
    last_modified: Optional[str] = None


def interval_of(config: Mapping[str, Any]) -> int:
    return max(MIN_INTERVAL, config.get("interval_seconds") or DEFAULT_INTERVAL)


def refusal(config: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """The field these settings cannot be saved for and why, or None."""
    url = str(config.get("url") or "").strip()
    if url:
        try:
            validate_provider_url(url, allowed_schemes=("https",))
            public_addresses(urlsplit(url).hostname or "")
        except UrlSafetyError as exc:
            return (
                "url",
                f"RSS: the URL is refused ({exc}). Use a public https feed URL.",
            )
    interval = config.get("interval_seconds")
    if interval not in (None, "") and (
        not str(interval).lstrip("-").isdigit() or int(interval) < MIN_INTERVAL
    ):
        return (
            "interval_seconds",
            f"RSS: the interval is at least {MIN_INTERVAL} seconds.",
        )
    return None


def _retry_after(value: Optional[str]) -> int:
    """Seconds a Retry-After header asks for, bounded; 0 when absent or unreadable."""
    if not value:
        return 0
    value = value.strip()
    if value.isdigit():
        seconds = int(value)
    else:
        try:
            at = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return 0
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        seconds = int((at - datetime.now(timezone.utc)).total_seconds())
    return max(0, min(seconds, MAX_RETRY_AFTER))


def _validator(value: Optional[str]) -> Optional[str]:
    # Kept only when it is short printable ASCII: it is sent back as a header.
    if (
        value
        and len(value) <= VALIDATOR_MAX
        and value.isascii()
        and value.isprintable()
    ):
        return value
    return None


async def _fetch(
    url: str, etag: Optional[str], last_modified: Optional[str]
) -> Optional[Feed]:
    # identity: a compressed body would be measured only after it is inflated.
    headers = {
        "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8",
        "Accept-Encoding": "identity",
        "User-Agent": "Vigil-RSS/1",
    }
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    # Connect to the address that was checked, not to a second resolution of
    # the name (DNS rebinding); TLS still verifies the certificate for the name.
    parts = urlsplit(url)
    host = (parts.hostname or "").encode("idna").decode()
    addr = (await asyncio.to_thread(public_addresses, host))[0]
    pinned = urlunsplit(
        (
            parts.scheme,
            (f"[{addr}]" if ":" in addr else addr)
            + (f":{parts.port}" if parts.port else ""),
            parts.path,
            parts.query,
            "",
        )
    )
    headers["Host"] = host + (f":{parts.port}" if parts.port else "")
    body = bytearray()
    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        follow_redirects=False,
        event_hooks={"request": [guard_public_request_async]},
    ) as client:
        async with client.stream(
            "GET", pinned, headers=headers, extensions={"sni_hostname": host}
        ) as resp:
            status = resp.status_code
            if status == 304:
                return None
            if status != 200:
                if 300 <= status < 400:
                    raise RssError(
                        f"the feed answered HTTP {status}, a redirect, which is "
                        "not followed; save the URL it moved to",
                        "config",
                    )
                kind = {401: "auth", 403: "auth", 429: "quota"}.get(
                    status, "upstream" if status >= 500 else "config"
                )
                wait = (
                    _retry_after(resp.headers.get("retry-after"))
                    if status in (429, 503)
                    else 0
                )
                raise RssError(f"the feed answered HTTP {status}", kind, wait)
            if resp.headers.get("content-encoding", "identity").lower() != "identity":
                raise RssError("the response is compressed", "upstream")
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise RssError("the response is over 2 MiB", "upstream")
            etag_out = _validator(resp.headers.get("etag"))
            modified_out = _validator(resp.headers.get("last-modified"))
    feed = await asyncio.to_thread(parse, bytes(body))
    feed.etag, feed.last_modified = etag_out, modified_out
    return feed


def _text(value: Optional[str], limit: int) -> str:
    """Plain text: markup stripped, entities decoded, whitespace folded, clipped."""
    if not value:
        return ""
    text = _TAG.sub(" ", html.unescape(_TAG.sub(" ", value)))
    text = _SPACE.sub(" ", text.replace("\x00", "")).strip()
    return text[:limit]


def _link(value: Optional[str]) -> Optional[str]:
    """An absolute http(s) link, normalized; None for anything else."""
    value = (value or "").strip()
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    link = urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, "")
    )
    return link if len(link) <= LINK_MAX else None


def _when(value: Optional[str], atom: bool) -> Optional[datetime]:
    """The publisher's date as naive UTC; None when missing, unreadable or in the future."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        at = (
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            if atom
            else parsedate_to_datetime(value)
        )
    except (TypeError, ValueError, IndexError):
        return None
    if at.tzinfo is not None:
        at = at.astimezone(timezone.utc).replace(tzinfo=None)
    if at.year < 1990 or at > utcnow() + timedelta(days=2):
        return None
    return at


def _key(ident: Optional[str], link: Optional[str], title: str, published) -> str:
    """GUID or Atom id, then the normalized link, then a hash of title and date."""
    key = (ident or "").strip() or link
    if not key:
        key = (
            "sha256:"
            + hashlib.sha256(
                f"{title}\n{published.isoformat() if published else ''}".encode()
            ).hexdigest()
        )
    if len(key) > KEY_MAX:
        key = "sha256:" + hashlib.sha256(key.encode()).hexdigest()
    return key


def _child(node: ET.Element, tag: str) -> Optional[str]:
    found = node.find(tag)
    return "".join(found.itertext()) if found is not None else None


def _atom_link(entry: ET.Element) -> Optional[str]:
    for link in entry.findall(f"{ATOM}link"):
        if link.get("rel", "alternate") == "alternate" and link.get("href"):
            return link.get("href")
    return None


def parse(body: bytes) -> Feed:
    """The feed's title and entries. Refuses a DTD (so no entity can be
    declared or fetched) and any encoding a byte check cannot see through."""
    if b"\x00" in body or body.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise RssError("the feed is not in an ASCII-compatible encoding", "upstream")
    lowered = body.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise RssError("the feed declares a DTD, which is refused", "upstream")
    try:
        root = ET.fromstring(body)  # nosec B314 - no DTD can reach the parser
    except ET.ParseError as exc:
        raise RssError("the response is not well-formed XML", "upstream") from exc

    entries: List[Dict[str, Any]] = []
    if root.tag == "rss" and (channel := root.find("channel")) is not None:
        fmt, title = "rss", _child(channel, "title")
        for item in channel.findall("item")[:MAX_ENTRIES]:
            link = _link(_child(item, "link"))
            published = _when(_child(item, "pubDate"), atom=False)
            item_title = _text(_child(item, "title"), TITLE_MAX)
            entries.append(
                {
                    "entry_key": _key(
                        _child(item, "guid"), link, item_title, published
                    ),
                    "title": item_title,
                    "link": link,
                    "summary": _text(_child(item, "description"), SUMMARY_MAX),
                    "published_at": published,
                }
            )
    elif root.tag == f"{ATOM}feed":
        fmt, title = "atom", _child(root, f"{ATOM}title")
        for entry in root.findall(f"{ATOM}entry")[:MAX_ENTRIES]:
            link = _link(_atom_link(entry))
            published = _when(
                _child(entry, f"{ATOM}published") or _child(entry, f"{ATOM}updated"),
                atom=True,
            )
            entry_title = _text(_child(entry, f"{ATOM}title"), TITLE_MAX)
            summary = _child(entry, f"{ATOM}summary") or _child(entry, f"{ATOM}content")
            entries.append(
                {
                    "entry_key": _key(
                        _child(entry, f"{ATOM}id"), link, entry_title, published
                    ),
                    "title": entry_title,
                    "link": link,
                    "summary": _text(summary, SUMMARY_MAX),
                    "published_at": published,
                }
            )
    else:
        raise RssError("the response is neither RSS 2.0 nor Atom", "upstream")
    # One row per key: a feed that repeats a GUID keeps its first entry.
    seen: set = set()
    unique = [
        e for e in entries if not (e["entry_key"] in seen or seen.add(e["entry_key"]))
    ]
    return Feed(fmt, _text(title, TITLE_MAX), unique)


async def _get(url: str, etag: Optional[str], last_modified: Optional[str]):
    try:
        await asyncio.to_thread(validate_provider_url, url, allowed_schemes=("https",))
        return await _fetch(url, etag, last_modified)
    except UrlSafetyError as exc:
        raise RssError(f"the URL is refused ({exc})", "config") from exc


async def read(
    config: Mapping[str, Any],
    etag: Optional[str] = None,
    last_modified: Optional[str] = None,
) -> Optional[Feed]:
    """The feed at the saved URL, or None when it answered 304 to the validators.
    Raises ``RssError`` or an ``httpx`` error. One 10 s bound over the address
    check, the read and the parse."""
    url = str(config.get("url") or "").strip()
    return await asyncio.wait_for(_get(url, etag, last_modified), TIMEOUT)
