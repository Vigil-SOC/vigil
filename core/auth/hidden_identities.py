"""Hidden identities (#6994, epic #6988): the one place a reply is hidden.

A person whose role lacks ``entities.clear`` reads a covered route's reply with
each real identity value swapped for a pseudonym: ``USER-3FJ8P2LA (privileged
user account)``, ``HOST-91C2VW0E (laptop computer)``, ``internal · servers ·
IP-7KQ2M9XD``, ``EMAIL-3FJ8P2LA@contoso.com``. The raw vendor event
(``source_evidence``) is replaced whole. Agents never come through here: tool
execution reads real values (``/internal/tools/invoke`` is never gated).

:func:`hide` runs once on a finished JSON body, at the reply edge
(``services/api/middleware/hidden_identities.py``); handlers never call it. The
one exception is :func:`replacer`, for a STIX builder that must drop what the
edge would rewrite. In
order, it collects the body's known values (each entity-context-shaped dict, as
``CONTEXT_LISTS``/``CONTEXT_SCALARS`` and ``SUMMARY_KEYS`` spell it, and identity
enrichment's names, title and manager), then rewrites every string and key in
one pass: every email's local part, known values, internal IPs, the path and
query of an internal URL, each also within a URL-encoded run (``CORP%5Cjsmith``).
Also by pattern: the name in a user profile path, account SIDs, MAC addresses, an
AWS ARN's account and IAM names, an Azure subscription ID; and an E.164 phone
number held by a phone-named field. EDR device IDs, cities, coordinates and a flat
import's ``raw_features`` are hidden by field name (#7131). Any error
propagates, and the caller refuses the reply: it is never sent raw.

A pseudonym is an HMAC-SHA256 of the value's Entity Key under the ``pseudonym``
key, cut to 40 bits: 8 base32 characters. A user's linked identities hash their
link's canonical key, so a UPN and an email share one. Nothing is stored or
cached; rotating the key (``python -m core.auth.key_ring rotate pseudonym``)
gives every value a new pseudonym.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import quote, unquote

from core.auth import key_ring
from core.cases.linked_entities import ENTITY_KEYS, SUMMARY_KEYS
from core.memory.entity_keys import entity_key, is_internal_address
from core.storage.defang import defang
from core.storage.entity_context import CONTEXT_LISTS, CONTEXT_SCALARS

PURPOSE = "pseudonym"
# The install setting "Hide identities in shared channels" (#7122): a system_config
# row, ``{"enabled": bool}``. No row means on; an upgrade writes an explicit off row.
SHARED_CHANNELS_KEY = "hidden_identities.shared_channels"
UNCHECKED = "hidden: couldn't be checked"
EVIDENCE_HIDDEN = "The raw source event is hidden: your role hides identities."
NO_DIRECTORY = "account, no directory data"
NO_SITE = "host, no site data"

# Typed Entity Key fields (`type:value`) collected and rewritten verbatim by kind.
_ENTITY_KEY_FIELDS = ("entity_key", "entity_keys", "subjects")
# Kinds hidden by name: the entity context's fields of these kinds, by every
# spelling the two existing maps know. IPs and emails are hidden by pattern.
_KINDS = ("user", "host", "email")
_SUMMARY_KIND = {"users": "user", "hosts": "host", "emails": "email"}
_FIELDS: Dict[str, str] = {
    **{n: k for k, names, _ in CONTEXT_LISTS if k in _KINDS for n in names},
    **{n: k for k, n, _ in CONTEXT_SCALARS if k in _KINDS},
    **{
        n: _SUMMARY_KIND[s]
        for s, names in SUMMARY_KEYS.items()
        if s in _SUMMARY_KIND
        for n in names
    },
    **{n: ("host" if n.startswith("host") else "user") for n in ENTITY_KEYS},
}
# Identity enrichment (entity_facts.FactRead.stored): fields naming the subject,
# its manager, and its title. The rest of a fact row is attribute, not name.
_FACT_NAMES = (
    "display name",
    "first name",
    "last name",
    "user principal name",
    "login",
)
_FACT_MANAGER = "manager"
_FACT_TITLE = "title"
TITLE_HIDDEN = "[job title hidden]"
CITY_HIDDEN = "[city hidden]"
COORD_HIDDEN = "[coordinates hidden]"
PATH_HIDDEN = "[path hidden]"
# Fields hidden by literal name, beyond the entity context's: an EDR device ID
# (a known value, so the same ID in prose is replaced too), a city (likewise) and
# a coordinate (whole). Country and region stay readable. Not `agent_id`: that is
# Vigil's own agent.
_DEVICE_FIELDS = ("device_id", "machine_id", "machineId", "mdeDeviceId", "aid")
_CITY_FIELDS = ("city",)
_COORD_FIELDS = ("lat", "lon", "latitude", "longitude")
# The raw imported row, hidden whole like the raw event (ingestion_service).
_RAW_ROW = "raw_features"

# Defanged spellings a pattern also takes: entity_keys' defang undoes them.
_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\})"
_AT = r"(?:@|\[@\]|\[at\]|\(at\))"
_EMAIL = rf"(?<![\w.%+'-])[\w.%+'-]+{_AT}[a-z0-9-]+(?:{_DOT}[a-z0-9-]+)+"
# No digit, dot or colon may touch an address, but `_` may: `ip_10.0.0.5` is an
# enrichment key.
_IPV4 = rf"(?<![\d.])\d{{1,3}}(?:{_DOT}\d{{1,3}}){{3}}(?!\d|\.\d)"
_EMAIL_WHOLE = re.compile(_EMAIL, re.IGNORECASE)
# May follow a colon (`ip:fd00::5`): a candidate that does not parse is retried
# from each colon in it (``ip``). `[:]` is a defanged colon.
_COLON = r"(?::|\[:\])"
_IPV6 = rf"(?<![0-9a-z])(?:[0-9a-f]{{0,4}}{_COLON}){{2,7}}(?:\d{{1,3}}(?:\.\d{{1,3}}){{3}}|[0-9a-f]{{0,4}})(?:%\w+)?(?![0-9a-z:])"
# A MAC address: colon, hyphen or Cisco-dotted. It must come before `_IPV6` in the
# pattern, which would take a colon-separated one and give it back unchanged.
_MAC = (
    r"(?<![0-9a-z])(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})"
    r"(?![0-9a-z]|[:-][0-9a-f])"
)
# An account SID (domain or local), never a well-known one (S-1-5-18).
_SID = r"(?<![0-9a-z-])S-1-5-21-\d+-\d+-\d+-\d+(?![0-9a-z]|-\d)"
# A user profile path: only the name is hidden. Not the built-in profiles.
_SEP = r"[\\/]{1,2}"
_PROFILE = (
    rf"(?P<profile>(?:[a-z]:{_SEP}users{_SEP}|(?<![\w.~%-]){_SEP}(?:users|home){_SEP})"
    r"(?!(?:public|default|all users|shared)(?![\w.$~-]))(?P<pname>[\w.$~-]+)(?=[\\/]))"
)
# An AWS ARN holding a 12-digit account: the account, and the name of an IAM user
# or an assumed role's session, are hidden; role names and the rest stay.
_ARN = (
    r"(?P<arn>(?<![0-9a-z])arn:aws[\w-]*:[\w-]*:[\w-]*:(?P<acct>\d{12})(?!\d)"
    r"(?::(?P<res>(?:[\w+=.@/:-]*[\w+=@/-])?))?)"
)
_ARN_NAME = re.compile(
    r"^(user/(?:[^/]+/)*|assumed-role/[^/]+/)([^/]+)$", re.IGNORECASE
)
# The GUID of an Azure subscription in a resource ID.
_SUBSCRIPTION = (
    r"(?<=/subscriptions/)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![\w-])"
)
# A phone number is hidden only as the value of a field named for one.
_PHONE = re.compile(r"\+[1-9]\d{6,14}")
_PHONE_FIELD = ("phone", "mobile")
# An IPv4 address written for reverse DNS: 5.0.168.192.in-addr.arpa.
_RDNS = rf"(?<![\d.])\d{{1,3}}(?:{_DOT}\d{{1,3}}){{3}}{_DOT}in-addr{_DOT}arpa"
# A coordinate written as JSON text (a tool result's rows, inside a string).
_COORD = r'"(?:lat|lon|latitude|longitude)"\s*:\s*"?-?\d+(?:\.\d+)?(?:e[+-]?\d+)?"?'
_WORD = r"(?<![a-z0-9_])"
_END = r"(?![a-z0-9_])"
_MAX_KNOWN = 256  # longer prose matches are not attempted; structured fields still are
# A run of URL characters holding at least one %XX escape: `CORP%5Cjsmith`. Only
# from a run's start, so a long run with no escape is scanned once, not per offset.
_URL_CHAR = r"(?:[\w.~+\-]|%[0-9a-f]{2})"
_PERCENT = re.compile(
    rf"(?<![\w.~+\-]){_URL_CHAR}*%[0-9a-f]{{2}}{_URL_CHAR}*", re.IGNORECASE
)
# A URL: scheme (`hxxp`, `[:]` defanged), authority, and from the first / ? # on,
# its path, query and fragment.
_URL = re.compile(
    r"(?<![a-z0-9])(?P<head>h(?:tt|xx)ps?(?::|\[:\])//)(?P<auth>[^\s/?#\"'<>\\]+)"
    r"(?P<tail>[/?#][^\s\"'<>]*)?",
    re.IGNORECASE,
)
_TRAIL = ".,;:!)]}"  # prose punctuation after a URL is not part of it


def token(key: str, salt: str = "") -> str:
    """The 8-character pseudonym token of an Entity Key. A per-report ``salt``
    gives that report its own pseudonyms, unlinkable to any other's."""
    secret = key_ring.current(PURPOSE).secret
    digest = hmac.new(secret, (salt + key).encode(), hashlib.sha256).digest()[:5]
    return base64.b32encode(digest).decode()


def _words(name: str) -> str:
    """A declared role's name as words: ``LaptopComputer`` -> ``laptop computer``."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name)).strip().lower()


def _norm(text: str) -> str:
    return defang(text).strip().lower()


def _trie(values: Iterable[str]) -> str:
    """One regex matching any of ``values`` (lowercased), longest first, as a trie
    so a page of findings is one scan rather than one per value."""
    root: Dict[str, Any] = {}
    for value in values:
        node = root
        for ch in value:
            node = node.setdefault(ch, {})
        node[""] = {}

    def char(ch: str) -> str:
        return _DOT if ch == "." else _AT if ch == "@" else re.escape(ch)

    def build(node: Dict[str, Any]) -> str:
        alts = [char(c) + build(n) for c, n in sorted(node.items()) if c]
        if not alts:
            return ""
        group = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{group})?" if "" in node else group

    return build(root)


class _Hider:
    def __init__(self, all_ips: bool = False, salt: str = "") -> None:
        self.all_ips = all_ips
        self.salt = salt
        self.known: Dict[str, Tuple[str, str]] = {}  # normalised value -> (kind, key)
        self.facts: Dict[str, Dict[str, Any]] = {}  # entity key -> enrichment fields
        self.titles: set = set()
        self.prose_emails: set = set()
        self.originals: Dict[str, str] = {}  # normalised value, email key -> as written
        self.canonical: Dict[str, str] = {}
        self.cache: Dict[Tuple[str, str], str] = {}
        self.pattern: Optional[re.Pattern[str]] = None

    # ---- known values ---------------------------------------------------
    def _know(self, kind: str, value: Any, subject: Optional[str] = None) -> None:
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or not item.strip():
                continue
            key = subject or entity_key(kind, item)
            if not key:
                continue
            self.known.setdefault(_norm(item), (kind, key))
            # The same text inside a JSON string (an export's `content`).
            if "\\" in item:
                doubled = _norm(item.replace("\\", "\\\\"))
                self.known.setdefault(doubled, (kind, key))
                self.originals.setdefault(doubled, item.strip())
            self.originals.setdefault(_norm(item), item.strip())
            # DOMAIN\user: the bare account, written alone in prose, is hidden
            # too, under its own key so it reads the same on every page.
            if kind == "user" and "\\" in item:
                bare = item.rsplit("\\", 1)[1]
                if entity_key(kind, bare):
                    self.known.setdefault(_norm(bare), (kind, entity_key(kind, bare)))
                    self.originals.setdefault(_norm(bare), bare.strip())

    def _know_keys(self, value: Any) -> None:
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or ":" not in item:
                continue
            kind, _, raw = item.partition(":")
            kind = kind.strip().lower()
            if kind in _KINDS and raw.strip():
                self._know(kind, raw)

    def _know_phones(self, value: Any) -> None:
        """An E.164 number in a phone-named field is known, so the same number in
        a title or description of this reply is hidden too."""
        items = value if isinstance(value, list) else [value]
        self._know(
            "phone",
            [v for v in items if isinstance(v, str) and _PHONE.fullmatch(v.strip())],
        )

    def collect(self, node: Any) -> None:
        if isinstance(node, str):
            # Emails written only in prose still take their link's pseudonym.
            for m in _EMAIL_WHOLE.finditer(node) if "@" in node or "at" in node else ():
                key = self._email_key(m.group(0))
                self.prose_emails.add(key)
                self.originals.setdefault(key, m.group(0))
            return
        if isinstance(node, list):
            for item in node:
                self.collect(item)
            return
        if not isinstance(node, dict):
            return
        for name, kind in _FIELDS.items():
            if name in node:
                self._know(kind, node[name])
        for name in _ENTITY_KEY_FIELDS:
            if name in node:
                self._know_keys(node[name])
        for names, kind in ((_DEVICE_FIELDS, "device"), (_CITY_FIELDS, "city")):
            for name in names:
                if name in node:
                    self._know(kind, node[name])
        entity, fields = node.get("entity"), node.get("fields")
        if isinstance(entity, str) and ":" in entity and isinstance(fields, dict):
            kind = entity.partition(":")[0]
            key = entity_key(kind, entity.partition(":")[2])
            if kind in _KINDS and key:
                self.facts.setdefault(key, fields)
                self._know(kind, entity.partition(":")[2], key)
                for name in _FACT_NAMES:
                    self._know(kind, fields.get(name), key)
                self._know("user", fields.get(_FACT_MANAGER))
                title = fields.get(_FACT_TITLE)
                if isinstance(title, str) and title.strip():
                    self.titles.add(_norm(title))
        for name, value in node.items():
            if isinstance(name, str) and any(f in name.lower() for f in _PHONE_FIELD):
                self._know_phones(value)
            if name not in ("source_evidence", _RAW_ROW):
                self.collect(name)
                self.collect(value)

    def link(self) -> None:
        """Each user and email key's canonical key: the least of it and the keys
        directly linked to it. Its own links only, so a value reads the same
        whatever else is on the page."""
        from core.memory.entity_links import linked

        keys = {
            k for _, k in self.known.values() if k.split(":", 1)[0] in ("user", "email")
        } | self.prose_emails
        self.canonical = {k: k for k in keys}
        for link in linked(keys, now_only=True) if keys else []:
            key, other = link["key"], link["linked_key"]
            if link["refused"] is None and other.split(":", 1)[0] in ("user", "email"):
                self.canonical[key] = min(self.canonical.get(key, key), other)

    def compile(self) -> None:
        values = [v for v in [*self.known, *self.titles] if 3 <= len(v) <= _MAX_KNOWN]
        known = _WORD + "(?:" + _trie(values) + ")" + _END if values else r"(?!x)x"
        self.pattern = re.compile(
            f"(?P<email>{_EMAIL})|{_ARN}|{_PROFILE}|(?P<sid>{_SID})|(?P<mac>{_MAC})"
            f"|(?P<sub>{_SUBSCRIPTION})|(?P<known>{known})|(?P<rdns>{_RDNS})"
            f"|(?P<ipv4>{_IPV4})|(?P<ipv6>{_IPV6})|(?P<coord>{_COORD})",
            re.IGNORECASE,
        )

    # ---- pseudonyms -----------------------------------------------------
    def _tok(self, key: str) -> str:
        return token(self.canonical.get(key, key), self.salt)

    def _site(self, key: str) -> List[Dict[str, Any]]:
        from core import site

        return site.match([key])

    def pseudonym(self, kind: str, key: str) -> str:
        memo = ("subject", kind + "\0" + key)
        if memo not in self.cache:
            self.cache[memo] = self.user(key) if kind == "user" else self.host(key)
        return self.cache[memo]

    def user(self, key: str) -> str:
        # Declared role, then directory role, then user type, then account state.
        facts = self.facts.get(key) or {}
        directory = facts.get("directory roles")
        if isinstance(directory, list):
            directory = directory[0] if directory else None
        user_type, account = facts.get("user type"), facts.get("account")
        attr = next(
            (
                a
                for a in (
                    *(
                        _words(m["name"])
                        for m in self._site(key)
                        if m["kind"] == "roles"
                    ),
                    directory and str(directory),
                    user_type and f"{str(user_type).lower()} account",
                    account and f"{account} account",
                )
                if a
            ),
            NO_DIRECTORY,
        )
        return f"USER-{self._tok(key)} ({attr})"

    def host(self, key: str) -> str:
        found = self._site(key)
        roles = [m["name"] for m in found if m["kind"] == "roles"]
        jewel = any(m["kind"] == "crown_jewels" for m in found)
        zones = [m["name"] for m in found if m["kind"] == "zones"]
        attr = ", ".join(
            [
                *([_words(roles[0])] if roles else []),
                *(["crown jewel"] if jewel else []),
                *zones[:1],
            ]
        )
        return f"HOST-{self._tok(key)} ({attr or NO_SITE})"

    def ip(self, text: str) -> Optional[str]:
        """The pseudonym of an internal address (any address with ``all_ips``);
        None for any other text, and for loopback, link-local and multicast."""
        text = defang(text)
        try:
            ip = ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            # `src:fd00::5` matched whole: retry from each colon in it.
            for at in (i for i, ch in enumerate(text) if ch == ":"):
                if out := self.ip(text[at + 1 :]):
                    return text[: at + 1] + out
            return None
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return None
        key = f"ip:{ip.compressed}"
        found = self._site(key)
        declared = any(
            m["kind"] == "zones" or str(m["selector"]).startswith("cidr:")
            for m in found
        )
        internal = is_internal_address(ip) or declared
        if self.all_ips:  # no zone or role words: they spell out the network layout
            return (
                f"{'internal' if internal else 'external'} · IP-{token(key, self.salt)}"
            )
        if not internal:
            return None
        zone = next((m["name"] for m in found if m["kind"] == "zones"), None)
        role = next((_words(m["name"]) for m in found if m["kind"] == "roles"), None)
        where = zone or role
        return " · ".join(
            ["internal", *([where] if where else []), f"IP-{token(key, self.salt)}"]
        )

    def email(self, text: str) -> str:
        """Every email's local part is hidden; its domain stays readable."""
        at = re.search(_AT, text, re.IGNORECASE)
        if not at:  # an emails field holding no address: hidden whole
            return f"EMAIL-{self._tok(entity_key('email', text))}"
        return f"EMAIL-{self._tok(self._email_key(text))}@{defang(text[at.end():])}"

    @staticmethod
    def _email_key(text: str) -> str:
        at = re.search(_AT, text, re.IGNORECASE)
        if not at:
            return entity_key("email", text)
        return entity_key("email", f"{text[: at.start()]}@{defang(text[at.end():])}")

    def _who(self, name: str) -> str:
        """An account name written in a path or ARN: an address reads as an email,
        any other as that user, as it reads elsewhere."""
        if _EMAIL_WHOLE.fullmatch(name):
            return self.email(name)
        return self.pseudonym("user", entity_key("user", name))

    def _arn(self, m: re.Match) -> str:
        text, res = m.group(0), m.group("res")
        head = text[: m.start("acct") - m.start()]
        out = f"{head}ACCT-{self._tok(entity_key('account', m['acct']))}"
        if res is not None:
            out += ":" + _ARN_NAME.sub(lambda n: n[1] + self._who(n[2]), res)
        return out

    def exact(self, value: str) -> str:
        """A structured identity field's value, replaced whole. An address in
        any of them (a UPN) reads as an email, so it shares its link's pseudonym."""
        if _EMAIL_WHOLE.fullmatch(value.strip()):
            return self.email(value.strip())
        kind, key = self.known.get(_norm(value), ("", ""))
        if kind in ("user", "host"):
            return self.pseudonym(kind, key)
        if kind == "email":
            return f"EMAIL-{self._tok(key)}"
        if kind == "device":
            return f"DEVICE-{self._tok(key)}"
        if kind == "city":
            return CITY_HIDDEN
        return self.text(value)  # several addresses, or none: each one by pattern

    def _sub(self, match: re.Match) -> str:
        group, text = match.lastgroup or "", match.group(0)
        cached = self.cache.get((group, text))
        if cached is not None:
            return cached
        if group == "email":
            out = self.email(text)
        elif group == "arn":
            out = self._arn(match)
        elif group == "profile":  # only the name; the path stays
            at = match.start("pname") - match.start()
            name = match["pname"]
            out = text[:at] + self._who(name) + text[at + len(name) :]
        elif group == "sid":
            out = f"SID-{self._tok(entity_key('sid', text))}"
        elif group == "mac":  # one spelling, so every spelling shares a token
            hexes = re.sub(r"[^0-9a-f]", "", text.lower())
            mac = ":".join(hexes[i : i + 2] for i in range(0, 12, 2))
            out = f"MAC-{self._tok(entity_key('mac', mac))}"
        elif group == "sub":
            out = f"SUB-{self._tok(entity_key('subscription', text))}"
        elif group == "known":
            norm = _norm(text)
            kind, key = self.known.get(norm, ("", ""))
            if kind in ("user", "host"):
                out = self.pseudonym(kind, key)
            elif kind == "email":  # an email subject's name: the subject's token
                out = f"EMAIL-{self._tok(key)}"
            elif kind == "device":
                out = f"DEVICE-{self._tok(key)}"
            elif kind == "city":
                out = CITY_HIDDEN
            elif kind == "phone":
                out = f"PHONE-{self._tok(key)}"
            else:
                # A title, or a spelling the case-insensitive match took that
                # does not lower to a known value (U+017F): hidden all the same.
                out = TITLE_HIDDEN if norm in self.titles else "[hidden]"
        elif group == "coord":
            out = f'{text[: text.index(":") + 1]} "{COORD_HIDDEN}"'
        elif group == "rdns":
            parts = re.split(_DOT, text, flags=re.IGNORECASE)[:4]
            out = self.ip(".".join(reversed(parts)))
            out = f"{out} (reverse DNS)" if out else text
        else:
            out = self.ip(text) or text
        self.cache[(group, text)] = out
        return out

    def text(self, value: str) -> str:
        assert self.pattern is not None
        if "://" in value or "[:]" in value:
            value = _URL.sub(self._url, value)
        if "%" in value:  # URL-encoded runs are read decoded (#6995)
            value = _PERCENT.sub(self._encoded, value)
        return self.pattern.sub(self._sub, value)

    def _shown_host(self, host: str) -> Optional[str]:
        """The pseudonym of a URL's host when it is an internal address, a known
        host or one the site file declares; None for any other."""
        memo = ("url host", host)
        if memo not in self.cache:
            kind, key = self.known.get(_norm(host), ("", ""))
            hostkey = entity_key("host", host)
            if shown := self.ip(host):
                pass
            elif kind == "host":
                shown = self.pseudonym(kind, key)
            elif hostkey and self._site(hostkey):
                shown = self.pseudonym("host", hostkey)
            self.cache[memo] = shown or ""
        return self.cache[memo] or None

    def _url(self, match: re.Match) -> str:
        """An internal URL with its host hidden as today and everything from the
        first / ? # after it replaced by one marker. An external URL is left as
        written: the pattern pass still catches known values and emails in it."""
        auth, tail = match["auth"], match["tail"] or ""
        user, at, hostport = auth.rpartition("@")
        if hostport.startswith("["):  # [fd12::5]:443
            host, _, rest = hostport[1:].partition("]")
        else:
            host, colon, port = hostport.partition(":")
            rest = colon + port
        if not (shown := self._shown_host(host)):
            return match[0]
        path = tail.rstrip(_TRAIL)
        # The userinfo, if any, goes through the pattern pass as everything else.
        new = self.pattern.sub(self._sub, user + at) + shown + rest  # type: ignore[union-attr]
        return match["head"] + new + (PATH_HIDDEN if path else "") + tail[len(path) :]

    def _encoded(self, match: re.Match) -> str:
        """A URL-encoded run with any value in it hidden, re-encoded; untouched if
        it holds none. Decoded up to three times, for double encoding."""
        run = decoded = match.group(0)
        for _ in range(3):
            if (again := unquote(decoded)) == decoded:
                break
            decoded = again
        hidden = self.pattern.sub(self._sub, _URL.sub(self._url, decoded))  # type: ignore[union-attr]
        return run if hidden == decoded else quote(hidden, safe="")

    def rewrite(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, list):
            return [self.rewrite(item) for item in node]
        if isinstance(node, dict):
            return {self.text(str(k)): self._value(k, v) for k, v in node.items()}
        return node

    def _value(self, name: str, value: Any) -> Any:
        if name == "source_evidence" and value is not None:
            return hidden_evidence(value)
        if name == _RAW_ROW and value is not None:
            return EVIDENCE_HIDDEN
        if name in _COORD_FIELDS and isinstance(value, (str, int, float, list)):
            return value if isinstance(value, bool) else COORD_HIDDEN
        if name in (*_DEVICE_FIELDS, *_CITY_FIELDS) and isinstance(value, (str, list)):
            return self._exact_all(value)
        if name in _FIELDS and isinstance(value, (str, list)):
            return self._exact_all(value)
        if name in _ENTITY_KEY_FIELDS and isinstance(value, (str, list)):
            return self._entity_key_all(value)
        return self.rewrite(value)

    def _entity_key(self, item: str) -> str:
        if ":" in item:
            kind, _, raw = item.partition(":")
            kind_lower = kind.strip().lower()
            if kind_lower in _KINDS and raw.strip():
                return f"{kind_lower}:{self.exact(raw)}"
        return self.text(item)

    def _entity_key_all(self, value: Any) -> Any:
        items = [
            self._entity_key(v) if isinstance(v, str) else self.rewrite(v)
            for v in (value if isinstance(value, list) else [value])
        ]
        return items if isinstance(value, list) else items[0]

    def _exact_all(self, value: Any) -> Any:
        items = [
            self.exact(v) if isinstance(v, str) else self.rewrite(v)
            for v in (value if isinstance(value, list) else [value])
        ]
        return items if isinstance(value, list) else items[0]


def hidden_evidence(evidence: Any) -> Dict[str, Any]:
    """The marker that replaces a raw vendor event: the envelope's telemetry
    kind, if it names one, and nothing of the event."""
    kind = evidence.get("telemetry_kind") if isinstance(evidence, dict) else None
    return {
        "version": 1,
        "telemetry_kind": (
            kind
            if kind in ("netflow", "dns", "http_session", "generic_log")
            else "generic_log"
        ),
        "schema_id": "hidden",
        "status": "hidden",
        "provenance": "embedded",
        "hidden": EVIDENCE_HIDDEN,
    }


def hide(
    body: Any,
    known: Iterable[Any] = (),
    all_ips: Optional[bool] = None,
    salt: str = "",
) -> Any:
    """``body`` with every identity value a hidden-identity person may not see
    replaced. Raises on any error; the caller refuses the reply.

    ``all_ips`` hides external addresses too, and drops an internal one's zone
    and role words. None follows the install setting (Hide external IPs too),
    read now; True or False overrides it, for a caller that decides for itself.

    ``salt`` makes the pseudonyms this report's own (a per-report export): the
    same value reads differently under another salt. Empty, they are the install's.

    ``known`` is more of the body's world, read for known values only and never
    rewritten or returned: a chat block or stored message names no entity
    fields, so its run's tool results (:func:`call_results`) are passed here."""
    if all_ips is None:
        from core.auth import hidden_settings

        all_ips = hidden_settings.hide_external_ips()
    hider = _Hider(all_ips, salt)
    for extra in known:
        hider.collect(extra)
    hider.collect(body)
    hider.link()
    hider.compile()
    return hider.rewrite(body)


_USER_IOCS = ("user", "username")
_HOST_IOCS = ("host", "hostname")


def ioc_values(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, List[str]]]:
    """A case's own user and host IOC rows (``type``, ``value``) as the entity
    fields :meth:`_Hider.collect` knows, for ``hide(known=)``: an IOC recorded
    straight on the case has no linked alert to make its value known."""
    out: List[Dict[str, List[str]]] = []
    for row in rows:
        kind = str(row.get("type") or row.get("ioc_type") or "").lower()
        fld = (
            "usernames"
            if kind in _USER_IOCS
            else "hostnames" if kind in _HOST_IOCS else None
        )
        if fld and row.get("value"):
            out.append({fld: [str(row["value"])]})
    return out


def replacer(known: Iterable[Any] = (), all_ips: bool = False) -> Callable[[str], bool]:
    """Whether :func:`hide` with ``all_ips`` would change a value, given the
    same ``known`` values. For a handler that must leave out what the reply edge
    would rewrite (a STIX pattern turned to a pseudonym is not a pattern); the one
    allowed call to this module from a handler. ``all_ips`` matches a wall
    display, which hides every address."""
    hider = _Hider(all_ips=all_ips)
    for extra in known:
        hider.collect(extra)
    hider.link()
    hider.compile()
    return lambda value: hider.text(value) != value


def hide_in_shared_channels() -> bool:
    """Whether what Vigil sends to a shared channel hides identities. Read from the
    database on every call: the API and the daemon are separate processes, so a
    flip must reach the next send. Raises when the row can't be read."""
    from core.storage.config_service import get_config_service

    row = get_config_service().read_system_config(SHARED_CHANNELS_KEY) or {}
    return row.get("enabled") is not False


def hide_shared(fields: Any, case_id: Optional[str] = None) -> Any:
    """``fields`` as a shared channel gets them: hidden over the case's linked
    values while the setting is on, else as they are. Blocking (it reads the
    database): call it from a worker thread. Raises on any failure, and the
    caller sends nothing with values."""
    if not hide_in_shared_channels():
        return fields
    from core.cases.case_brief import linked_values

    return hide(fields, known=linked_values([case_id] if case_id else []))


# ---- the inverse: what a hidden person writes (#7124) -------------------------
# A person who reads pseudonyms writes them back: a comment naming HOST-91C2VW0E,
# a title saved unchanged. :class:`Resolver` swaps each display form :func:`hide`
# makes, of a value on the case itself, for the real value before the text is
# stored. A token naming nothing on the case, or two things, stays as typed with a
# label; it never says whether the value exists elsewhere.
UNRESOLVED = "unresolved pseudonym"
_LABEL = f" ({UNRESOLVED})"
_TOKEN = r"[A-Z2-7]{8}"
# Uppercase only: `user-defined` is prose, not a pseudonym.
_SHAPE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    rf"(?P<ip>(?:internal(?: \u00b7 [^\u00b7\n]*?)? \u00b7 )?IP-(?P<it>{_TOKEN}))(?P<rdns> \(reverse DNS\))?"
    rf"|(?P<kind>USER|HOST)-(?P<wt>{_TOKEN})(?P<attr> \((?:[^()\n]|\([^()\n]*\))*\))?"
    rf"|EMAIL-(?P<et>{_TOKEN})(?:@(?P<dom>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+))?"
    r")(?![A-Za-z0-9])"
)
_ADDRESS = re.compile(f"{_IPV4}|{_IPV6}", re.IGNORECASE)
_RDNS_NAME = re.compile(_RDNS, re.IGNORECASE)
# token pool -> identity key -> (display prefix, real value, display form). Users
# and bare emails share a pool: their tokens collide when a person is linked.
_Pool = Dict[Tuple[str, str, str], Dict[str, Tuple[str, str, str]]]


@dataclass
class Resolution:
    text: Optional[str]
    resolved: List[str] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    ambiguous: List[str] = field(default_factory=list)
    # What each resolved pseudonym stands for: (kind, real value, Entity Key).
    entities: List[Tuple[str, str, str]] = field(default_factory=list)


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)
    elif isinstance(node, dict):
        for name, value in node.items():
            if name != "source_evidence":
                yield from _strings(value)


class Resolver:
    """A case's own pseudonyms, read back as the values they stand for.

    Built lazily from the case row and its linked alerts' entity context (the
    values the reader's own case reply was hidden against), only when a text
    holds something token-shaped. ``hidden=False`` passes every text through.
    ``known`` adds values the caller already holds (a chat turn's case brief and
    run ledgers), and ``case_id`` may then be None. ``label=False`` leaves a
    token that resolves to nothing as typed.
    """

    def __init__(
        self,
        case_id: Optional[str],
        case: Optional[Dict[str, Any]] = None,
        hidden: bool = True,
        known: Iterable[Any] = (),
        label: bool = True,
    ) -> None:
        self._hidden = hidden
        self._case = (case_id, case)
        self._known = list(known)
        self._label = label
        self._pool: Optional[_Pool] = None
        self._hider = _Hider()

    def text(self, text: Optional[str]) -> Optional[str]:
        return self(text).text

    def entity(self, pseudonym: str) -> Optional[Tuple[str, str, str]]:
        """What one bare pseudonym stands for among this record's own values, as
        (kind, real value, Entity Key). None when it is made up, from another
        record, ambiguous, or anything but a single pseudonym: all one answer."""
        res = self(pseudonym.strip())
        one = len(res.entities) == 1 and not (res.unresolved or res.ambiguous)
        return res.entities[0] if one and _SHAPE.fullmatch(pseudonym.strip()) else None

    def __call__(self, text: Optional[str]) -> Resolution:
        res = Resolution(text)
        if not self._hidden or not text:
            return res
        # A URL-encoded run is read decoded, as hide() does; the rest as it is, so
        # a token in a run is not resolved (or labelled) a second time.
        out, last = [], 0
        for run in _PERCENT.finditer(text) if "%" in text else ():
            out += [self._plain(text[last : run.start()], res), self._encoded(run, res)]
            last = run.end()
        res.text = "".join([*out, self._plain(text[last:], res)])
        return res

    def _encoded(self, match: re.Match, res: Resolution) -> str:
        run = decoded = match.group(0)
        for _ in range(3):
            if (again := unquote(decoded)) == decoded:
                break
            decoded = again
        out = self._plain(decoded, res)
        return run if out == decoded else quote(out, safe="")

    # ---- the case's values ----------------------------------------------
    def _build(self) -> _Pool:
        from core.cases.case_brief import linked_values

        case_id, case = self._case
        nodes: List[Any] = list(self._known)
        if case_id:
            if case is None:
                from core.storage.database_data_service import (
                    get_database_data_service,
                )

                case = get_database_data_service().get_case(case_id)
            nodes += [case or {}, *linked_values([case_id])]
        h, pool = self._hider, {}
        for node in nodes:
            h.collect(node)
        h.link()

        def add(group, prefix, token, key, real, shown, domain=""):
            held = pool.setdefault((group, token, domain), {})
            # One entity, several spellings (an account, its display name): the
            # first stands, unless a later one is the account the key was made from.
            if key not in held or (
                entity_key(prefix.lower(), real) == key
                and entity_key(prefix.lower(), held[key][1]) != key
            ):
                held[key] = (prefix, real, shown)

        def address(real: str) -> None:
            shown = h.email(real)
            token, _, domain = shown[len("EMAIL-") :].partition("@")
            add("E", "EMAIL", token, h._email_key(real), real, shown, domain.lower())

        for norm, (kind, key) in h.known.items():
            real = h.originals.get(norm, norm)
            if _EMAIL_WHOLE.fullmatch(real):
                address(real)
            elif kind == "user":
                add("P", "USER", h._tok(key), key, real, h.pseudonym(kind, key))
            elif kind == "host":
                add("H", "HOST", h._tok(key), key, real, h.pseudonym(kind, key))
            elif kind == "email":
                shown = f"EMAIL-{h._tok(key)}"
                add("P", "EMAIL", h._tok(key), key, real, shown)
        for key in h.prose_emails:
            address(h.originals[key])
        for text in (t for node in nodes for t in _strings(node)):
            for found in _ADDRESS.finditer(text):
                shown = h.ip(found.group(0))
                if shown and shown.startswith("internal"):
                    add("I", "IP", shown[-8:], shown, found.group(0), shown)
            for found in _RDNS_NAME.finditer(text):  # 4.3.20.10.in-addr.arpa
                octets = re.split(_DOT, found.group(0), flags=re.IGNORECASE)[:4]
                real = ".".join(reversed(octets))
                shown = h.ip(real)
                if shown and shown.startswith("internal"):
                    add("I", "IP", shown[-8:], shown, real, shown)
        return pool

    # ---- the text -------------------------------------------------------
    def _plain(self, text: str, res: Resolution) -> str:
        if not _SHAPE.search(text):
            return text
        if self._pool is None:
            self._pool = self._build()
        out, last = [], 0
        for m in _SHAPE.finditer(text):
            if m.start() < last:
                continue
            out.append(text[last : m.start()])
            piece, last = self._swap(m, text, res)
            out.append(piece)
        out.append(text[last:])
        return "".join(out)

    def _swap(self, m: re.Match, text: str, res: Resolution) -> Tuple[str, int]:
        """The replacement for a pseudonym and the text offset it runs to."""
        typed, end = m.group(0), m.end()
        if m.group("ip"):
            prefix, token, group, domain = "IP", m.group("it"), "I", ""
        elif m.group("kind"):
            prefix, token = m.group("kind"), m.group("wt")
            group, domain = ("P" if prefix == "USER" else "H"), ""
        else:
            prefix, token, domain = (
                "EMAIL",
                m.group("et"),
                (m.group("dom") or "").lower(),
            )
            group = "E" if domain else "P"
        name = f"{prefix}-{token}"
        found = (self._pool or {}).get((group, token, domain), {})
        attr = m.groupdict().get("attr")
        if len(found) == 1 and next(iter(found.values()))[0] == prefix:
            key, (_, real, shown) = next(iter(found.items()))
            res.resolved.append(name)
            res.entities.append(
                (prefix.lower(), real, entity_key("ip", real) if group == "I" else key)
            )
            # A label an earlier save put on this token goes: it resolves now.
            if attr == _LABEL:
                typed = typed[: -len(_LABEL)]
            elif text.startswith(_LABEL, end):
                end += len(_LABEL)
            if group == "I":
                full, tail = m.group("ip"), m.group("rdns") or ""
                # The whole display form is the value; an edited prefix keeps its text.
                head = real if full == shown else full[: -len(name)] + real
                if tail and full == shown:  # an IPv4's reverse-DNS name
                    try:
                        octets = str(ipaddress.IPv4Address(defang(real))).split(".")
                        return ".".join([*octets[::-1], "in-addr.arpa"]), end
                    except ValueError:
                        pass
                return head + tail, end
            if group == "E" or typed == shown:
                return real, end
            # The attribute text was edited: the bare token alone is replaced.
            return real + typed[len(name) :], end
        (res.ambiguous if len(found) > 1 else res.unresolved).append(name)
        labelled = attr == _LABEL or text.startswith(_LABEL, end)
        return typed + ("" if labelled or not self._label else _LABEL), end


def resolver(
    case_id: Optional[str],
    case: Optional[Dict[str, Any]] = None,
    hidden: bool = True,
    known: Iterable[Any] = (),
    label: bool = True,
) -> Resolver:
    """A hidden person's own writes about ``case_id``, resolved (see Resolver)."""
    return Resolver(case_id, case, hidden, known, label)


# A ledger call's result as the model read it (services/agent/core/security.ts):
# the wrapper, a one-line header, then the rows as JSON, perhaps cut. A failed
# call is its header alone, and names nothing.
_WRAPPER = re.compile(r"^\s*<vigil:tool_result[^>]*>\s*|\s*</vigil:tool_result>\s*$")
_STRING = r'"((?:[^"\\]|\\.){1,256})"'
# A field and its string, or its list of strings (usernames: [...]).
_PAIR = re.compile(
    rf'"([A-Za-z_ ]{{2,40}})"\s*:\s*(?:{_STRING}|\[((?:\s*{_STRING}\s*,?)*))'
)
_ITEM = re.compile(_STRING)


def call_results(events: Optional[Iterable[Dict[str, Any]]]) -> List[Any]:
    """What each call of a run's ledger returned, as values for ``hide(known=)``.
    A result that is not whole JSON (cut at its cap) still gives its
    ``"field": "value"`` pairs, so a cut list's names are known too."""
    out: List[Any] = []
    for event in events or ():
        result = (event.get("payload") or {}).get("result")
        if event.get("kind") != "call" or not isinstance(result, str):
            continue
        body = _WRAPPER.sub("", result).partition("\n")[2]
        try:
            out.append(json.loads(body))
        except ValueError:
            pairs: Dict[str, List[str]] = {}
            for m in _PAIR.finditer(body):
                items = [m.group(2)] if m.group(2) is not None else []
                items += _ITEM.findall(m.group(3) or "")
                for value in items:
                    try:
                        value = json.loads(f'"{value}"')
                    except ValueError:
                        pass
                    pairs.setdefault(m.group(1), []).append(value)
            out += [pairs, body]
    return out
