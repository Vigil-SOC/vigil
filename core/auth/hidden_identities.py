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
one pass: every email's local part, known values, internal IPs, each also
within a URL-encoded run (``CORP%5Cjsmith``). Any error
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
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, unquote

from core.auth import key_ring
from core.cases.linked_entities import ENTITY_KEYS, SUMMARY_KEYS
from core.memory.entity_keys import entity_key, is_internal_address
from core.storage.defang import defang
from core.storage.entity_context import CONTEXT_LISTS, CONTEXT_SCALARS

PURPOSE = "pseudonym"
UNCHECKED = "hidden: couldn't be checked"
EVIDENCE_HIDDEN = "The raw source event is hidden: your role hides identities."
NO_DIRECTORY = "account, no directory data"
NO_SITE = "host, no site data"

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
# An IPv4 address written for reverse DNS: 5.0.168.192.in-addr.arpa.
_RDNS = rf"(?<![\d.])\d{{1,3}}(?:{_DOT}\d{{1,3}}){{3}}{_DOT}in-addr{_DOT}arpa"
_WORD = r"(?<![a-z0-9_])"
_END = r"(?![a-z0-9_])"
_MAX_KNOWN = 256  # longer prose matches are not attempted; structured fields still are
# A run of URL characters holding at least one %XX escape: `CORP%5Cjsmith`. Only
# from a run's start, so a long run with no escape is scanned once, not per offset.
_URL_CHAR = r"(?:[\w.~+\-]|%[0-9a-f]{2})"
_PERCENT = re.compile(
    rf"(?<![\w.~+\-]){_URL_CHAR}*%[0-9a-f]{{2}}{_URL_CHAR}*", re.IGNORECASE
)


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
                self.known.setdefault(_norm(item.replace("\\", "\\\\")), (kind, key))
            # DOMAIN\user: the bare account, written alone in prose, is hidden
            # too, under its own key so it reads the same on every page.
            if kind == "user" and "\\" in item:
                bare = item.rsplit("\\", 1)[1]
                if entity_key(kind, bare):
                    self.known.setdefault(_norm(bare), (kind, entity_key(kind, bare)))

    def collect(self, node: Any) -> None:
        if isinstance(node, str):
            # Emails written only in prose still take their link's pseudonym.
            for m in _EMAIL_WHOLE.finditer(node) if "@" in node or "at" in node else ():
                self.prose_emails.add(self._email_key(m.group(0)))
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
            if name != "source_evidence":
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
            f"(?P<email>{_EMAIL})|(?P<known>{known})|(?P<rdns>{_RDNS})"
            f"|(?P<ipv4>{_IPV4})|(?P<ipv6>{_IPV6})",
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

    def exact(self, value: str) -> str:
        """A structured identity field's value, replaced whole. An address in
        any of them (a UPN) reads as an email, so it shares its link's pseudonym."""
        if _EMAIL_WHOLE.fullmatch(value.strip()):
            return self.email(value.strip())
        kind, key = self.known.get(_norm(value), ("", ""))
        if kind in ("user", "host"):
            return self.pseudonym(kind, key)
        return self.text(value)  # several addresses, or none: each one by pattern

    def _sub(self, match: re.Match) -> str:
        group, text = match.lastgroup or "", match.group(0)
        cached = self.cache.get((group, text))
        if cached is not None:
            return cached
        if group == "email":
            out = self.email(text)
        elif group == "known":
            norm = _norm(text)
            kind, key = self.known.get(norm, ("", ""))
            if kind in ("user", "host"):
                out = self.pseudonym(kind, key)
            elif kind == "email":  # an email subject's name: the subject's token
                out = f"EMAIL-{self._tok(key)}"
            else:
                # A title, or a spelling the case-insensitive match took that
                # does not lower to a known value (U+017F): hidden all the same.
                out = TITLE_HIDDEN if norm in self.titles else "[hidden]"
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
        if "%" in value:  # URL-encoded runs are read decoded (#6995)
            value = _PERCENT.sub(self._encoded, value)
        return self.pattern.sub(self._sub, value)

    def _encoded(self, match: re.Match) -> str:
        """A URL-encoded run with any value in it hidden, re-encoded; untouched if
        it holds none. Decoded up to three times, for double encoding."""
        run = decoded = match.group(0)
        for _ in range(3):
            if (again := unquote(decoded)) == decoded:
                break
            decoded = again
        hidden = self.pattern.sub(self._sub, decoded)  # type: ignore[union-attr]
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
        if name in _FIELDS and isinstance(value, (str, list)):
            items = [
                self.exact(v) if isinstance(v, str) else self.rewrite(v)
                for v in (value if isinstance(value, list) else [value])
            ]
            return items if isinstance(value, list) else items[0]
        return self.rewrite(value)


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
        field = (
            "usernames"
            if kind in _USER_IOCS
            else "hostnames" if kind in _HOST_IOCS else None
        )
        if field and row.get("value"):
            out.append({field: [str(row["value"])]})
    return out


def replacer(known: Iterable[Any] = ()) -> Callable[[str], bool]:
    """Whether :func:`hide` with ``all_ips`` off would change a value, given the
    same ``known`` values. For a handler that must leave out what the reply edge
    would rewrite (a STIX pattern turned to a pseudonym is not a pattern); the one
    allowed call to this module from a handler."""
    hider = _Hider(all_ips=False)
    for extra in known:
        hider.collect(extra)
    hider.link()
    hider.compile()
    return lambda value: hider.text(value) != value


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
