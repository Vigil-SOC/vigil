"""Lint Sigma rules and native queries for match keys tied to one environment.

A detection keyed to a literal address, hostname, account, or CIDR matches
one environment and generalises to nothing. Address/IOC matching belongs to
threat intel; this check stays on the rule's ``detection`` and ``logsource``
values so title/description/falsepositives cannot false-hit. A native query
(``lint_query``: SPL, EQL, ES|QL, Lucene) is scanned whole for addresses and
hosts, and its ``field <op> value`` pairs for accounts and bare hostnames.

A whole IANA special-purpose block (10.0.0.0/8, 192.168.0.0/16, ...) is not
one environment: rules name it to mean "internal" or "external".
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from typing import Any, Iterable, Optional

import yaml

from core.detections import seclang, wazuh_xml
from core.detections.engineering import sigma_text
from core.detections.inventory.record import normalize_query

# The same instruction on both strings that tell the agent to add an exception.
_CITE = (
    "Cite finding_ids of this copy's judged-false alerts when it has any "
    "(one that matches is enough, and every cited id must be this copy's, "
    "judged false, and matched by the exception); when it has none the "
    "exception can still be added; a handed-off copy and a Sigma exception "
    "are not checked; a person can add one either way."
)
_REWRITE = (
    "Rewrite around behaviour: process lineage, command-line arguments, "
    "parent-child relationships, or protocol/technique patterns — not a "
    "specific host, address, account, or subnet. To leave out one host, "
    "address or account that is expected here, keep it out of the rule "
    "(no `not filter_*` naming it) and add an exception instead: "
    "save_detection_rule's exceptions, or detection_rule_exception on a "
    "saved copy. " + _CITE
)
_EXCEPTION_HINT = (
    "The rule leaves out a host by name. It still runs, but move that host to an "
    "exception (save_detection_rule's exceptions, or detection_rule_exception on "
    "a saved rule) so the rule itself names no machine. " + _CITE
)

# IPv4 (optional CIDR). Candidates are confirmed with ipaddress.
# Not after "<letter>/" (Chrome/120.0.0.0) or glued to a word (FontCache3.0.0.0):
# a version, not an address.
_IPV4 = re.compile(
    r"(?<![\w.])(?<![A-Za-z]/)(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])"
)

# FQDNs whose last label is an environment TLD. Negative lookahead stops
# ``foo.local.exe`` matching as a ``.local`` host.
_ENV_HOST = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:corp|local|internal|lan)(?![A-Za-z0-9.-])"
)

_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
# The IANA special-purpose registries' blocks, plus multicast: whole blocks only,
# a host or a narrower subnet in one stays a finding (a /32 or /128 entry is exempt).
_SPECIAL_BLOCKS = frozenset(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "0.0.0.0/32",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.0.0/29",
        "192.0.0.8/32",
        "192.0.0.9/32",
        "192.0.0.10/32",
        "192.0.0.170/32",
        "192.0.0.171/32",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001::/32",
        "2001:1::1/128",
        "2001:1::2/128",
        "2001:2::/48",
        "2001:3::/32",
        "2001:4:112::/48",
        "2001:10::/28",
        "2001:20::/28",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

# Private-use space: a host or a narrower subnet here is one site's own network.
# In any other special-purpose block (documentation, benchmarking, multicast,
# protocol assignments) a narrower subnet names no site.
_PRIVATE_BLOCKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    )
)
# Addresses and ranges every cloud or container platform uses alike: instance
# metadata, Azure's WireServer, ECS task metadata, AWS's default VPC, Docker's
# default bridge, and the whole locally assigned half of the unique-local block
# (a site's own /48 in it stays a finding).
_PLATFORM_ADDRESSES = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",
        "169.254.170.2",
        "169.254.170.23",
        "fd00:ec2::254",
        "168.63.129.16",
        "100.100.100.200",
    )
)
_PLATFORM_NETWORKS = frozenset(
    ipaddress.ip_network(n) for n in ("172.31.0.0/16", "172.17.0.0/16", "fd00::/8")
)
# AWS's own IPv6 services (metadata, DNS, time sync): any address in it.
_PLATFORM_RANGES = (ipaddress.ip_network("fd00:ec2::/32"),)
# A public range at least this wide is a provider's (Microsoft's, Akamai's), not
# one site's: a site's own public block is narrower.
_PROVIDER_PREFIX = {4: 23, 6: 32}

# Names that look like environment hosts but are files or platform endpoints:
# /etc/rc.local, and the metadata and Docker host names every install shares.
_WELL_KNOWN_NAMES = ("rc.local", "docker.internal", "metadata.google.internal")
# A label before the TLD that makes the name a file (logonUI.exe.local is a DLL
# redirection file), and labels reserved for names that resolve nowhere.
_FILE_LABELS = frozenset({"exe", "dll", "sys", "ocx", "cpl", "drv", "manifest"})
_RESERVED_LABELS = frozenset({"invalid", "example"})

# Built-in / role accounts — not a specific person. Spec names SYSTEM,
# Administrator, root, krbtgt and wildcards; nearby role names are the same cut.
_WELL_KNOWN_USERS = frozenset(
    {
        "system",
        "administrator",
        "administrators",
        "admin",
        "root",
        "krbtgt",
        "guest",
        "defaultaccount",
        "localservice",
        "networkservice",
        "anonymouslogon",
        "anonymous",
        "everyone",
        "authenticatedusers",
        "wdagutilityaccount",
        "user",
        "users",
        # Service and daemon accounts, and placeholders.
        "nobody",
        "daemon",
        "bin",
        "sys",
        "www-data",
        "www",
        "apache",
        "apache2",
        "httpd",
        "nginx",
        "tomcat",
        "jboss",
        "wildfly",
        "postgres",
        "mysql",
        "oracle",
        "sshd",
        "mail",
        "ftp",
        "unknown",
        "null",
        "none",
        # Linux system accounts.
        "adm",
        "lp",
        "sync",
        "shutdown",
        "halt",
        "operator",
        "games",
        "man",
        "news",
        "uucp",
        "proxy",
        "list",
        "irc",
        "gnats",
        "backup",
        "lighttpd",
        "messagebus",
        "uuidd",
        "dbus",
        "polkitd",
        "rtkit",
        "pipewire",
        "tcpdump",
        "clevis",
        "libstoragemgmt",
        "geoclue",
        "tss",
        "sssd",
        "gnome-initial-setup",
        "pesign",
        "dnsmasq",
        "chrony",
        "avahi",
        # Windows built-in accounts and groups.
        "localsystem",
        "trustedinstaller",
        "dnsadmins",
        "replicator",
        "replicators",
        "domainadmins",
        "enterpriseadmins",
        "schemaadmins",
        "accountoperators",
        "backupoperators",
        "serveroperators",
        "printoperators",
        "remotedesktopusers",
        "defaultapppool",
        # Product defaults: PowerShell Web Access's app pool, Cisco SD-WAN's admin.
        "pswa_pool",
        "vmanage-admin",
        # Vendor built-in accounts: Symantec Web Security's appliance admin (Wazuh's
        # stock rule 7420), Splunk's internal search user, SQL Server's and WMI's
        # service accounts, and Kubernetes' anonymous user as Azure flattens it.
        "virtadmin",
        "splunk-system-user",
        "splunk_system_user",
        "sqlserveragent",
        "mssqlserver",
        "mssqlserverolapservice",
        "sqlwriter",
        "winmgmt",
        "system.anonymous",
        # Kubernetes and managed-cluster identities.
        "cluster-admin",
        "kubernetes-admin",
        "aksservice",
        "aks-service",
        "hcpservice",
        "acsservice",
        "masterclient",
        "nodeclient",
        "readinesschecker",
        # kube-controller-manager's service accounts not named *-controller.
        "cloud-provider",
        "generic-garbage-collector",
        "pod-garbage-collector",
        "horizontal-pod-autoscaler",
        "persistent-volume-binder",
        "root-ca-cert-publisher",
        "token-cleaner",
        "bootstrap-signer",
        # Role names any organisation (or an attacker posing as one) uses.
        "support",
        "helpdesk",
        "servicedesk",
        "it",
        "itadmin",
        "itsupport",
        "ithelp",
        "itassistant",
        "upn",
    }
)
# Principals a platform owns, whole: SharePoint's app identity.
_WELL_KNOWN_PRINCIPALS = frozenset({"app@sharepoint"})
# Account families: Windows window-manager and font-driver virtual accounts,
# AWS service-linked roles, versioned Tomcat users, SQL Server Integration
# Services' versioned accounts (MsDtsServer150), Kubernetes controllers and
# system users, systemd's, Debian's and underscore-named (_apt) daemon accounts.
_SERVICE_ACCOUNT = re.compile(
    r"^(?:(?:dwm|umfd)-\d+|awsservicerole\S*|tomcat\d+|msdtsserver\d+|\S+-controller"
    r"|system:\S+|systemd-\S+|debian-\S+|_[a-z]\S*)$"
)

_USER_FIELDS = frozenset(
    {
        "user",
        "username",
        "userid",
        "account",
        "accountname",
        "targetuser",
        "targetusername",
        "subjectuser",
        "subjectusername",
        "srcuser",
        "destuser",
        "dstuser",
        "logonuser",
    }
)
# Fields that name the machine an event is on. Not DestinationHostname,
# *.domain, dns.question.name or url.*: those hold internet names (IOCs). Not
# Workstation / WorkstationName either: a logon event records there the name the
# remote client sends, so a rule names an attack tool's default (Rdesktop, RULER).
_HOST_FIELDS = frozenset(
    {
        "host",
        "hostname",
        "dest",
        "src",
        "dvc",
        "desthost",
        "srchost",
        "destnthost",
        "srcnthost",
        "computername",
        "computer",
    }
)
_HOST_PLACEHOLDERS = frozenset({"localhost", "unknown", "-", "null", "none", "n/a"})
_HOST_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
# Sigma modifiers whose value is a fragment or pattern, not one host.
_PARTIAL_MODIFIERS = frozenset({"contains", "startswith", "endswith", "re"})
_ENV_TLDS = frozenset({"corp", "local", "internal", "lan"})
_TOKEN = re.compile(r"[^\s,;'\"=]+")

_SID = re.compile(r"^S-\d+(-\d+)+$", re.IGNORECASE)
_PERSON_USER = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{1,64}$")


def lint_sigma(*, rule_yaml: Optional[str] = None) -> dict[str, Any]:
    """Lint one Sigma rule YAML string."""
    if rule_yaml is None:
        return {"error": "Pass rule_yaml: the Sigma rule YAML to lint", "passed": False}
    return _lint_yaml(rule_yaml)


def _lint_yaml(text: str) -> dict[str, Any]:
    if unsafe := sigma_text.unsafe_because(text):
        return {"passed": False, "error": unsafe}
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return {"passed": False, "error": f"YAML parse error: {exc}"}

    if parsed is None:
        return {"passed": True, "findings": [], "rewrite_guidance": None}
    return _lint_doc(parsed)


def _lint_doc(parsed: Any) -> dict[str, Any]:
    """A parsed Sigma rule's ``detection`` and ``logsource`` values, linted."""
    if not isinstance(parsed, dict):
        return {"passed": False, "error": "Sigma rule YAML must be a mapping"}

    findings: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    detection = parsed.get("detection")
    negated = _negated_selections(detection) if isinstance(detection, dict) else set()
    for section in ("detection", "logsource"):
        if section not in parsed:
            continue
        for field, value, selection in _section_strings(section, parsed[section]):
            for finding in _findings_for(field, value):
                if selection in negated and finding == _host_finding(field, value):
                    warnings.append(finding)
                    continue
                key = (finding["kind"], finding["value"], finding["field"])
                if key in seen:
                    continue
                seen.add(key)
                findings.append(finding)

    meta = parsed.get("metadata")
    # Wazuh 5's Sigma form keeps its title under metadata.
    title = parsed.get("title") or (
        meta.get("title") if isinstance(meta, dict) else None
    )
    return _report(findings, warnings, title=title if isinstance(title, str) else None)


def _section_strings(
    section: str, node: Any
) -> Iterable[tuple[Optional[str], str, Optional[str]]]:
    """(field, value, selection) for each string; the selection is the detection
    key the value sits under."""
    if section == "detection" and isinstance(node, dict):
        for name, child in node.items():
            for field, value in _iter_strings(child, str(name)):
                yield field, value, str(name)
        return
    for field, value in _iter_strings(node):
        yield field, value, None


_NOT_SELECTION = re.compile(r"(?i)\bnot\s+(?:(?:1|all)\s+of\s+)?([\w*]+)")


def _negated_selections(detection: dict[str, Any]) -> set[str]:
    """Detection keys the condition excludes (``not filter``, ``not 1 of filter_*``)."""
    condition = detection.get("condition")
    conditions = condition if isinstance(condition, list) else [condition]
    patterns = [
        p for c in conditions if isinstance(c, str) for p in _NOT_SELECTION.findall(c)
    ]
    return {
        str(name)
        for name in detection
        if any(fnmatch.fnmatchcase(str(name), p) for p in patterns)
    }


# Allow Lucene's leading `-field` negation without restarting mid-identifier.
_FIELD = r"(?<![\w.@])(?<![\w.@-]-)([A-Za-z_@][\w.@-]*+)"
_QUOTED = r'"((?:[^"\\]|\\.)*+)"|\'((?:[^\'\\]|\\.)*+)\''
# field <op> value; a bare value is a literal only where the language says so.
_PAIR = re.compile(
    _FIELD
    + r"\s*+(?:==|!=|=|:|(?i:like|in)~(?=\s|\()|(?i:like)(?=\s))\s*+(?:"
    + _QUOTED
    + r"|([^\s()|,\"'=]+))"
)
# field IN (a, b) / field:(a OR b)
_LIST = re.compile(_FIELD + r"(?:(?i:\s++in~?)|\s*+:)\s*+\(([^)]*+)\)")
# A quoted string (even unclosed) or a pipe outside double quotes.
_SPL_PIPE = re.compile(r'"(?:[^"\\]|\\.)*+"?|(\|)')
_LIST_ITEM = re.compile(_QUOTED + r"|([^\s,]+)")
_FILLNULL = re.compile(r"(?i)\bfillnull\b")
_FILLNULL_VALUE = re.compile(r'(?i)\bvalue\s*+=\s*+"?([^"\s|]+)')
_SPL_SEARCHES = ("search", "tstats")  # search syntax: a bare value is a literal


def lint_query(query: str, language: str) -> dict[str, Any]:
    """Lint a native query: ``language`` is splunk, eql, esql or lucene."""
    text = normalize_query(query, language)
    findings: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(items: list[dict[str, str]]) -> None:
        for item in items:
            if (item["kind"], item["value"]) not in seen:
                seen.add((item["kind"], item["value"]))
                findings.append(item)

    # Addresses and hosts anywhere in the query, whatever field holds them.
    add(_findings_for("query", text))
    # A value the search fills in itself (fillnull value=NotDA) is no literal.
    filled = _fillnull_values(text)
    for field, value, negated in _query_pairs(text, language):
        if value.strip().strip("'\"").lower() in filled:
            continue
        if _is_user_field(field):
            add([f for f in _findings_for(field, value) if f["kind"] == "user"])
        host = _host_finding(field, value)
        if host is None:
            continue
        if negated:
            warnings.append(host)
        else:
            add([host])
    return _report(findings, warnings, language=language)


def _report(
    findings: list[dict[str, str]], warnings: list[dict[str, str]], **extra: Any
) -> dict[str, Any]:
    """A lint result: findings fail it; warnings (one host left out by name) don't.
    A host that is also a finding is not repeated as a warning."""
    failing = {(f["kind"], f["value"].lower()) for f in findings}
    kept: dict[tuple[str, str], dict[str, str]] = {}
    for w in warnings:
        if (w["kind"], w["value"].lower()) not in failing:
            kept.setdefault((w["value"].lower(), w["field"]), w)
    return {
        "passed": not findings,
        **extra,
        "findings": findings,
        "rewrite_guidance": _guidance(findings) if findings else None,
        "warnings": list(kept.values()),
        "warning_guidance": _EXCEPTION_HINT if kept else None,
    }


_NATIVE = ("splunk", "eql", "esql", "lucene")


def lint_wazuh(text: str) -> dict[str, Any]:
    """Lint one Wazuh rule's XML: each value it matches on (``<field>``,
    ``<match>``, ``<regex>``, ``<srcip>``, ``<hostname>``, ``<user>``...) is read
    as a Sigma value on that field is. A host the rule only leaves out
    (``negate="yes"``, ``!`` on an address) is a warning, as under a Sigma not."""
    try:
        rule = wazuh_xml.parse(text)
    except wazuh_xml.NotARule as exc:
        return {"passed": False, "error": str(exc)}
    findings: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for field, value, negated in wazuh_xml.conditions(rule):
        for finding in _findings_for(field, value):
            if negated and finding == _host_finding(field, value):
                warnings.append(finding)
                continue
            key = (finding["kind"], finding["value"], finding["field"])
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return _report(findings, warnings, title=wazuh_xml.description(rule))


_FALCO_REQUIRED = ("desc", "condition", "output", "priority")
# Real falcosecurity/rules uses INFO as well as INFORMATIONAL.
_FALCO_PRIORITIES = frozenset(
    {
        "EMERGENCY",
        "ALERT",
        "CRITICAL",
        "ERROR",
        "WARNING",
        "NOTICE",
        "INFORMATIONAL",
        "INFO",
        "DEBUG",
    }
)
_TETRAGON_HOOKS = ("kprobes", "tracepoints", "uprobes", "lsmhooks")


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _structural_report(
    findings: list[dict[str, str]], guidance: str, **extra: Any
) -> dict[str, Any]:
    """Same shape as ``_report`` for structural (non-environment-literal) checks."""
    return {
        "passed": not findings,
        **extra,
        "findings": findings,
        "rewrite_guidance": guidance if findings else None,
        "warnings": [],
        "warning_guidance": None,
    }


def lint_falco(item: Any) -> dict[str, Any]:
    """Check one parsed Falco rule item's required fields and priority."""
    findings: list[dict[str, str]] = []
    if not isinstance(item, dict):
        findings.append(_finding("structure", "rule must be a YAML mapping", "rule"))
        title = None
    else:
        for key in _FALCO_REQUIRED:
            if not _non_empty_str(item.get(key)):
                findings.append(_finding("missing_field", key, key))
        prio = item.get("priority")
        if _non_empty_str(prio) and prio.strip().upper() not in _FALCO_PRIORITIES:
            findings.append(_finding("invalid_priority", prio.strip(), "priority"))
        raw_title = item.get("rule")
        title = raw_title if isinstance(raw_title, str) else None
    guidance = (
        "Fix the Falco rule structure: each rule item must be a YAML mapping with "
        "non-empty string fields desc, condition, output, and priority, where priority "
        f"is one of {', '.join(sorted(_FALCO_PRIORITIES))}."
    )
    return _structural_report(findings, guidance, title=title)


def lint_tetragon(doc: Any) -> dict[str, Any]:
    """Check one parsed Tetragon TracingPolicy* document's structure and hooks."""
    findings: list[dict[str, str]] = []
    title: Optional[str] = None
    if not isinstance(doc, dict):
        findings.append(
            _finding("structure", "policy must be a YAML mapping", "policy")
        )
    else:
        meta = doc.get("metadata")
        if isinstance(meta, dict) and isinstance(meta.get("name"), str):
            title = meta["name"]
        api_version = doc.get("apiVersion")
        group, sep, version = (
            api_version.strip().partition("/")
            if _non_empty_str(api_version)
            else ("", "", "")
        )
        if not (group == "cilium.io" and sep == "/" and bool(version.strip())):
            findings.append(
                _finding(
                    "invalid_api_version",
                    str(api_version or "missing"),
                    "apiVersion",
                )
            )
        kind = doc.get("kind")
        if not (_non_empty_str(kind) and kind.strip().startswith("TracingPolicy")):
            findings.append(_finding("invalid_kind", str(kind or "missing"), "kind"))
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            findings.append(_finding("missing_spec", "spec must be a mapping", "spec"))
        else:
            has_hooks = False
            for hook_type in _TETRAGON_HOOKS:
                entries = spec.get(hook_type)
                if entries is None:
                    continue
                if not isinstance(entries, list):
                    findings.append(
                        _finding(
                            "invalid_hooks",
                            f"{hook_type} must be a list",
                            f"spec.{hook_type}",
                        )
                    )
                    continue
                if not entries:
                    continue
                has_hooks = True
                for idx, entry in enumerate(entries):
                    prefix = f"spec.{hook_type}[{idx}]"
                    if not isinstance(entry, dict):
                        findings.append(
                            _finding(
                                "invalid_hook",
                                f"{prefix} must be a mapping",
                                prefix,
                            )
                        )
                        continue
                    if hook_type == "kprobes":
                        if not _non_empty_str(entry.get("call")):
                            findings.append(
                                _finding(
                                    "missing_field",
                                    f"{prefix}.call",
                                    f"{prefix}.call",
                                )
                            )
                    elif hook_type == "tracepoints":
                        for field in ("subsystem", "event"):
                            if not _non_empty_str(entry.get(field)):
                                findings.append(
                                    _finding(
                                        "missing_field",
                                        f"{prefix}.{field}",
                                        f"{prefix}.{field}",
                                    )
                                )
                    elif hook_type == "lsmhooks":
                        if not _non_empty_str(entry.get("hook")):
                            findings.append(
                                _finding(
                                    "missing_field",
                                    f"{prefix}.hook",
                                    f"{prefix}.hook",
                                )
                            )
                    elif hook_type == "uprobes":
                        if not _non_empty_str(entry.get("path")):
                            findings.append(
                                _finding(
                                    "missing_field",
                                    f"{prefix}.path",
                                    f"{prefix}.path",
                                )
                            )
                        symbols = entry.get("symbols")
                        if not (
                            isinstance(symbols, list)
                            and symbols
                            and all(_non_empty_str(s) for s in symbols)
                        ):
                            findings.append(
                                _finding(
                                    "missing_field",
                                    f"{prefix}.symbols",
                                    f"{prefix}.symbols",
                                )
                            )
            if not has_hooks:
                findings.append(
                    _finding(
                        "missing_hooks",
                        "spec requires at least one of kprobes, tracepoints, uprobes, or lsmhooks",
                        "spec",
                    )
                )
    guidance = (
        "Fix the Tetragon policy structure: apiVersion must be cilium.io/<version>, "
        "kind must start with TracingPolicy, and spec must include at least one "
        "non-empty hook list (kprobes with call, tracepoints with subsystem and event, "
        "lsmhooks with hook, or uprobes with path and non-empty string symbols)."
    )
    return _structural_report(findings, guidance, title=title)


# Actions a Vigil copy may not carry: it observes only, and blocking is a later act (#7680).
_SECLANG_REFUSED_ACTIONS = (
    "ctl",
    "allow",
    "exec",
    "deny",
    "drop",
    "block",
    "redirect",
    "proxy",
)


def lint_seclang(
    text: str,
    copy: bool = False,
    file_rules: int = 0,
    file_others: Optional[list] = None,
) -> dict[str, Any]:
    """Check a SecLang file's rules: each needs an ``id`` and a ``phase``. A Vigil
    ``copy`` must also hold exactly one rule and nothing else, act only with
    ``pass``, and carry no ``ctl``, ``allow``, ``exec`` or other disruptive action."""
    findings: list[dict[str, str]] = []
    rules, others = seclang.parse(text or "")
    # One rule read out of a larger file: the file's own counts, for a copy's checks.
    count = max(file_rules, len(rules))
    others = list(dict.fromkeys([*others, *(file_others or [])]))
    if not rules:
        findings.append(_finding("structure", "no SecRule or SecAction", "rule"))
    for n, rule in enumerate(rules, start=1):
        where = f"rule {rule.value('id') or n}"
        for key in ("id", "phase"):
            if not (rule.value(key) or "").strip():
                findings.append(_finding("missing_field", key, where))
    if copy:
        if count > 1:
            findings.append(
                _finding("structure", f"{count} rules: save exactly one", "rule")
            )
        for name in others:
            # SecRuleEngine, SecRuleRemove*, SecRuleUpdate*, Include, SecAuditLog*
            # and the like change the whole engine, not one rule.
            findings.append(_finding("engine_directive", name, "file"))
        for rule in rules:
            # Unread action text could hide a disruptive action: refused, not skipped.
            for name, rest in rule.actions:
                if name == seclang.UNPARSED:
                    findings.append(_finding("unparsed_actions", rest or "", "actions"))
            for name in dict.fromkeys(n for n, _ in rule.actions):
                if name in _SECLANG_REFUSED_ACTIONS:
                    findings.append(_finding("refused_action", name, "actions"))
            if rule.disruptive not in ("pass", *_SECLANG_REFUSED_ACTIONS):
                findings.append(
                    _finding("not_pass", rule.disruptive or "none given", "actions")
                )
    # What failed first, so a refusal names its reason (a deny, a ctl:) before the rules.
    found = "; ".join(f"{f['kind']} {f['value']}" for f in findings)
    guidance = (
        f"Refused for {found}. "
        "Fix the SecLang rule: each SecRule or SecAction needs id:<number> and "
        "phase:<1-5> in its actions."
        + (
            " A Vigil copy holds exactly one rule (its chain included) and no other "
            "directive, its disruptive action is pass (it observes only: log it), "
            "and it carries no ctl, allow, exec, deny, drop, block, redirect or proxy."
            if copy
            else ""
        )
    )
    title = rules[0].value("msg") if len(rules) == 1 else None
    return _structural_report(findings, guidance, title=title)


def lint_record(record: Any, copy: bool = False) -> Optional[dict[str, Any]]:
    """A repo or overlay RuleRecord linted: Sigma as ``lint_sigma`` lints its
    YAML, SPL/EQL/ES|QL/Lucene through ``lint_query``, Elastic's kuery as
    Lucene (its ``field : value`` pairs read the same), a Wazuh rule's XML
    through ``lint_wazuh``, a Wazuh 5 rule (Sigma, in YAML) as Sigma, and Falco
    and Tetragon rules structurally; None for any other language (Sentinel's
    KQL), which gets no lint check. A SecLang rule is linted as a Vigil ``copy``
    when it is one (``lint_seclang``)."""
    if record.language == "seclang":
        content = record.content if isinstance(record.content, dict) else {}
        return lint_seclang(
            str(content.get("_content") or ""),
            copy=copy,
            file_rules=int(content.get("file_rules") or 0),
            file_others=content.get("file_others") or [],
        )
    if record.language == "falco":
        return lint_falco(record.content)
    if record.language == "tetragon":
        return lint_tetragon(record.content)
    if record.language == "wazuh":
        content = record.content if isinstance(record.content, dict) else {}
        if "detection" in content:  # Wazuh 5's Sigma form, read by shape
            return _lint_doc(content)
        return lint_wazuh(str(content.get("_content") or ""))
    if record.language == "sigma":
        return _lint_doc(record.content)
    if record.language == "splunk":
        return lint_query(record.query, "splunk")
    language = record.logic.get("language")
    language = "lucene" if language == "kuery" else language
    return lint_query(record.query, language) if language in _NATIVE else None


def _split_spl_pipes(text: str) -> list[str]:
    """Split SPL on pipes outside double-quoted strings in linear time."""
    segments: list[str] = []
    start = 0
    for m in _SPL_PIPE.finditer(text):
        if m.group(1) is not None:
            segments.append(text[start : m.start()])
            start = m.end()
    segments.append(text[start:])
    return segments


def _fillnull_values(text: str) -> set[str]:
    """Collect lowercase ``value=`` literals from ``fillnull`` segments in linear time."""
    filled: set[str] = set()
    for seg in text.split("|"):
        pos = 0
        while m := _FILLNULL.search(seg, pos):
            val = _FILLNULL_VALUE.search(seg, m.end())
            if val is None:
                break
            filled.add(val.group(1).lower())
            pos = val.end()
    return filled


def _before_call(part: str, pos: int) -> bool:
    """Whether ``(`` follows ``pos`` after optional whitespace without slicing."""
    while pos < len(part) and part[pos].isspace():
        pos += 1
    return pos < len(part) and part[pos] == "("


def _query_pairs(text: str, language: str) -> Iterable[tuple[str, str, bool]]:
    """(field, literal, negated) triples. EQL/ES|QL bare words, and SPL where's,
    are fields. ``negated``: the pair is excluded (!=, NOT IN, or NOT/not/!/- just
    before it or before its opening parenthesis)."""
    if language == "splunk":
        segments = _split_spl_pipes(text)
        parts = [(segments[0], True)]
        for seg in segments[1:]:
            command = seg.strip().split(" ", 1)[0].lower()
            if command in _SPL_SEARCHES or command == "where":
                parts.append((seg, command != "where"))
    else:
        parts = [(text, language == "lucene")]
    for part, bare in parts:
        for m in _PAIR.finditer(part):
            value = m.group(2) if m.group(2) is not None else m.group(3)
            if value is None and bare and not _before_call(part, m.end()):
                value = m.group(4)
            if value is not None:
                op = m.group(0)[len(m.group(1)) :].lstrip()
                negated = op.startswith("!=") or _negated_before(part, m.start())
                yield m.group(1), value.replace("\\\\", "\\"), negated
        end = part.rfind(")")
        if end != -1:
            for m in _LIST.finditer(part, 0, end + 1):
                op = m.group(0)[len(m.group(1)) : m.group(0).index("(")]
                negated = bool(re.search(r"(?i)\bnot\b", op)) or _negated_before(
                    part, m.start()
                )
                for item in _LIST_ITEM.finditer(m.group(2)):
                    value = (
                        item.group(1) if item.group(1) is not None else item.group(2)
                    )
                    if (
                        value is None
                        and bare
                        and item.group(3).upper() not in ("OR", "AND", "NOT")
                    ):
                        value = item.group(3)
                    if value is not None:
                        yield m.group(1), value, negated


_NOT_BEFORE = re.compile(r"(?i)(?:\bnot|!)\s*\(?\s*$|(?:^|[\s(])-$")


def _negated_before(part: str, start: int) -> bool:
    """Whether NOT, not, ! (or Lucene's -) stands just before ``start``."""
    return bool(_NOT_BEFORE.search(part[max(0, start - 12) : start]))


def _iter_strings(
    node: Any, field: Optional[str] = None
) -> Iterable[tuple[Optional[str], str]]:
    if isinstance(node, dict):
        for key, child in node.items():
            yield from _iter_strings(child, str(key) if key is not None else field)
        return
    if isinstance(node, list):
        for child in node:
            yield from _iter_strings(child, field)
        return
    if isinstance(node, str):
        yield field, node


def _findings_for(field: Optional[str], value: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    field_name = field or ""
    modifiers = set(field_name.lower().split("|")[1:])
    if "fieldref" in modifiers:
        return []  # the value names another field, not a literal
    if _is_user_agent_field(field_name):
        return []  # versions (Firefox 1.9.2.13), never an address or host

    for token in _IPV4.findall(value):
        kind, literal = _classify_ip_token(token)
        if kind is None or literal is None:
            continue
        findings.append(_finding(kind, literal, field_name))

    for token in _TOKEN.findall(value):
        ip_token = _unbracket_ip(token)
        if ":" not in ip_token:
            continue
        kind, literal = _classify_ip_token(ip_token)
        if kind is None or literal is None:
            continue
        findings.append(_finding(kind, literal, field_name))

    hosts = [] if _is_path_field(field_name) else _env_hosts(value)
    for name in hosts:
        findings.append(_finding("hostname", name, field_name))
    if not hosts and not _is_path_field(field_name) and _is_env_host_suffix(value):
        findings.append(_finding("hostname", value.strip(), field_name))

    # A fragment (|contains AUTHORI, |startswith MSOL_) is no one account.
    if _is_user_field(field_name) and not modifiers & _PARTIAL_MODIFIERS:
        person = _specific_person(value)
        if person is not None:
            findings.append(_finding("user", person, field_name))

    host = _host_finding(field_name, value)
    if host is not None and host["value"].lower() not in {h.lower() for h in hosts}:
        findings.append(host)

    return findings


def _host_finding(field: Optional[str], value: str) -> Optional[dict[str, str]]:
    """The finding for one bare host named on a host field, or None."""
    if not field or not _is_host_field(field):
        return None
    host = _single_host(value)
    return _finding("hostname", host, field) if host is not None else None


def _unbracket_ip(token: str) -> str:
    if token.startswith("[") and token.endswith("]") and token.count("]") == 1:
        return token[1:-1]
    return token


def _is_env_host_suffix(value: str) -> bool:
    """``*.local`` / ``.corp.local`` — environment TLD without a host label."""
    token = value.strip().strip("'\"")
    if token.startswith("*"):
        token = token[1:]
    if not token.startswith("."):
        return False
    labels = [part for part in token.lower().split(".") if part]
    # ".local" alone is every mDNS name; ".corp.local" names one site.
    return len(labels) >= 2 and labels[-1] in _ENV_TLDS


def _classify_ip_token(token: str) -> tuple[Optional[str], Optional[str]]:
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return None, None
        if network in _SPECIAL_BLOCKS or network in _PLATFORM_NETWORKS:
            return None, None
        if network.num_addresses == 1 and network[0] in _PLATFORM_ADDRESSES:
            return None, None
        if _within(network, _PLATFORM_RANGES):
            return None, None
        if not _within(network, _PRIVATE_BLOCKS) and (
            _within(network, _SPECIAL_BLOCKS)
            or network.prefixlen <= _PROVIDER_PREFIX[network.version]
        ):
            return None, None
        return "cidr", token
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return None, None
    if ip.is_loopback or ip.is_link_local or ip in _PLATFORM_ADDRESSES:
        return None, None
    if _within(ipaddress.ip_network(ip), _PLATFORM_RANGES):
        return None, None
    if ip == _IPV4_BROADCAST or ipaddress.ip_network(ip) in _SPECIAL_BLOCKS:
        return None, None
    return "ip", token


def _within(network: Any, blocks: Iterable[Any]) -> bool:
    return any(network.version == b.version and network.subnet_of(b) for b in blocks)


def _env_hosts(value: str) -> list[str]:
    """Environment-TLD names in ``value`` that name a host: not a path segment
    (/etc/rc.local), a file (logonUI.exe.local), a reserved name or a platform's."""
    hosts = []
    for m in _ENV_HOST.finditer(value):
        before = value[max(0, m.start() - 2) : m.start()]
        if before.endswith("/") and not before.endswith("//"):
            continue
        name = m.group(0).lower()
        labels = name.split(".")
        if (
            any(name == w or name.endswith("." + w) for w in _WELL_KNOWN_NAMES)
            or labels[-2] in _FILE_LABELS
            or _RESERVED_LABELS & set(labels)
        ):
            continue
        hosts.append(m.group(0))
    return hosts


def _is_path_field(field: str) -> bool:
    """A field holding a file or config path (TargetFilename, ImageLoaded, cfgpath)."""
    stem = _field_stem(field)
    return any(w in stem for w in ("path", "file", "image", "folder", "directory"))


def _is_user_agent_field(field: str) -> bool:
    base = field.split("|", 1)[0].lower()
    return "useragent" in re.sub(r"[-_.]", "", base)


def _is_user_field(field: str) -> bool:
    # ECS keeps the account in user.name (source.user.name, user.target.name, ...),
    # whose stem is "name".
    parts = field.split("|", 1)[0].lower().split(".")
    if parts[-1] == "name" and "user" in parts[:-1]:
        return True
    stem = _field_stem(field)
    if stem in _USER_FIELDS:
        return True
    return stem.endswith("username") or stem.endswith("accountname")


def _is_host_field(field: str) -> bool:
    base, _, mods = field.partition("|")
    if _PARTIAL_MODIFIERS & set(mods.lower().split("|")):
        return False
    if base.lower().startswith("esql."):
        return False  # a column the query computes: often an internet domain
    parts = base.lower().split(".")
    # ECS host.name / host.hostname, and *.host.name under another object.
    if len(parts) > 1 and parts[-2] == "host" and parts[-1] in ("name", "hostname"):
        return True
    return _field_stem(base) in _HOST_FIELDS


def _single_host(value: str) -> Optional[str]:
    """A literal single host name: not a pattern, placeholder or IP address."""
    raw = value.strip().strip("'\"")
    if raw.lower() in _HOST_PLACEHOLDERS or not _HOST_VALUE.match(raw):
        return None
    if not any(c.isalpha() for c in raw):
        return None  # a number or IP: the address checks own those
    if "." in raw:
        # Not bare: the environment-host check owns .corp/.local/.internal/.lan
        # names, and any other dotted name is an internet domain (an IOC).
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        return raw


def _field_stem(field: str) -> str:
    base = field.split("|", 1)[0]
    last = base.split(".")[-1]
    return last.lower().replace("-", "").replace("_", "")


def _specific_person(value: str) -> Optional[str]:
    raw = value.strip().strip("'\"")
    if not raw or "*" in raw or "?" in raw:
        return None
    if raw.lower() in _WELL_KNOWN_PRINCIPALS:
        return None
    principal = raw.split("\\")[-1]
    principal = principal.split("@")[0].strip()
    if not principal or _SID.match(principal):
        return None
    if principal.endswith("$"):
        return None
    folded = principal.lower().replace(" ", "")
    if folded in _WELL_KNOWN_USERS or _SERVICE_ACCOUNT.match(folded):
        return None
    if not _PERSON_USER.match(principal):
        return None
    return principal


def _finding(kind: str, value: str, field: str) -> dict[str, str]:
    return {"kind": kind, "value": value, "field": field}


def _guidance(findings: list[dict[str, str]]) -> str:
    literals = ", ".join(f"{item['kind']} {item['value']}" for item in findings)
    return f"Rule is keyed to environment-specific literals ({literals}). {_REWRITE}"
