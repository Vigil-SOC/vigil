"""Shared helpers for Elasticsearch/OpenSearch search parameters.

An index name is interpolated into the request path and a time range into date
math, so both are checked before they reach either.
"""

import re

# Index names, wildcards, comma lists (including ``-`` exclusions) and
# cross-cluster ``remote:index`` targets. No path, query or fragment characters.
_INDEX_ENTRY = re.compile(r"^[A-Za-z0-9._*:-]+$")
_TIME_RANGE = re.compile(r"^[0-9]{1,6}[smhdwMy]$")
# Dot-prefixed names are system and hidden indices (.security, .opendistro_security,
# .kibana, ...), readable by a superuser account. Only the alert indices a SOC reads
# are allowed; a plain wildcard does not expand to hidden indices.
_DOT_INDEX_ALLOWED = (".alerts-", ".internal.alerts-", ".siem-signals-")
_OPENSEARCH_FINDINGS = re.compile(r"\.opensearch-sap-.+-findings-.+")


def validate_index(index: str) -> str:
    """Return ``index`` unchanged if it names only indices, else raise ValueError."""
    if not isinstance(index, str) or not index:
        raise ValueError("index must be a non-empty string")
    for entry in index.split(","):
        # Names starting with "_" are API endpoints; "." and ".." are path segments.
        if (
            not _INDEX_ENTRY.match(entry)
            or entry.startswith("_")
            or entry.lstrip("-").startswith("_")
            or ".." in entry
            or entry in (".", "-.")
        ):
            raise ValueError(f"Invalid index name: {index!r}")
        # remote:index and index::selector name the same index
        name = entry.split("::")[0].rsplit(":", 1)[-1]
        if (
            name.startswith(".")
            and not name.startswith(_DOT_INDEX_ALLOWED)
            and not _OPENSEARCH_FINDINGS.fullmatch(name)
        ):
            raise ValueError(f"System index not searchable: {entry!r}")
    return index


def validate_time_range(time_range: str) -> str:
    """Return ``time_range`` if it is a relative duration such as ``24h``."""
    if not isinstance(time_range, str) or not _TIME_RANGE.match(time_range):
        raise ValueError(
            f"Invalid time_range: {time_range!r}; use a number and a unit, e.g. '24h', '7d'"
        )
    return time_range


def timestamp_filter(time_range: str, gte: object = None, lte: object = None) -> dict:
    """``now-{range}``, or ``[gte, lte]`` when a caller already anchored both.

    A re-decision passes the window that ends at the close. A live call passes
    neither bound and keeps the relative range.
    """
    span = validate_time_range(time_range)
    if isinstance(gte, str) and gte.strip() and isinstance(lte, str) and lte.strip():
        return {"range": {"@timestamp": {"gte": gte, "lte": lte}}}
    return {"range": {"@timestamp": {"gte": f"now-{span}"}}}


def multi_match_query(value: str, fields: list[str], hours: int) -> dict:
    """Match an indicator in the provider's fields over the requested lookback."""
    return {
        "bool": {
            "must": [{"multi_match": {"query": value, "fields": fields}}],
            "filter": [{"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}],
        }
    }
