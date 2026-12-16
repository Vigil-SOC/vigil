"""The close-time ceiling for a re-decision run's search tools (#5092).

One place, called from ``tools_router._run`` before the tool. The tools honor
the arguments this sets (Splunk ``latest``, Elastic and OpenSearch
``time_gte``/``time_lte``, Security Lake ``end``) and otherwise search as they
always have. Other query text is left alone.

A bound the model gave that reads past the close is refused, never moved: a
Splunk ``latest``, an Elastic or OpenSearch ``time_lte``, a Security Lake ``end``.
So is one that cannot be read, since it cannot be held to the close. A bound the
model left out is filled in (the close for an end), and a ``time_gte`` it gave is
kept. Every refusal names the close.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

_TOOLS = (
    "splunk_execute",
    "elastic_search_logs",
    "opensearch_search_logs",
    "security_lake_query",
)
_SPAN = re.compile(r"^(\d{1,6})([smhdwMy])$")
_UNIT = {
    "s": timedelta(seconds=1),
    "m": timedelta(minutes=1),
    "h": timedelta(hours=1),
    "d": timedelta(days=1),
    "w": timedelta(weeks=1),
    "M": timedelta(days=30),
    "y": timedelta(days=365),
}
_LATEST = re.compile(
    r"""(?<![A-Za-z0-9_])latest\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s|"']+))""",
    re.IGNORECASE,
)
_RELATIVE = re.compile(
    r"^(?P<sign>[-+])(?P<num>\d+)(?P<unit>s|min|m|h|d|w|mon|y)"
    r"(?:@(?P<snap>s|m|h|d|w|mon|y))?$",
    re.IGNORECASE,
)
_SPLUNK_ABS = (
    "%m/%d/%Y:%H:%M:%S.%f",
    "%m/%d/%Y:%H:%M:%S",
    "%m/%d/%Y",
)


class SearchAfterClose(Exception):
    """A time bound the model gave (a Splunk ``latest``, an Elastic or OpenSearch
    ``time_lte``, a Security Lake ``end``) is after the close, or unreadable."""


def _leaf(tool: str) -> str:
    for name in _TOOLS:
        if tool == name or tool.endswith("_" + name):
            return name
    return ""


def _duration(span: str) -> timedelta:
    match = _SPAN.match(span.strip())
    if match is None:
        raise SearchAfterClose(
            "time_range is not a duration this search can hold to the close"
        )
    count, unit = match.groups()
    return int(count) * _UNIT[unit]


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _snap(moment: datetime, unit: str) -> datetime:
    unit = unit.lower()
    if unit == "s":
        return moment.replace(microsecond=0)
    if unit == "m":
        return moment.replace(second=0, microsecond=0)
    if unit == "h":
        return moment.replace(minute=0, second=0, microsecond=0)
    if unit == "d":
        return moment.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "w":
        midnight = moment.replace(hour=0, minute=0, second=0, microsecond=0)
        return midnight - timedelta(days=midnight.weekday())
    if unit == "mon":
        return moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if unit == "y":
        return moment.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
    return moment


def _relative_unit(unit: str) -> timedelta:
    unit = unit.lower()
    if unit == "min":
        unit = "m"
    if unit == "mon":
        return _UNIT["M"]
    return _UNIT[unit]


def _absolute(value: str, now: datetime) -> Optional[datetime]:
    text = value.strip()
    if not text:
        return None
    folded = text.lower()
    if folded in ("now", "now()"):
        return now
    if folded.startswith("@"):
        return _snap(now, folded[1:])
    relative = _RELATIVE.match(text)
    if relative is not None:
        sign = -1 if relative.group("sign") == "-" else 1
        moment = now + sign * int(relative.group("num")) * _relative_unit(
            relative.group("unit")
        )
        snap = relative.group("snap")
        return moment if snap is None else _snap(moment, snap)
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        stamp = float(text)
        if stamp > 10_000_000_000:
            stamp /= 1000.0
        return datetime.fromtimestamp(stamp, timezone.utc)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
    if parsed is not None:
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    for pattern in _SPLUNK_ABS:
        try:
            return datetime.strptime(text, pattern).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _inline_latest_after(query: str, close: datetime) -> bool:
    """True when a ``latest=`` in the SPL is after the close, or cannot be read."""
    now = datetime.now(timezone.utc)
    for match in _LATEST.finditer(query or ""):
        raw = next(group for group in match.groups() if group is not None)
        moment = _absolute(raw, now)
        if moment is None or moment > close:
            return True
    return False


def _after(name: str, close: datetime) -> SearchAfterClose:
    return SearchAfterClose(
        f"{name} is after this run's close ({_iso(close)}); a re-decision reads "
        f"nothing later. Search up to {_iso(close)} or earlier."
    )


def _unreadable(name: str, close: datetime) -> SearchAfterClose:
    return SearchAfterClose(
        f"{name} could not be read, so it cannot be held to this run's close "
        f"({_iso(close)}). Give an ISO 8601 time at or before it."
    )


def _cap_end(value: Any, close: datetime) -> str:
    # Read the end with the lake's own parser and forward the canonical form,
    # so the value compared to the close is the value the query runs with.
    from core.integrations.amazon_security_lake.lake import LakeError, parse_time

    if value is None or (isinstance(value, str) and not value.strip()):
        return _iso(close)
    try:
        moment = parse_time(value, "end")
    except LakeError:
        raise _unreadable("end", close) from None
    if moment > close:
        raise _after("end", close)
    return _iso(moment)


def _bound(value: Any, name: str, close: datetime) -> Optional[datetime]:
    """An Elastic or OpenSearch bound, read as the tool reads it, held to the close."""
    from core.agents.mcp_tools import MCPFailure
    from core.integrations._base.search_params import parse_bound

    try:
        moment = parse_bound(value, name)
    except MCPFailure:
        raise _unreadable(name, close) from None
    if moment is not None and moment > close:
        raise _after(name, close)
    return moment


def _cap_window(args: Dict[str, Any], close: datetime) -> Dict[str, Any]:
    """Keep the bounds the model gave; fill the missing ones from the close."""
    start = _bound(args.get("time_gte"), "time_gte", close)
    end = _bound(args.get("time_lte"), "time_lte", close) or close
    if start is None:
        start = end - _duration(str(args.get("time_range") or "24h"))
    return {**args, "time_gte": _iso(start), "time_lte": _iso(end)}


def cap_search_args(tool: str, args: Dict[str, Any], close: datetime) -> Dict[str, Any]:
    """The arguments to send, held so the search ends at ``close``.

    Raises ``SearchAfterClose`` when a bound the model gave is after the close
    or unreadable. Every other argument is unchanged.
    """
    name = _leaf(tool)
    if not name:
        return args
    capped = dict(args)
    if name == "splunk_execute":
        if _inline_latest_after(str(capped.get("spl_query") or ""), close):
            raise SearchAfterClose(
                f"latest in the SPL is after this run's close ({_iso(close)}) or "
                f"cannot be read. Use latest at or before {_iso(close)}."
            )
        capped["latest"] = f"{close.timestamp():.3f}"
        return capped
    if name in ("elastic_search_logs", "opensearch_search_logs"):
        return _cap_window(capped, close)
    capped["end"] = _cap_end(capped.get("end"), close)
    return capped
