"""The one place in Python that still reads a call's row count back out of the text the model
saw. A run recorded before count was journaled on the call carries it only there, and ledgers are
insert-only. Callers use it only for a call with no ``count``; nothing that reads a run recorded
now may. Do not edit the pattern: it describes wording already on disk."""

import json
import re
from collections.abc import Mapping
from typing import Optional

# "N row(s) from <source>" opens every rendered tool result.
_ROWS = re.compile(r"^(?:<vigil:tool_result[^>]*>\s*)?(\d+) rows?\b")
_BODY = re.compile(r"^<vigil:tool_result[^>]*>\n?(.*?)\n?</vigil:tool_result>$", re.S)


def rows_in(result: str) -> Optional[int]:
    """Rows a call got back. A tool that wraps its answer ({success, query,
    results: [...]}, as the Splunk tools do) says one row, the wrapper."""
    said = _ROWS.match(result)
    if not said:
        return None
    count = int(said.group(1))
    if count != 1:
        return count
    found = _BODY.match(result)
    body = found.group(1) if found else result
    try:
        parsed = json.loads(body.split("\n", 1)[1])
    except (IndexError, ValueError):
        return count
    only = parsed[0] if isinstance(parsed, list) and len(parsed) == 1 else None
    if isinstance(only, Mapping) and isinstance(only.get("results"), list):
        return len(only["results"])
    return count
