"""Create a Jira issue with the configured integration's credentials.

The one POST behind a case export (``services/api/routers/jira_export.py``) and
a drafted cloud fix's ticket (``core/response/open_fix.py``, #6587).
"""

from __future__ import annotations

from typing import Any, Dict, Mapping

import httpx

# requests followed redirects by default, httpx does not — and Jira Cloud
# redirects on site moves and context-path changes.
_FOLLOW_REDIRECTS = True


def create_issue(jira: Mapping[str, Any], fields: Dict[str, Any]) -> str:
    """The new issue's key. ``jira`` is the resolved integration config (url,
    username, api_token); an HTTP error raises ``httpx.HTTPStatusError``."""
    response = httpx.post(
        f"{jira['url']}/rest/api/2/issue",
        auth=(jira["username"], jira["api_token"]),
        headers={"Content-Type": "application/json"},
        json={"fields": fields},
        timeout=30,
        follow_redirects=_FOLLOW_REDIRECTS,
    )
    response.raise_for_status()
    key = response.json().get("key")
    if not key:
        raise RuntimeError("Jira did not return an issue key")
    return key
