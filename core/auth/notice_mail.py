"""A notice's email, hidden for a recipient who may not clear identities (#7123).

``core.platform`` may not import the domains, so the notice module calls the
shield this module registers when it is imported. Imported by what sends notices
(``token_notices``, the audit feed); a process without it sends no hidden mail.
"""

from __future__ import annotations

import asyncio
from typing import Optional
from urllib.parse import parse_qs, urlparse

from core.platform import notices


def shield(
    user_id: str, subject: str, body: str, link: Optional[str]
) -> tuple[str, str]:
    """``subject`` and ``body`` as ``user_id`` may read them: unchanged for a
    holder of ``entities.clear``, else hidden together over the values of the
    readable case the notice links to, as the bell is at the reply edge. The
    console link the body may carry is kept: hiding would rewrite its private
    address. Raises on any failure; the caller sends nothing."""
    from core.auth.hidden_identities import hide
    from core.auth.permissions import ENTITIES_CLEAR, missing_permission
    from core.cases.case_access import readable
    from core.cases.case_brief import case_values
    from core.config import get_settings

    # A refused check reads as no permission.
    if not missing_permission(user_id, ENTITIES_CLEAR):
        return subject, body
    case = next(iter(parse_qs(urlparse(link or "").query).get("case", [])), None)
    known = (
        asyncio.run(case_values(case, run_content=False))
        if case and readable(case)
        else []
    )
    base = get_settings().vigil_frontend_url.strip().rstrip("/")
    console = f"{base}{link}" if base and link else None
    pieces = body.split(console) if console and console in body else [body]
    hidden = hide([subject, *pieces], known=known)
    return hidden[0], (console or "").join(hidden[1:])


notices.register_mail_shield(shield)
