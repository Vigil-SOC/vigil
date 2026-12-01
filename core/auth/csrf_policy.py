"""What the CSRF settings exempt or loosen, shared by the middleware, the
start-up refusal (services/api/middleware/csrf.py) and the Day 1 Report."""

from typing import Optional

from core.auth.auth_cookies import context_path_prefix
from core.config import get_settings

# CSRF defends a browser session driven by a cookie. These are reached with a
# credential in a header instead, by something that is not a browser -- webhooks,
# the /mcp surface, and the agent layer's /internal endpoints -- so there is no
# ambient authority for a forged request to borrow, and a caller that cannot be
# handed a csrf_token cookie could not satisfy the check anyway.
#
# Ingestion is absent on purpose. It authenticates with the session cookie from
# the console (a bearer token is only the fallback), so a path exemption would
# leave that cookie unprotected. A cookieless ingestion request is handled in
# dispatch, not by listing the path here.
#
# Always, rather than by default. An operator's list is added to these, not
# substituted for them: every shipped config already names a list, so a default
# that a list replaces is a default nothing runs. The one thing dropping one of
# these could achieve is refusing every call to it -- there is no protection on
# the other side of the trade, because the check these skip is one their callers
# have no way to pass. /internal/ still runs through _apply_context_path: the
# routers are mounted under VIGIL_CONTEXT_PATH, so the prefixed form is the one
# a sub-path deploy actually serves.
_ALWAYS_EXEMPT = ("/api/webhooks/", "/mcp", "/internal/")


def _apply_context_path(path: str, prefix: str) -> str:
    """Prefix an app-root path with VIGIL_CONTEXT_PATH.

    Already-prefixed paths (``{prefix}/api/...``) are left alone so an
    operator can set fully qualified VIGIL_CSRF_EXEMPT_PATHS without
    doubling. The skip is ``{prefix}/api``, not ``{prefix}/``, so a
    context path of ``/api`` does not treat Helm's ``/api/webhooks/``
    as already done.
    """
    if not path.startswith("/"):
        path = "/" + path
    if not prefix:
        return path
    if path == prefix or path == prefix + "/api" or path.startswith(prefix + "/api/"):
        return path
    return f"{prefix}{path}"


def _parse_exempt_paths(
    raw: Optional[str], context_path: Optional[str] = None
) -> tuple:
    prefix = context_path_prefix() if context_path is None else context_path.rstrip("/")
    configured = tuple(p.strip() for p in raw.split(",") if p.strip()) if raw else ()
    # Deduplicated after the context path is applied, not before: an operator
    # who wrote a path fully qualified names the same prefix as the always-exempt
    # one that gets qualified here, and the two are only equal once both are.
    # dict.fromkeys rather than a set so the order stays the one a reader of the
    # config sees.
    return tuple(
        dict.fromkeys(
            _apply_context_path(p, prefix) for p in _ALWAYS_EXEMPT + configured
        )
    )


def csrf_loosening() -> Optional[str]:
    """What the settings do to undo CSRF protection, or None when none does.

    Exempt paths are compared in their normalized form, so a sub-path of an
    always-exempt prefix is not a loosening. Whatever ENVIRONMENT says.
    """
    settings = get_settings()
    if not settings.vigil_csrf_enabled:
        return "VIGIL_CSRF_ENABLED=false turns CSRF protection off. Set it to true"
    if settings.vigil_csrf_report_only:
        return (
            "VIGIL_CSRF_REPORT_ONLY=true logs CSRF violations but lets them "
            "through. Set it to false"
        )
    always = _parse_exempt_paths(None)
    extra = [
        p
        for p in _parse_exempt_paths(settings.vigil_csrf_exempt_paths)
        if not p.startswith(always)
    ]
    if not extra:
        return None
    return (
        f"VIGIL_CSRF_EXEMPT_PATHS exempts {', '.join(extra)} from CSRF "
        "checks, which leaves cookie-authenticated routes unprotected. "
        "Remove those entries"
    )
