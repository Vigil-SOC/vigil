"""
Authentication Middleware - JWT validation and RBAC enforcement.

The active-user dependency and permission checks. Current-user resolution and
the DEV_MODE bypass live in ``core.auth.current_user`` (so contract routers can
depend on them without a ``core -> services`` import); ``get_current_user`` is
re-exported here for existing importers.
"""

from fastapi import Depends, HTTPException, status

from core.auth.current_user import get_current_user  # noqa: F401  (re-export)
from core.storage.models import User


async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """
    Dependency to get current active user.

    Args:
        current_user: Current user from get_current_user

    Returns:
        Current active User object
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive"
        )
    return current_user

