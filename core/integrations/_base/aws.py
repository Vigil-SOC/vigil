"""One AWS session builder for every integration that may assume a role.

The base is this process's default credential chain (instance or pod role, a
mounted shared config, environment). A ``role_arn`` wraps it in credentials
that assume that role and refresh themselves before they expire. A card with an
``auth_mode`` (``session_for``) chooses between that and a saved key pair, and
the role ARN and External ID rules every AWS card saves under live here too.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional

import boto3
from botocore.config import Config
from botocore.credentials import (
    AssumeRoleCredentialFetcher,
    DeferredRefreshableCredentials,
)
from botocore.exceptions import NoCredentialsError

_STS_CONFIG = Config(
    connect_timeout=3, read_timeout=5, retries={"total_max_attempts": 2}
)
# STS's RoleSessionName: 2-64 of these.
_SESSION_NAME_BAD = re.compile(r"[^\w+=,.@-]")
# An IAM role in any partition; a path may sit before the role's name.
_ROLE_ARN = re.compile(
    r"arn:aws(?:-cn|-us-gov)?:iam::\d{12}:role/(?:[\w+=,.@-]+/)*[\w+=,.@-]{1,64}",
    re.ASCII,
)
# STS's ExternalId rule.
_EXTERNAL_ID = re.compile(r"[\w+=,.@:/-]{2,1224}", re.ASCII)

IAM_ROLE = "iam_role"
ACCESS_KEYS = "access_keys"
# roles_anywhere joins these in #6642.
AUTH_MODES = (IAM_ROLE, ACCESS_KEYS)


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``auth_mode``, ``role_arn`` or
    ``external_id``; None when it can, is unset, or the field is another."""
    if value is None or value == "":
        return None
    if field == "auth_mode":
        if value not in AUTH_MODES:
            return f"must be one of {', '.join(AUTH_MODES)}"
    elif field == "role_arn":
        if not isinstance(value, str) or not _ROLE_ARN.fullmatch(value.strip()):
            return "must be an IAM role ARN, arn:aws:iam::<account id>:role/<name>"
    elif field == "external_id":
        if not isinstance(value, str) or not _EXTERNAL_ID.fullmatch(value):
            return "must be 2 to 1224 letters, digits or +=,.@:/-_"
    return None


def role_refusal(config: Mapping[str, Any]) -> Optional[str]:
    """An External ID is only sent when a role is assumed."""
    if config.get("external_id") and not config.get("role_arn"):
        return "external_id is set without role_arn"
    return None


def auth_mode(config: Mapping[str, Any]) -> str:
    """The saved mode; unset, a card with both keys saved predates it."""
    if mode := config.get("auth_mode"):
        return str(mode)
    keys = config.get("access_key_id") and config.get("secret_access_key")
    return ACCESS_KEYS if keys else IAM_ROLE


def build_session(
    role_arn: Optional[str],
    external_id: Optional[str],
    session_name: str,
    region: Optional[str] = None,
) -> boto3.Session:
    """The default chain of this process, assuming ``role_arn`` when one is set.

    STS is called in ``region`` when given, else the base session's region.
    """
    base = boto3.Session()
    if not role_arn:
        return base
    sts_region = region or base.region_name or "us-east-1"
    extra: Dict[str, Any] = {
        "RoleSessionName": _SESSION_NAME_BAD.sub("-", session_name)[:64]
    }
    if external_id:
        extra["ExternalId"] = external_id
    source = base.get_credentials()
    if source is None:
        raise NoCredentialsError()
    fetcher = AssumeRoleCredentialFetcher(
        client_creator=lambda svc, **kw: base.client(
            svc, region_name=sts_region, config=_STS_CONFIG, **kw
        ),
        source_credentials=source,
        role_arn=role_arn,
        extra_args=extra,
    )
    botocore_session = base._session  # noqa: SLF001 - the documented refresh hook
    botocore_session._credentials = DeferredRefreshableCredentials(  # noqa: SLF001
        refresh_using=fetcher.fetch_credentials, method="assume-role"
    )
    return boto3.Session(botocore_session=botocore_session)


def session_for(config: Mapping[str, Any], session_name: str) -> boto3.Session:
    """The session a card's ``auth_mode`` names, from that mode's fields only:
    ``access_keys`` never reaches the default chain, ``iam_role`` never reads a
    saved key. ``region`` is the STS region; each client names its own."""
    mode = auth_mode(config)
    region = config.get("region") or None
    if mode == ACCESS_KEYS:
        if not (config.get("access_key_id") and config.get("secret_access_key")):
            raise NoCredentialsError()
        return boto3.Session(
            aws_access_key_id=config["access_key_id"],
            aws_secret_access_key=config["secret_access_key"],
            region_name=region,
        )
    if mode == IAM_ROLE:
        return build_session(
            (config.get("role_arn") or "").strip() or None,
            config.get("external_id") or None,
            session_name,
            region,
        )
    raise ValueError(f"auth_mode {mode!r} is not one of {', '.join(AUTH_MODES)}")
