"""One AWS session builder for every integration that may assume a role.

The base is this process's default credential chain (instance or pod role, a
mounted shared config, environment). A ``role_arn`` wraps it in credentials
that assume that role and refresh themselves before they expire.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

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
