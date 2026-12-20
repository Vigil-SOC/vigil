"""The credential_process bridge for an MCP server that always opens a named
profile (awslabs' ``aws-security``), so it reads neither environment keys nor
the host's chain unless a profile hands them over.

``child_env`` is what the backend puts in that server's env: ``PROFILE`` as its
config and credentials files, the card's mode and role, and the keys in
``access_keys`` mode only. The host's own credential pointers travel as
``HOST_PREFIX`` + name (``child_env.aws_pointer_env``), so the server itself
cannot sign in with them. Run as ``python -m core.integrations._base.aws_profile``,
the bridge puts them back, builds the card's session with the shared builder
from env alone (the server has no database or secret store) and prints the
SDK's credential_process JSON, with the expiry of temporary credentials so the
SDK asks again before they lapse.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, Mapping

# Relative to the server's cwd: the repo root, under the runner and as a stdio child.
PROFILE = "core/integrations/_base/aws_profile.ini"
HOST_PREFIX = "VIGIL_HOST_"
# The interpreter the profile runs the bridge with (it needs boto3 and PYTHONPATH).
PYTHON = "VIGIL_AWS_PYTHON"
_MODE = "VIGIL_AWS_AUTH_MODE"
_ROLE_ARN = "VIGIL_AWS_ROLE_ARN"
_EXTERNAL_ID = "VIGIL_AWS_EXTERNAL_ID"
_SESSION_NAME = "VIGIL_AWS_SESSION_NAME"
_KEYS = {
    "access_key_id": "AWS_ACCESS_KEY_ID",
    "secret_access_key": "AWS_SECRET_ACCESS_KEY",
}
_PROFILE_VARS = ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE")


def child_env(config: Mapping[str, Any], session_name: str) -> Dict[str, str]:
    """The server's env from a card: the profile, and only the selected mode's fields."""
    from core.integrations._base import aws

    mode = aws.auth_mode(config)
    env = {var: PROFILE for var in _PROFILE_VARS[:2]}
    env.update({"AWS_PROFILE": "default", _MODE: mode, _SESSION_NAME: session_name})
    if mode == aws.ACCESS_KEYS:
        env.update({var: str(config[f]) for f, var in _KEYS.items() if config.get(f)})
    else:
        for name, field in ((_ROLE_ARN, "role_arn"), (_EXTERNAL_ID, "external_id")):
            if config.get(field):
                env[name] = str(config[field])
    return env


def _credentials() -> Dict[str, Any]:
    from botocore.exceptions import NoCredentialsError

    from core.integrations._base import aws

    # The profile's pointers gone and the host's back under their own names:
    # otherwise this session would run this bridge again.
    for var in _PROFILE_VARS:
        os.environ.pop(var, None)
    for name in [n for n in os.environ if n.startswith(HOST_PREFIX)]:
        os.environ[name[len(HOST_PREFIX) :]] = os.environ.pop(name)
    config = {
        "auth_mode": os.environ.get(_MODE),
        "role_arn": os.environ.get(_ROLE_ARN),
        "external_id": os.environ.get(_EXTERNAL_ID),
        "region": os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
        **{f: os.environ.get(var) for f, var in _KEYS.items()},
    }
    if config["auth_mode"] != aws.ACCESS_KEYS:
        # The chain must not find the card's keys in env either.
        for var in _KEYS.values():
            os.environ.pop(var, None)
    credentials = aws.session_for(
        config, os.environ.get(_SESSION_NAME) or "vigil"
    ).get_credentials()
    if credentials is None:
        raise NoCredentialsError()
    frozen = credentials.get_frozen_credentials()
    out: Dict[str, Any] = {
        "Version": 1,
        "AccessKeyId": frozen.access_key,
        "SecretAccessKey": frozen.secret_key,
    }
    if frozen.token:
        out["SessionToken"] = frozen.token
    # Refreshable credentials (an assumed role, web identity, a container or
    # instance role) know when they lapse; static keys do not.
    expiry = getattr(credentials, "_expiry_time", None)
    if expiry is not None:
        out["Expiration"] = expiry.isoformat()
    return out


def main() -> int:
    try:
        # The credential_process contract: the JSON is the SDK's input on our
        # stdout pipe, never a log. Written to the fd, not through print/logging.
        os.write(sys.stdout.fileno(), (json.dumps(_credentials()) + "\n").encode())
    except Exception as exc:  # noqa: BLE001 - the SDK shows stderr; never a secret
        from botocore.exceptions import ClientError

        code = isinstance(exc, ClientError) and exc.response.get("Error", {}).get(
            "Code"
        )
        print(f"Vigil AWS profile: {code or type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
