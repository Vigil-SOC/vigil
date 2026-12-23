"""One AWS session builder for every integration that may assume a role.

The base is this process's default credential chain (instance or pod role, a
mounted shared config, environment). A ``role_arn`` wraps it in credentials
that assume that role and refresh themselves before they expire. A card with an
``auth_mode`` (``session_for``) chooses between that, a saved key pair, and IAM
Roles Anywhere (a saved X.509 certificate and key exchanged for credentials),
and the ARN, External ID and PEM rules every AWS card saves under live here too.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.credentials import (
    AssumeRoleCredentialFetcher,
    DeferredRefreshableCredentials,
)
from botocore.exceptions import ClientError, NoCredentialsError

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
# A Roles Anywhere trust anchor or profile; its region is where CreateSession goes.
_RA_ARN = re.compile(
    r"arn:aws(?:-cn|-us-gov)?:rolesanywhere:(?P<region>[a-z]{2}(?:-[a-z]+)+-\d):\d{12}:"
    r"(?P<kind>trust-anchor|profile)/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
    re.ASCII,
)
# CreateSession answers with a status and a message; the error code a caller
# shows (never the message) is the one its API reference lists for that status.
_RA_CODES = {400: "ValidationException", 403: "AccessDeniedException"}

IAM_ROLE = "iam_role"
ACCESS_KEYS = "access_keys"
ROLES_ANYWHERE = "roles_anywhere"
AUTH_MODES = (IAM_ROLE, ACCESS_KEYS, ROLES_ANYWHERE)
# The cards with no key fields (Security Lake, the SQS relay).
ROLE_MODES = (IAM_ROLE, ROLES_ANYWHERE)
ROLES_ANYWHERE_FIELDS = (
    "trust_anchor_arn",
    "profile_arn",
    "role_arn",
    "certificate",
    "private_key",
    "certificate_chain",
)
# Everything session_for reads: a session cached on these is rebuilt when one changes.
SESSION_FIELDS = (
    "auth_mode",
    "role_arn",
    "external_id",
    "access_key_id",
    "secret_access_key",
    "region",
    "trust_anchor_arn",
    "profile_arn",
    "certificate",
    "private_key",
    "certificate_chain",
)


def roles_anywhere_fields(file_env: Mapping[str, str] = {}) -> tuple:
    """A card's Roles Anywhere fields beside its ``role_arn``: the PEMs are
    secret, and a file to a server that reads them by ``file_env``."""
    from core.integrations._base.descriptor import IntegrationField

    return (
        IntegrationField("trust_anchor_arn"),
        IntegrationField("profile_arn"),
        *(
            IntegrationField(f, secret=True, file_env=file_env.get(f))
            for f in ("certificate", "private_key", "certificate_chain")
        ),
    )


def auth_fields(
    options: Tuple[Tuple[str, str], ...],
    help: str,
    role_placeholder: str,
    role_help: str,
    default: str = IAM_ROLE,
    file_env: Mapping[str, str] = {},
) -> tuple:
    """A card's Authentication select and each mode's fields, with the form's
    text, in form order: ``options`` are the card's own modes (Roles Anywhere is
    added). The rules ``field_refusal`` applies are checked before saving."""
    from core.integrations._base.descriptor import IntegrationField

    ra = ("auth_mode", (ROLES_ANYWHERE,))

    def anchor(name: str, label: str, kind: str, help: str) -> IntegrationField:
        return IntegrationField(
            name,
            label=label,
            required=True,
            placeholder=f"arn:aws:rolesanywhere:us-east-1:123456789012:{kind}/…",
            help=help,
            show_when=ra,
            server_checked=True,
        )

    def pem(name: str, label: str, required: bool, help: str) -> IntegrationField:
        begin = "PRIVATE KEY" if name == "private_key" else "CERTIFICATE"
        return IntegrationField(
            name,
            secret=True,
            file_env=file_env.get(name),
            label=label,
            required=required,
            multiline=True,
            placeholder=f"-----BEGIN {begin}-----\n...",
            help=help,
            show_when=ra,
            server_checked=True,
        )

    return (
        IntegrationField(
            "auth_mode",
            default=default,
            label="Authentication",
            kind="select",
            options=(*options, (ROLES_ANYWHERE, "IAM Roles Anywhere")),
            help=help,
        ),
        anchor(
            "trust_anchor_arn",
            "Trust Anchor ARN",
            "trust-anchor",
            "The trust anchor holding the CA that issued the certificate below. "
            "Its region is where Vigil asks for credentials.",
        ),
        anchor(
            "profile_arn",
            "Profile ARN",
            "profile",
            "The Roles Anywhere profile that lists the role below, in the trust "
            "anchor's region.",
        ),
        IntegrationField(
            "role_arn",
            label="Role ARN",
            placeholder=role_placeholder,
            help=(
                f"{role_help} Required for IAM Roles Anywhere: the role the "
                "certificate signs in as, one the profile lists."
            ),
            show_when=("auth_mode", ROLE_MODES),
            server_checked=True,
        ),
        IntegrationField(
            "external_id",
            label="External ID",
            help="Optional. Sent when assuming the role above, if its trust policy requires one.",
            show_when=("auth_mode", (IAM_ROLE,)),
            server_checked=True,
        ),
        pem(
            "certificate",
            "Certificate (PEM)",
            True,
            "The X.509 end-entity certificate, issued by the trust anchor's CA.",
        ),
        pem(
            "private_key",
            "Private Key (PEM)",
            True,
            "The certificate's RSA or EC private key, unencrypted: there is no "
            "passphrase field.",
        ),
        pem(
            "certificate_chain",
            "Certificate Chain (PEM)",
            False,
            "Optional. Intermediate CA certificates between the certificate and "
            "the trust anchor.",
        ),
    )


def _pem(value: Any) -> bytes:
    return str(value).strip().encode() + b"\n"


def _certificate(value: Any):
    from cryptography import x509

    return x509.load_pem_x509_certificate(_pem(value))


def _private_key(value: Any):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(_pem(value), password=None)
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise TypeError("not an RSA or EC key")
    return key


def _same_key(certificate: Any, private_key: Any) -> bool:
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
    )

    def spki(public) -> bytes:
        return public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    return spki(_certificate(certificate).public_key()) == spki(
        _private_key(private_key).public_key()
    )


def field_refusal(
    field: str, value: Any, modes: Tuple[str, ...] = AUTH_MODES
) -> Optional[str]:
    """Why ``value`` cannot be saved in ``auth_mode`` (one of ``modes``), an ARN,
    ``external_id`` or a PEM field; None when it can, is unset, or the field is another.
    """
    if value is None or value == "":
        return None
    if field == "auth_mode":
        if value not in modes:
            return f"must be one of {', '.join(modes)}"
    elif field in ("trust_anchor_arn", "profile_arn"):
        kind = field[: -len("_arn")].replace("_", "-")
        m = isinstance(value, str) and _RA_ARN.fullmatch(value.strip())
        if not m or m["kind"] != kind:
            what = kind.replace("-", " ")
            return f"must be an IAM Roles Anywhere {what} ARN, arn:aws:rolesanywhere:<region>:<account id>:{kind}/<id>"
    elif field in ("certificate", "certificate_chain", "private_key"):
        from cryptography import x509

        try:
            if field == "private_key":
                _private_key(value)
            # The certificate alone: intermediates go in certificate_chain.
            elif len(x509.load_pem_x509_certificates(_pem(value))) != 1:
                if field == "certificate":
                    raise ValueError("more than one certificate")
        except (ValueError, TypeError):
            return {
                "certificate": "must be one X.509 certificate in PEM (-----BEGIN CERTIFICATE-----)",
                "certificate_chain": "must be one or more X.509 certificates in PEM (-----BEGIN CERTIFICATE-----)",
                "private_key": "must be an unencrypted RSA or EC private key in PEM (-----BEGIN PRIVATE KEY-----)",
            }[field]
    elif field == "role_arn":
        if not isinstance(value, str) or not _ROLE_ARN.fullmatch(value.strip()):
            return "must be an IAM role ARN, arn:aws:iam::<account id>:role/<name>"
    elif field == "external_id":
        if not isinstance(value, str) or not _EXTERNAL_ID.fullmatch(value):
            return "must be 2 to 1224 letters, digits or +=,.@:/-_"
    return None


def role_refusal(config: Mapping[str, Any]) -> Optional[str]:
    """What the fields present disagree on: an External ID is only sent when a
    role is assumed; Roles Anywhere's ARNs share a region and its key matches
    its certificate. Unset fields are not checked (a save may keep stored ones)."""
    if auth_mode(config) == ROLES_ANYWHERE:
        anchor, profile = (
            _RA_ARN.fullmatch(str(config.get(f) or "").strip())
            for f in ("trust_anchor_arn", "profile_arn")
        )
        if anchor and profile and anchor["region"] != profile["region"]:
            return "trust_anchor_arn and profile_arn are in different regions"
        if config.get("certificate") and config.get("private_key"):
            try:
                if not _same_key(config["certificate"], config["private_key"]):
                    return "private_key does not match certificate"
            except (ValueError, TypeError):
                pass  # field_refusal names the PEM that does not parse
        return None
    if config.get("external_id") and not config.get("role_arn"):
        return "external_id is set without role_arn"
    return None


def setup_refusal(config: Mapping[str, Any]) -> Optional[str]:
    """Why a resolved card cannot sign in as it stands; None when it may."""
    if auth_mode(config) == ROLES_ANYWHERE:
        optional = ("certificate_chain",)
        unset = [
            f for f in ROLES_ANYWHERE_FIELDS if f not in optional and not config.get(f)
        ]
        if unset:
            return f"IAM Roles Anywhere needs {', '.join(unset)}"
        for f in ROLES_ANYWHERE_FIELDS:
            if why := field_refusal(f, config.get(f)):
                return f"{f} {why}"
    return role_refusal(config)


def chain_files() -> Tuple[Any, ...]:
    """A fingerprint of the shared config and credentials files. botocore loads
    their keys once per session, so a replaced file (the runner swaps its copy in
    with a rename) must rebuild a long-lived session to drop the previous identity."""
    marks = []
    for var, default in (
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ):
        try:
            st = os.stat(os.path.expanduser(os.environ.get(var) or default))
            marks.append((st.st_ino, st.st_mtime_ns, st.st_size))
        except OSError:
            marks.append(None)
    return tuple(marks)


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
    if mode == ROLES_ANYWHERE:
        return _roles_anywhere(config, region)
    raise ValueError(f"auth_mode {mode!r} is not one of {', '.join(AUTH_MODES)}")


def _roles_anywhere(config: Mapping[str, Any], region: Optional[str]) -> boto3.Session:
    """Credentials from IAM Roles Anywhere's CreateSession, signed with the card's
    certificate and key, refreshed before they lapse. CreateSession goes to the
    trust anchor's region through the proxy and CA bundle every other AWS call
    here uses; ``external_id`` and the default chain are never read."""
    from botocore.httpsession import URLLib3Session
    from botocore.utils import get_environ_proxies
    from iam_rolesanywhere_session import (
        CredentialsRetrievalError,
        IAMRolesAnywhereSession,
    )

    if why := setup_refusal(config):
        raise ValueError(why)
    anchor = str(config["trust_anchor_arn"]).strip()
    ra_region = _RA_ARN.fullmatch(anchor)["region"]
    base = boto3.Session()
    # botocore's endpoint for the partition (and an AWS_ENDPOINT_URL override).
    host = urlsplit(
        base.client("rolesanywhere", region_name=ra_region).meta.endpoint_url
    ).netloc
    proxies = get_environ_proxies(f"https://{host}")
    verify = base._session.get_config_variable("ca_bundle") or True  # noqa: SLF001
    chain = config.get("certificate_chain")
    ra = IAMRolesAnywhereSession(
        trust_anchor_arn=anchor,
        profile_arn=str(config["profile_arn"]).strip(),
        role_arn=str(config["role_arn"]).strip(),
        # Bytes: the library reads a str as a file path.
        certificate=_pem(config["certificate"]),
        private_key=_pem(config["private_key"]),
        certificate_chain=_pem(chain) if chain else None,
        region=ra_region,
        endpoint=host,
        proxies=proxies,
        verify=verify,
    )
    # CreateSession's own connection, with AssumeRole's timeouts, not botocore's 60 s.
    ra._session = URLLib3Session(  # noqa: SLF001
        verify=verify, proxies=proxies, timeout=(3, 5)
    )
    fetch = ra.get_refreshable_credentials()._refresh_using  # noqa: SLF001

    def refresh() -> Dict[str, Any]:
        try:
            return fetch()
        except CredentialsRetrievalError as exc:
            status = exc.status_code
            raise ClientError(
                {
                    "Error": {"Code": _RA_CODES.get(status, f"HTTP{status}")},
                    "ResponseMetadata": {"HTTPStatusCode": status},
                },
                "CreateSession",
            ) from None

    session = ra.get_session()
    # get_session makes CreateSession's proxy every client's: each client finds
    # its own from the environment instead (NO_PROXY included), as in other modes.
    session._session.set_default_client_config(None)  # noqa: SLF001
    session._session._credentials = DeferredRefreshableCredentials(  # noqa: SLF001
        refresh_using=refresh, method="roles-anywhere"
    )
    if region:
        session._session.set_config_variable("region", region)  # noqa: SLF001
    return session
