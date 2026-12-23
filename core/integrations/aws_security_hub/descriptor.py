"""AWS Security Hub descriptor — source of truth for its registry entries.

``auth_mode`` picks the fields read (``core/integrations/_base/aws.session_for``):
``iam_role`` is the default AWS chain, assuming ``role_arn`` when set;
``access_keys`` is the saved pair; ``roles_anywhere`` exchanges the saved
certificate and key for credentials. Unset, a card with both keys saved is
``access_keys``. The PEMs reach the aws-security server as 0600 files
(``file_env``), never as env values.
"""

from core.integrations._base import aws
from core.integrations._base.aws_profile import PEM_FILES
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)

_KEYS_ONLY = ("auth_mode", (aws.ACCESS_KEYS,))

AWS_SECURITY_HUB = register_descriptor(
    IntegrationDescriptor(
        id="aws-security-hub",
        category="Cloud Security",
        # The server name is "aws-security"; the Integration Id is not.
        mcp_servers={
            # AWS Well-Architected Security Assessment MCP. Covers GuardDuty, Security
            # Hub, Inspector, IAM Access Analyzer. Credentials: the AWS Security Hub
            # card in Settings. IAM Role (the default) signs in with the AWS credential
            # chain of the process that starts the server, assuming the card's Role ARN
            # (with its External ID) when one is set; IAM Access Keys uses the key pair
            # saved on the card, which reaches the server only in that mode. IAM Roles
            # Anywhere exchanges the certificate and key saved on the card for the
            # role's credentials; they reach the server only in that mode, as 0600
            # files, never as environment values. This server always opens a named
            # profile, so AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE point at
            # core/integrations/_base/aws_profile.ini, whose credential_process builds
            # that session and hands the SDK temporary credentials with their expiry.
            # The host's own AWS pointers (AWS_CONFIG_FILE, AWS_PROFILE, AWS_ROLE_ARN,
            # AWS_WEB_IDENTITY_TOKEN_FILE, the container endpoint) reach the server
            # under VIGIL_HOST_ names for that process only; AWS keys in the backend's
            # or runner's own environment are never forwarded. As a stdio child the
            # backend's chain is used; under the MCP runner, the runner's (instance
            # role, IRSA, Pod Identity, a mounted config). See docs/aws-credentials.md
            # and
            # https://awslabs.github.io/mcp/servers/well-architected-security-mcp-server
            "aws-security": {
                "command": "uvx",
                "args": ["awslabs.well-architected-security-mcp-server==0.2.0"],
                "env": {
                    "AWS_REGION": "${AWS_REGION:-}",
                },
            },
        },
        # Field order is the form's.
        fields=(
            *aws.auth_fields(
                options=(
                    (aws.IAM_ROLE, "IAM Role"),
                    (aws.ACCESS_KEYS, "IAM Access Keys"),
                ),
                # a card saved before this choice existed keeps its keys (aws.auth_mode)
                default_if_saved=(
                    ("access_key_id", "secret_access_key"),
                    aws.ACCESS_KEYS,
                ),
                help=(
                    "IAM Role: the AWS credentials of the hosts Vigil runs on (instance "
                    "or pod role, a mounted shared config), optionally assuming a role; "
                    "saved access keys are never used. IAM Access Keys: a key pair saved "
                    "here. IAM Roles Anywhere: a certificate and key saved here, "
                    "exchanged for the role's credentials. See docs/aws-credentials.md."
                ),
                role_placeholder="arn:aws:iam::123456789012:role/vigil-security-hub",
                role_help=(
                    "IAM Role: optional, a role to assume from the host's AWS "
                    "credentials; unset, those credentials read Security Hub "
                    "themselves. The backend, the daemon and the MCP runner each need "
                    "that credential source."
                ),
                file_env=PEM_FILES,
            ),
            IntegrationField(
                "access_key_id",
                label="AWS Access Key ID",
                required=True,
                show_when=_KEYS_ONLY,
            ),
            IntegrationField(
                "secret_access_key",
                secret=True,
                label="AWS Secret Access Key",
                required=True,
                show_when=_KEYS_ONLY,
            ),
            IntegrationField(
                "region",
                label="AWS Region",
                required=True,
                # the form offers it; an unset region already reads as us-east-1
                # in the client, and stays unset for the STS call
                form_default="us-east-1",
                placeholder="e.g., us-east-1",
                help=(
                    "Use the aggregation Region (the delegated administrator's home "
                    "Region) and the existing poll brings in every member account's "
                    "findings as alerts. Besides reading findings, the Day 1 Report "
                    "reads which accounts and Regions this reaches, with "
                    "ListFindingAggregators, GetFindingAggregator and ListMembers (or "
                    "the AWS-managed read-only policy). The shipped aws-security tool "
                    "server signs in the same way, then reads the whole Organization; "
                    "it stays off by default and is switched on by an audited act."
                ),
            ),
        ),
        name="AWS Security Hub",
        description=(
            "Integrate with AWS Security Hub for centralized security findings across "
            "AWS accounts."
        ),
        summary=(
            "AWS Security assessment covering GuardDuty, Security Hub, Inspector, and "
            "IAM Access Analyzer findings."
        ),
        functionality_type="Cloud Security Posture",
        docs_url="https://docs.aws.amazon.com/securityhub/",
        # the register_adapter key (adapter.py)
        data_source="aws_security_hub",
        badge=SourceBadge("Security Hub", "#e88b1a", "shield"),
    )
)
