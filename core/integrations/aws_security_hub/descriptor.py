"""AWS Security Hub descriptor — source of truth for its registry entries.

``auth_mode`` picks the fields read (``core/integrations/_base/aws.session_for``):
``iam_role`` is the default AWS chain, assuming ``role_arn`` when set;
``access_keys`` is the saved pair; ``roles_anywhere`` exchanges the saved
certificate and key for credentials. Unset, a card with both keys saved is
``access_keys``. The PEMs reach the aws-security server as 0600 files
(``file_env``), never as env values.
"""

from core.integrations._base.aws import roles_anywhere_fields
from core.integrations._base.aws_profile import PEM_FILES
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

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
        fields=(
            IntegrationField("auth_mode"),
            IntegrationField("role_arn"),
            IntegrationField("external_id"),
            *roles_anywhere_fields(PEM_FILES),
            IntegrationField("access_key_id"),
            IntegrationField("secret_access_key", secret=True),
            IntegrationField("region"),
        ),
    )
)
