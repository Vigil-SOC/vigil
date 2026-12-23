"""AWS MCP descriptor: the AWS-managed MCP Server (Agent Toolkit for AWS) at
https://aws-mcp.us-east-1.api.aws/mcp, reached through ``mcp-proxy-for-aws-cli``.

The proxy signs every call with SigV4, so it signs in like aws-security: through
the bridge profile (``_base/aws_profile``), with only the fields of the card's
``auth_mode`` (``_base/aws.session_for``). The PEMs reach the proxy as 0600
files (``file_env``), never as env values. What the tools may do in AWS is
whatever that identity's IAM policy allows.
"""

from core.integrations._base import aws
from core.integrations._base.aws_profile import PEM_FILES
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

_KEYS_ONLY = ("auth_mode", (aws.ACCESS_KEYS,))

AWS_MCP = register_descriptor(
    IntegrationDescriptor(
        id="aws-mcp",
        category="Cloud Security",
        mcp_servers={
            # The AWS-managed MCP Server (Agent Toolkit for AWS) through AWS's SigV4
            # proxy. Knowledge tools (retrieve_skill, search_documentation,
            # read_documentation, list_regions, get_regional_availability) and AWS API
            # tools (run_script, get_presigned_url, get_tasks), which act with whatever
            # the card's IAM identity is allowed to do. Credentials: the AWS MCP card in
            # Settings, with the same three modes as the AWS Security Hub card. IAM Role
            # (the default) signs in with the AWS credential chain of the process that
            # starts the server, assuming the card's Role ARN (with its External ID)
            # when one is set; IAM Access Keys uses the key pair saved on the card,
            # which reaches the server only in that mode; IAM Roles Anywhere exchanges
            # the certificate and key saved on the card for the role's credentials,
            # which reach the server only in that mode, as 0600 files. AWS_CONFIG_FILE,
            # AWS_SHARED_CREDENTIALS_FILE and AWS_MCP_PROXY_PROFILES name the bridge
            # profile in core/integrations/_base/aws_profile.ini; the host's own AWS
            # pointers reach the server under VIGIL_HOST_ names, and AWS keys in the
            # backend's or runner's own environment are never forwarded. The endpoint is
            # us-east-1; the card's Region is the one tools operate in. Test checks that
            # the card's identity signs in (sts:GetCallerIdentity) and that the proxy
            # connects and lists tools, not what the identity may do. See
            # docs/aws-mcp.md and
            # https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html
            "aws-mcp": {
                "command": "uvx",
                "args": [
                    "mcp-proxy-for-aws-cli==2.0.1",
                    "https://aws-mcp.us-east-1.api.aws/mcp",
                ],
            },
        },
        # Field order is the form's.
        fields=(
            *aws.auth_fields(
                options=(
                    (aws.IAM_ROLE, "IAM Role"),
                    (aws.ACCESS_KEYS, "IAM Access Keys"),
                ),
                help=(
                    "IAM Role: the AWS credentials of the hosts Vigil runs on (instance "
                    "or pod role, a mounted shared config), optionally assuming a role; "
                    "saved access keys are never used. IAM Access Keys: a key pair saved "
                    "here; prefer a role where you can. IAM Roles Anywhere: a "
                    "certificate and key saved here, exchanged for the role's "
                    "credentials. The tools can do whatever this identity's IAM policy "
                    "allows; a passing Test does not check its permissions. See "
                    "docs/aws-mcp.md."
                ),
                role_placeholder="arn:aws:iam::123456789012:role/vigil-aws-mcp",
                role_help=(
                    "IAM Role: optional, a role to assume from the host's AWS "
                    "credentials; unset, those credentials are used as they are. The "
                    "backend and the MCP runner each need that credential source."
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
                placeholder="e.g., us-east-1",
                help=(
                    "Optional. The Region the tools operate in; blank uses the host's, "
                    "else us-east-1. The server itself is always reached at "
                    "aws-mcp.us-east-1.api.aws."
                ),
            ),
        ),
        name="AWS MCP",
        description=(
            "Give agents the AWS-managed MCP Server (Agent Toolkit for AWS): AWS "
            "documentation, skills and Region availability, and run_script for AWS API "
            "calls made as the IAM identity below, with whatever its policy allows. "
            "Test checks that this identity signs in and that Vigil connects and "
            "discovers the tools, not what the identity may do in AWS."
        ),
        summary=(
            "The AWS-managed MCP Server: AWS documentation, skills and Region "
            "availability, and run_script for AWS API calls as the AWS MCP card's IAM "
            "identity, with whatever its policy allows."
        ),
        functionality_type="Agent tools",
        docs_url="https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html",
        logo="aws.svg",
    )
)
