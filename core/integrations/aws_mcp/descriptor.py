"""AWS MCP descriptor: the AWS-managed MCP Server (Agent Toolkit for AWS) at
https://aws-mcp.us-east-1.api.aws/mcp, reached through ``mcp-proxy-for-aws-cli``.

The proxy signs every call with SigV4, so it signs in like aws-security: through
the bridge profile (``_base/aws_profile``), with only the fields of the card's
``auth_mode`` (``_base/aws.session_for``). The PEMs reach the proxy as 0600
files (``file_env``), never as env values. What the tools may do in AWS is
whatever that identity's IAM policy allows.
"""

from core.integrations._base.aws import roles_anywhere_fields
from core.integrations._base.aws_profile import PEM_FILES
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

AWS_MCP = register_descriptor(
    IntegrationDescriptor(
        id="aws-mcp",
        category="Cloud Security",
        mcp_server_names=("aws-mcp",),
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
