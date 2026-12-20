"""AWS Security Hub descriptor — source of truth for its registry entries.

``auth_mode`` picks the fields read (``core/integrations/_base/aws.session_for``):
``iam_role`` is the default AWS chain, assuming ``role_arn`` when set;
``access_keys`` is the saved pair. Unset, a card with both keys saved is
``access_keys``.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

AWS_SECURITY_HUB = register_descriptor(
    IntegrationDescriptor(
        id="aws-security-hub",
        category="Cloud Security",
        # The mcp-config key is "aws-security"; the Integration Id is not.
        mcp_server_names=("aws-security",),
        fields=(
            IntegrationField("auth_mode"),
            IntegrationField("role_arn"),
            IntegrationField("external_id"),
            IntegrationField("access_key_id"),
            IntegrationField("secret_access_key", secret=True),
            IntegrationField("region"),
        ),
    )
)
