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
        # The mcp-config key is "aws-security"; the Integration Id is not.
        mcp_server_names=("aws-security",),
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
