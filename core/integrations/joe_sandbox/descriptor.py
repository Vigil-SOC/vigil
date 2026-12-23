"""Joe Sandbox integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

JOE_SANDBOX = register_descriptor(
    IntegrationDescriptor(
        id="joe-sandbox",
        category="Sandbox / Analysis",
        mcp_server_names=("joe-sandbox",),
        fields=(
            IntegrationField("api_key", secret=True, label="API Key", required=True),
            IntegrationField(
                "api_url",
                kind="url",
                form_default="https://jbxcloud.joesecurity.org/api",
                label="API URL",
                required=True,
                help="Use https://jbxcloud.joesecurity.org/api for Joe Sandbox Cloud",
            ),
        ),
        name="Joe Sandbox",
        description="Analyze malware using Joe Sandbox.",
        functionality_type="Malware Analysis",
        docs_url="https://www.joesecurity.org/joe-sandbox-cloud",
    )
)
