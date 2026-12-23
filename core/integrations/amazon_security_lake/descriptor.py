"""Amazon Security Lake descriptor — source of truth for its registry entries."""

from core.integrations._base.aws import roles_anywhere_fields
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

# No access-key field. auth_mode iam_role (or unset): the default AWS chain of the
# process the server runs in, optionally assuming role_arn (with external_id).
# roles_anywhere: the saved certificate and key, exchanged for role_arn's
# credentials in-process (core/integrations/_base/aws.session_for), so no files.
AMAZON_SECURITY_LAKE = register_descriptor(
    IntegrationDescriptor(
        id="amazon-security-lake",
        category="SIEM",
        mcp_servers={
            # Amazon Security Lake: read-only Athena SQL over the OCSF sources Security
            # Lake keeps in Glue, one region per call. Configure in Settings (optional
            # role ARN and external ID, Athena workgroup, regions returning rows).
            # Credentials come from the default AWS chain of the process the server runs
            # in (instance role, ECS task role, IRSA or Pod Identity, or a mounted
            # shared config named by AWS_CONFIG_FILE / AWS_SHARED_CREDENTIALS_FILE with
            # AWS_PROFILE: under the MCP runner each server has its own HOME, so ~/.aws
            # is not read); there is no access-key field, and raw AWS keys in the
            # environment are never forwarded. Under the runner, a file a pointer names
            # (IRSA or Pod Identity token, mounted config) is read by the root runner
            # and copied as this server's uid into its own 0700 HOME, refreshed every 60
            # s, so mount it root-owned and read-only (docs/security-lake-aws.md). The
            # backend runs the Settings test on its own chain, so the backend and the
            # MCP runner must share a credential source: on Helm the same service
            # account, on Compose the same instance role or the same mounted config. A
            # backend signing in with static keys from its environment gets a test line
            # saying the server cannot use them. Allowed regions control what Vigil
            # receives: a region not listed answers each query with its query id,
            # region, range and source names, and nothing else: no rows, counts or
            # outcome. The query still runs in that region and Athena writes its results
            # there. Athena writes every query's results to the workgroup's output
            # location in each region. That location, its lifecycle and the workgroup's
            # data-scan limit are the operator's, and the scan limit is the only cap on
            # Athena spend. Sources are found by Security Lake naming
            # (amazon_security_lake_glue_db_*, amazon_security_lake_table_*); a resource
            # link renamed away from it is not found. Result rows pass the credential
            # redaction every tool result gets, which masks known credential field names
            # (password, secretAccessKey, sessionToken, ...) and token shapes only: a
            # secret under any other name, such as an SSM parameter value or EC2 user
            # data inside CloudTrail requestParameters or responseElements, can reach a
            # run.
            "amazon-security-lake": {
                "command": "python3",
                "args": ["core/integrations/amazon_security_lake/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField("auth_mode"),
            IntegrationField("role_arn"),
            IntegrationField("external_id"),
            *roles_anywhere_fields(),
            IntegrationField("workgroup", default="primary"),
            # Comma-separated region codes whose result rows may reach Vigil.
            # Empty means none: every other region answers a pointer only.
            IntegrationField("allowed_regions", default=""),
        ),
    )
)
