"""Amazon Security Lake descriptor — source of truth for its registry entries."""

from core.integrations._base import aws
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
        category="SIEM / Data Lake",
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
        # Field order is the form's.
        fields=(
            *aws.auth_fields(
                options=((aws.IAM_ROLE, "IAM Role"),),
                help=(
                    "IAM Role: the default AWS credentials of the hosts the server runs "
                    "on (instance role, IRSA or Pod Identity, or a mounted shared "
                    "config), optionally assuming a role. IAM Roles Anywhere: a "
                    "certificate and key saved here, exchanged for the role's "
                    "credentials. There is no access-key field. See "
                    "docs/aws-credentials.md."
                ),
                role_placeholder="arn:aws:iam::123456789012:role/vigil-security-lake-query",
                role_help=(
                    "IAM Role: optional, a role to assume for querying from the host's "
                    "credentials. The Vigil backend and the MCP runner must share that "
                    "credential source: the connection test runs on the backend, "
                    "queries run in the runner."
                ),
            ),
            IntegrationField(
                "workgroup",
                # tool.py's fallback
                default="primary",
                label="Athena Workgroup",
                help=(
                    "The workgroup each query runs in, by the same name in every "
                    "region, with a query result output location set. Athena writes "
                    "every query's results there. That location, its lifecycle and the "
                    "workgroup's data-scan limit are yours, and the scan limit is the "
                    "only cap on Athena spend."
                ),
            ),
            # Comma-separated region codes whose result rows may reach Vigil.
            # Empty means none: every other region answers a pointer only.
            IntegrationField(
                "allowed_regions",
                default="",
                label="Regions Returning Rows",
                placeholder="us-east-1, eu-west-1",
                help=(
                    "Comma-separated region codes whose result rows Vigil receives. "
                    "Empty means none. This controls what Vigil receives: a region not "
                    "listed still runs each query, and answers with its query id only: "
                    "no rows, row count, outcome or failure reason."
                ),
            ),
        ),
        name="Amazon Security Lake",
        description=(
            "Search the OCSF sources Amazon Security Lake keeps in each region with "
            "read-only Athena SQL, where the data sits. Regions, sources and OCSF "
            "versions are discovered from the Glue catalogue shared to the query access."
        ),
        summary=(
            "Search Amazon Security Lake's OCSF sources with Athena SQL, one region per "
            "call. Read-only. Only the regions you allow return rows; the others answer "
            "with a query id and no rows or counts."
        ),
        functionality_type="Log Analysis & SIEM",
        docs_url="https://docs.aws.amazon.com/security-lake/latest/userguide/subscriber-query-access.html",
    )
)
