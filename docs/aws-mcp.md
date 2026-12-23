# AWS MCP

The **AWS MCP** card (Settings → Integrations → Catalog → Cloud Security)
connects agents to the AWS-managed MCP Server from the
[Agent Toolkit for AWS](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html).
It is an agent tool server only: it collects no alerts and starts no
investigations. AWS Security Hub and Amazon Security Lake stay separate cards.

The catalog entry `aws-mcp` runs AWS's SigV4 proxy,
`mcp-proxy-for-aws-cli==2.0.1` (pinned in `core/integrations/aws_mcp/descriptor.py` and
`infra/docker/mcp-packages/uv-tools.txt`), against
`https://aws-mcp.us-east-1.api.aws/mcp`. The proxy signs each request for
`us-east-1`, the endpoint's Region. The card's **AWS Region** is the Region the
tools operate in (`AWS_REGION`); left blank, the host's Region is used, else
`us-east-1`.

## Tools

| Group | Tools (as agents see them) | Approval |
|---|---|---|
| Knowledge | `aws-mcp_aws___retrieve_skill`, `aws-mcp_aws___search_documentation`, `aws-mcp_aws___read_documentation`, `aws-mcp_aws___list_regions`, `aws-mcp_aws___get_regional_availability` | Classed as reads (migration `0185_aws_mcp_tool_classes`), so an autonomous run does not wait on a documentation lookup |
| AWS API | `aws-mcp_aws___run_script`, `aws-mcp_aws___get_presigned_url`, `aws-mcp_aws___get_tasks` | Unclassed: each call waits for a person under the approval ceiling, until someone sets a class |

`run_script` is a general AWS API tool, not a read-only one. It can do whatever
the card's IAM identity is allowed to do, so scope that identity's policy to
what agents should be able to do, and grant the tools to an agent one by one
(Agents & workflows → Agents → builder → Tools). Agents granted
`retrieve_skill` can fetch AWS's own skills on demand; nothing is imported into
the Skill Library.

## Authentication

The same three modes as the AWS Security Hub card
([aws-credentials.md](aws-credentials.md)); only the selected mode's fields
reach the server.

- **IAM Role** (the default) signs in with the base chain of the process that
  starts the server (the MCP runner's, or the backend's for a stdio child),
  assuming the **Role ARN** with its **External ID** when one is set. Saved
  access keys are never used in this mode.
- **IAM Access Keys** uses the key pair saved on the card, encrypted in
  Vigil's secret store. Prefer a role where one is available.
- **IAM Roles Anywhere** exchanges the certificate and key saved on the card
  for the Role ARN's credentials, through the trust anchor and Roles Anywhere
  profile ARNs (AWS resources, not AWS CLI profiles). The certificate, key and
  chain reach the server as 0600 files, never as environment values.

The proxy, like the `aws-security` server, opens a named profile. Vigil points
`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_PROFILE` and
`AWS_MCP_PROXY_PROFILES` at the bridge profile
(`core/integrations/_base/aws_profile.ini`), whose `credential_process` builds
the card's session and hands the SDK temporary credentials with their expiry.
The host's own AWS pointers reach the server under `VIGIL_HOST_` names, which
only the bridge reads. AWS keys in the backend's or runner's own environment
are never forwarded. **Add another** on a saved card connects a second identity
(another account) as its own server instance, `aws-mcp-<label>`.

## Test

**Test** does two things, and neither checks an IAM permission:

- It signs in with the card's mode, as the backend, and calls
  `sts:GetCallerIdentity`, which every identity may call. A pass names the
  identity (`Signed in to AWS as arn:aws:sts::…`); missing or invalid
  credentials, a refused role or a refused certificate fail with the AWS
  error code only, never AWS's message text or a secret. This is needed because
  AWS's endpoint lists its tools whatever credentials sign the request.
- It connects to the `aws-mcp` server and lists its tools.

A green Test proves no AWS permission. To check one, grant a narrow read the
policy should allow (for example listing a few EC2 instances in a test Region
through `run_script`) to a test agent, and read the result it reports. In IAM
Role mode the backend signs in with its own base chain and the server with the
MCP runner's; give both the same source ([aws-credentials.md](aws-credentials.md)).

## Turning it on

Saving the card for the first time turns the `aws-mcp` server on, as for every
catalog card. Agents still get no AWS MCP tool until one is granted to them,
and the AWS API tools wait for an approval each time.
