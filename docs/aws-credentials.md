# AWS credentials

Every AWS integration builds its session in one place,
`core/integrations/_base/aws.py`. The start is always the **base chain**: the
default AWS credential chain of the process making the call (an EC2 instance
profile, an EKS IRSA or Pod Identity role, an ECS task role, a mounted shared
config named by `AWS_CONFIG_FILE` / `AWS_PROFILE`, or `AWS_*` environment
variables). A **role ARN** set on a card is assumed from that base, with its
**External ID** when one is set, and the credentials refresh themselves before
they expire.

| Card | Modes |
|---|---|
| AWS Security Hub | `auth_mode`: **IAM Role** (`iam_role`, the default) or **IAM Access Keys** (`access_keys`) |
| SQS Webhook Relay | The base chain, or a per-queue `role_arn` ([sqs-relay.md](sqs-relay.md)) |
| Amazon Security Lake | The runner's base chain, or a `role_arn` ([security-lake-aws.md](security-lake-aws.md)) |

## Which process needs the base chain

A card is read by more than one process, and each signs in with its own chain.
Give them all the same source.

| Process | What it reads with AWS |
|---|---|
| Backend (`backend`) | Settings → Test, the Day 1 Report, failing controls on an alert's resource |
| Daemon (`soc-daemon`) | The Security Hub findings poll, the SQS relay consumer |
| MCP runner (`mcp-runner`) | The `amazon-security-lake` and `aws-security` tool servers |

The MCP runner passes its servers credential *pointers* only (files, profile,
web identity token, container endpoint: `AWS_POINTER_VARS` in
`core/integrations/mcp/child_env.py`), never `AWS_ACCESS_KEY_ID` /
`AWS_SECRET_ACCESS_KEY`. It copies the files they name into each server's own
HOME; [security-lake-aws.md](security-lake-aws.md) describes that copy and the
Compose and Helm setup, which is the same for both servers. Run as stdio
children (no `MCP_RUNNER_URL`), the servers use the backend's chain.

## Assuming a role

Set **Role ARN** (`arn:aws:iam::<account id>:role/<name>`, or the `aws-cn` /
`aws-us-gov` partitions, with an optional path) and Vigil calls
`sts:AssumeRole` from the base chain. The role may sit in another account. Its
trust policy must let the base identity assume it:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::<vigil account id>:role/<base role>" },
    "Action": "sts:AssumeRole",
    "Condition": { "StringEquals": { "sts:ExternalId": "<external id>" } }
  }]
}
```

The base identity also needs `sts:AssumeRole` on that role in its own policy.
Name every base identity that reads the card (backend, daemon, runner) in the
`Principal`, or use one role for all of them.

**External ID.** Keep the `Condition` only when the card sets an External ID:
2 to 1224 of letters, digits and `+=,.@:/-_`. An External ID without a Role ARN
is refused on save. A wrong one fails Test with STS's error code
(`AccessDenied`), never AWS's message text.

**Session names** say which card assumed the role, in CloudTrail's
`AssumeRole` events: `vigil-security-hub` (an instance:
`vigil-security-hub-<label>`) and `vigil-sqs-relay-<label>`.

## AWS Security Hub

- **IAM Role** reads with the base chain, assuming the Role ARN when one is
  set. Saved access keys are never read in this mode, even when stored: switch
  a keys card to IAM Role and CloudTrail shows the base (or assumed) principal.
- **IAM Access Keys** reads with the key pair saved on the card and nothing
  else: with either key missing, the read fails instead of falling back to the
  base chain.
- A card saved before this choice existed, with both keys, is IAM Access Keys
  until it is saved with another mode. Nothing has to be entered again.

The Region is the aggregation Region (the delegated administrator's home
Region). Besides `securityhub:GetFindings`, the Day 1 Report calls
`ListFindingAggregators`, `GetFindingAggregator` and `ListMembers`
(or the AWS-managed read-only policy, `AWSSecurityHubReadOnlyAccess`).

### The `aws-security` tool server

awslabs' server always opens a named profile, which makes the SDK ignore
credentials in the environment. So Vigil points its `AWS_CONFIG_FILE`,
`AWS_SHARED_CREDENTIALS_FILE` and `AWS_PROFILE` at
`core/integrations/_base/aws_profile.ini`, whose `credential_process` builds the
card's session with the same builder and prints the SDK's credential JSON:
`SessionToken` and `Expiration` for temporary credentials, so the SDK asks
again before they lapse.

- The bridge reads only its environment: the mode, Role ARN and External ID, and
  the key pair in IAM Access Keys mode only. The server has no database or
  secret-store access.
- The host's own pointers reach the server as `VIGIL_HOST_<name>`. Only the
  bridge puts them back under their own names, so the server itself cannot sign
  in with them and the bridge's own session never runs the bridge again.
- The bridge runs under the interpreter that has boto3 and Vigil's code
  (`VIGIL_AWS_PYTHON`: the runner image's Python under the runner, the
  backend's for a stdio child), not the server's own.
