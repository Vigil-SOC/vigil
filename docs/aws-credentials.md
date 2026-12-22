# AWS credentials

Every AWS integration builds its session in one place,
`core/integrations/_base/aws.py`. The start is always the **base chain**: the
default AWS credential chain of the process making the call (an EC2 instance
profile, an EKS IRSA or Pod Identity role, an ECS task role, a mounted shared
config named by `AWS_CONFIG_FILE` / `AWS_PROFILE`, or `AWS_*` environment
variables). A **role ARN** set on a card is assumed from that base, with its
**External ID** when one is set, and the credentials refresh themselves before
they expire. A host outside AWS can skip the base chain with **IAM Roles
Anywhere**: a certificate and key saved on the card, exchanged for a role's
credentials ([below](#iam-roles-anywhere)).

| Card | Modes |
|---|---|
| AWS Security Hub | `auth_mode`: **IAM Role** (`iam_role`, the default), **IAM Access Keys** (`access_keys`) or **IAM Roles Anywhere** (`roles_anywhere`) |
| AWS MCP | The same three modes as AWS Security Hub ([aws-mcp.md](aws-mcp.md)) |
| SQS Webhook Relay | `auth_mode` per queue: **IAM Role** (the base chain, or a `role_arn`; the default) or **IAM Roles Anywhere** ([sqs-relay.md](sqs-relay.md)) |
| Amazon Security Lake | `auth_mode`: **IAM Role** (the runner's base chain, or a `role_arn`; the default) or **IAM Roles Anywhere** ([security-lake-aws.md](security-lake-aws.md)) |
| OpenSearch | `auth_mode`: **Basic / no auth** (`basic`, the default, for a self-hosted cluster), **IAM Role** or **IAM Roles Anywhere** for an Amazon OpenSearch Service domain ([below](#amazon-opensearch-service)) |

Only the selected mode's fields are read. Switch a card to another mode and
the previous mode's saved secrets (keys, a certificate and key) stay stored but
unused.

## Which process needs the base chain

A card is read by more than one process, and each signs in with its own chain.
Give them all the same source.

| Process | What it reads with AWS |
|---|---|
| Backend (`backend`) | Settings → Test, the Day 1 Report, failing controls on an alert's resource |
| Daemon (`soc-daemon`) | The Security Hub findings poll, the SQS relay consumer, the OpenSearch findings poll |
| MCP runner (`mcp-runner`) | The `amazon-security-lake`, `aws-security`, `aws-mcp` and `opensearch` tool servers |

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
`vigil-security-hub-<label>`), `vigil-sqs-relay-<label>` and
`vigil-opensearch`.

## IAM Roles Anywhere

For a Vigil outside AWS. Vigil signs a `CreateSession` request with the card's
private key (AWS Labs' `iam-rolesanywhere-session`; no `aws_signing_helper` is
needed) and gets temporary credentials for the card's role, which it asks for
again before they expire. The base chain is not read, and the External ID is
not used.

**Set up in AWS** (IAM Roles Anywhere console, in one region):

1. **Trust anchor**: the CA that issues Vigil's certificate. A private CA of
   your own is fine: upload its certificate as an external certificate bundle,
   or use AWS Private CA.
2. **Role**, whose trust policy lets Roles Anywhere assume it. Narrow it to
   your trust anchor, and if you like to the certificate's subject:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "Service": "rolesanywhere.amazonaws.com" },
       "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
       "Condition": {
         "ArnEquals": { "aws:SourceArn": "arn:aws:rolesanywhere:<region>:<account id>:trust-anchor/<id>" },
         "StringEquals": { "aws:PrincipalTag/x509Subject/CN": "<certificate CN>" }
       }
     }]
   }
   ```

   Give the role the card's read permissions (Security Hub, the queue, the
   Security Lake query access).
3. **Profile** that lists the role. Its session duration caps the credentials'
   lifetime: Vigil asks for an hour. Keep it at an hour or more, since the SDK
   renews credentials 15 minutes before they lapse, so a 15-minute session is
   asked for again on every call.

**The certificate** is an X.509 end-entity certificate issued by the trust
anchor's CA (directly, or through intermediates pasted as the **Certificate
Chain**), with `digitalSignature` key usage, signed with SHA-256 or stronger, and in date.
Its **private key** is RSA or EC (P-256 or P-384), in PEM and unencrypted: there is
no passphrase, PKCS#11 or TPM support.

**On the card**, choose **IAM Roles Anywhere** and fill in the **Trust Anchor
ARN**, **Profile ARN** and **Role ARN**, and paste the **Certificate**,
**Private Key** and, if needed, the **Certificate Chain**. The certificate,
key and chain are stored as secrets. Saving refuses a malformed ARN, a trust
anchor and a profile in different regions, a PEM that does not parse, an
encrypted key, and a key that does not match the certificate. Vigil calls
Roles Anywhere in the trust anchor's region, through the same proxy and CA
bundle as its other AWS calls.

**Test** fails with the code alone, never AWS's message text: an untrusted CA,
a certificate the trust anchor does not accept, or a role the profile does not
list is `IAM Roles Anywhere refused the certificate or role (HTTP 403,
AccessDeniedException)` on Security Hub, and the same code on the relay and
Security Lake. CloudTrail records each `CreateSession` and the role's
`AssumeRole` with the certificate's serial number as the session name.

The backend, the daemon and the Security Lake server build the session
in-process from the saved fields. The `aws-security` and `aws-mcp` tool servers get the
certificate, key and chain as 0600 files (`VIGIL_AWS_CERTIFICATE_FILE`,
`VIGIL_AWS_PRIVATE_KEY_FILE`, `VIGIL_AWS_CERTIFICATE_CHAIN_FILE`), never as
environment values, and their bridge reads them.

## AWS Security Hub

- **IAM Role** reads with the base chain, assuming the Role ARN when one is
  set. Saved access keys are never read in this mode, even when stored: switch
  a keys card to IAM Role and CloudTrail shows the base (or assumed) principal.
- **IAM Access Keys** reads with the key pair saved on the card and nothing
  else: with either key missing, the read fails instead of falling back to the
  base chain.
- **IAM Roles Anywhere** reads with the [saved certificate](#iam-roles-anywhere)'s
  role, and neither saved keys nor the base chain.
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

- The bridge reads only its environment: the mode, Role ARN and External ID, the
  key pair in IAM Access Keys mode only, and in IAM Roles Anywhere mode the
  ARNs and the certificate, key and chain files. The server has no database or
  secret-store access.
- The host's own pointers reach the server as `VIGIL_HOST_<name>`. Only the
  bridge puts them back under their own names, so the server itself cannot sign
  in with them and the bridge's own session never runs the bridge again.
- The bridge runs under the interpreter that has boto3 and Vigil's code
  (`VIGIL_AWS_PYTHON`: the runner image's Python under the runner, the
  backend's for a stdio child), not the server's own.

The `aws-mcp` server ([aws-mcp.md](aws-mcp.md)) signs in through the same
bridge, from the AWS MCP card's fields.

## Amazon OpenSearch Service

An OpenSearch card in **IAM Role** or **IAM Roles Anywhere** mode signs every
request to the domain with SigV4 (service `es`) in the card's **Region**, which
is required in those modes. The credentials are the mode's session above, taken
afresh for each request, so temporary ones are renewed before they lapse. TLS
is always verified in these modes (**CA Certificate Path** still applies), and
a saved username and password are not sent. OpenSearch Serverless (`aoss`) is
not supported.

**Basic / no auth** is the default: a card saved before this choice existed
keeps its username and password, or none, unchanged.

Moving the card (a new URL, Region or CA) asks again only for the secrets its
mode reads. One it does not read, and the form hides, is deleted instead: the
Basic password in IAM Role or IAM Roles Anywhere, the certificate and key in
Basic or IAM Role. So a password saved for a self-hosted cluster never follows
the card to a domain, nor back.

The signed identity is the base chain's, the assumed **Role ARN**'s, or the
Roles Anywhere role. A request is allowed only when the domain lets that
identity in twice:

1. **The domain access policy** (Security configuration → Access policy):

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "AWS": "arn:aws:iam::<account id>:role/vigil-opensearch-read" },
       "Action": ["es:ESHttpGet", "es:ESHttpPost", "es:ESHttpHead"],
       "Resource": "arn:aws:es:<region>:<account id>:domain/<domain name>/*"
     }]
   }
   ```

   Searches are `POST /<index>/_search`, so `es:ESHttpPost` is needed even
   for reads. Vigil writes nothing.
2. **Fine-grained access control**, when the domain has it on: in OpenSearch
   Dashboards → Security → Roles, map the same role ARN as a **backend role**
   of a role with `read`, `search` and `indices:monitor/*` (for
   `_cat/indices`) on the indices Vigil reads, including the hidden
   `.opensearch-sap-*-findings-*` indices for findings, and the
   `cluster_composite_ops_ro` cluster permission. An unmapped role reaches the
   domain but every search is refused with 403.

**Test** sends `GET /` to the domain. A refusal shows the HTTP status alone
(`HTTP 403`), never the domain's body, which names the principal; a refused
`AssumeRole` or `CreateSession` shows its code as above. A **Dashboards URL**
is not checked in these modes: Dashboards on a managed domain takes Cognito
or SAML sign-in, and the domain's AWS credentials are never sent to it.

The backend (Test), the daemon (the findings poll) and the runner's
`opensearch` tool server each sign with their own base chain in IAM Role
mode; give them the same source.
