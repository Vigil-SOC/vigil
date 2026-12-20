# SQS webhook relay

A privately hosted Vigil can take webhooks from SaaS tools that cannot reach
it. A relay in your own AWS account receives each webhook and writes it to an
Amazon SQS Standard queue. The Vigil daemon long-polls that queue over an
outbound connection, maps each payload to a finding, and deletes a message
only once its finding is stored (or was already stored). Vigil needs no
public endpoint and no inbound path, and the relay never connects to Vigil or
holds a Vigil credential.

```text
SaaS → your HTTPS receiver → SQS Standard → DLQ on repeated failure
                                   ↑
                           outbound long poll
                                   │
                       Vigil daemon → field map → finding processor → database
                                   │
                     delete only after the finding is confirmed stored
```

Vigil ships the consumer. The receiver is yours: anything that can verify the
sender's signature and call `SendMessage` with the envelope below. Vigil does
not create or configure the queue.

## Declaring a source

A relay source is an instance of the **SQS Webhook Relay** integration, named
`sqs-relay-<label>`: one queue per source. Declare it as any integration is
declared, a file `integrations/sqs-relay-<label>.md` in the declared directory
(`VIGIL_INTENT_DIR`), or add it in the console (Add integration → SQS Webhook
Relay, then Configure → Add another). An example is in
[`examples/sqs-relay/`](examples/sqs-relay/).

```markdown
---
enabled: true
instance_of: sqs-relay
fields:
  queue_url: https://sqs.us-east-1.amazonaws.com/123456789012/vigil-github
  title_path: alert.rule.description
  severity_path: alert.rule.security_severity_level
  hostnames_path: repository.full_name
  users_path: sender.login
---
```

| Field | |
|---|---|
| `queue_url` | Required. `https://sqs.<region>.amazonaws.com/<account id>/<queue name>` (or the legacy `<region>.queue.amazonaws.com` and VPC endpoint forms). FIFO queues are refused. |
| `region` | Unset: the region in the queue URL. |
| `endpoint_url` | Only for an SQS VPC endpoint DNS name or an SQS-compatible emulator. Refused when it resolves to the cloud-metadata address, on save and again at connect. |
| `role_arn` | Optional. An IAM role (`arn:aws:iam::<account id>:role/<name>`, or the `aws-cn` / `aws-us-gov` partitions) to assume for this queue. Unset: the default chain reads the queue itself. |
| `external_id` | Optional. Sent as the STS External ID when `role_arn` is assumed: 2–1224 of letters, digits and `+=,.@:/-_`. Refused without `role_arn`. |
| `min_severity` | Findings below it, or with no severity, are deleted from the queue unstored and counted on Integration Health. |
| `severity_bands` | Numeric severity, as for [HTTP Push](http-push.md#numeric-severity). |
| `*_path` | The field map, as for [HTTP Push](http-push.md#the-field-map), into the envelope's `payload`. There is no `id_path`: the envelope's `delivery_id` is the finding's id. |

The instance, not anything in the message, names the finding's source
(`data_source` is the instance id). The shared `/ingest` refuses a finding
whose `data_source` is `sqs-relay` or `sqs-relay-<anything>`.

**AWS credentials.** There are no key fields. The daemon uses boto3's default
credential chain: an EC2 instance profile, an EKS pod identity or IRSA role,
an ECS task role, or `AWS_*` environment variables. Grant it, on that queue
only, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`
and `sqs:GetQueueAttributes`. Give the relay `sqs:SendMessage` alone. A
deployment with no public internet egress reaches SQS through an SQS
interface VPC endpoint (`com.amazonaws.<region>.sqs`); with private DNS on it,
the regional queue URL needs no endpoint override.

**A role per queue.** Set `role_arn` and the daemon assumes that role, from
its default chain, for that queue only (session name `vigil-sqs-relay-<label>`,
STS called in the queue's region), refreshing the credentials before they
expire. Each queue can name a different role, in another account if need be.
Grant the queue permissions above to the role, and let the daemon's base
identity assume it with a trust policy such as:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::<vigil account id>:role/<daemon role>" },
    "Action": "sts:AssumeRole",
    "Condition": { "StringEquals": { "sts:ExternalId": "<external id>" } }
  }]
}
```

The `Condition` is only needed when you set `external_id`; the base identity
also needs `sts:AssumeRole` on the role in its own policy.

**Test.** Test in Settings makes one call, `GetQueueAttributes` for the
visibility timeout: the consumer's own connect, with the same session and
client. It never receives, deletes or changes the visibility of a message.
Test runs on the Vigil backend, polling runs in the daemon: both need the same
base AWS credential source, and the backend's identity needs
`sqs:GetQueueAttributes` on the queue (or `sts:AssumeRole` on its role).
A failure names the AWS error code (`AccessDenied`, `AWS.SimpleQueueService.NonExistentQueue`),
never AWS's message text.

**Off AWS.** A daemon outside AWS can use IAM Roles Anywhere today with no
Vigil setting: mount an AWS shared config whose profile runs AWS's
`aws_signing_helper` as its `credential_process`, and set `AWS_CONFIG_FILE` and
`AWS_PROFILE` for the daemon and the backend. The default chain then picks up
those credentials, and a `role_arn` here is assumed from them.

## The envelope (version 1)

The contract a relay must write, as the SQS message body:

```json
{
  "version": 1,
  "delivery_id": "8f9c1d2e-0b7a-11ef-9a3c-0242ac120002",
  "received_at": "2026-12-19T14:03:11Z",
  "payload": { "...": "the webhook's own JSON object" }
}
```

- `version`: the number `1`.
- `delivery_id`: text, 1 to 200 characters, stable for one delivery: the
  sender's delivery id (GitHub's `X-GitHub-Delivery`) or one the relay mints
  once. It is the finding's external id, so every copy of one delivery stores
  one finding. Not the SQS message id, and not a vendor finding id that can
  recur across distinct events.
- `received_at`: ISO-8601, when the relay received the webhook. The finding's
  time when no `time_path` is mapped.
- `payload`: the webhook's JSON object. Only what the field map names is kept;
  the body itself is not stored in Vigil.

Verify the sender's signature on the original bytes before writing, and keep
the body under SQS's 256 KB message limit.

## Delivery, retries and replay

- **A sender's `2xx` means queued, not stored in Vigil.** The relay answers
  once SQS confirms `SendMessage`; Vigil may be down for hours and drain the
  backlog later.
- **Deleted only on confirmation.** A message is deleted when the finding
  processor reports the row stored, or a `(source, delivery_id)` lookup finds
  it already committed. A failed store, a timeout or a database outage leaves
  the message on the queue to come back after the visibility timeout. While
  stores fail the daemon backs off its polling (up to 5 minutes) so the
  backlog's receive counts are not spent.
- **Visibility timeout.** Set it well above processing time (60 seconds or
  more). While a batch waits on the processor, the daemon extends the
  visibility of its messages every half timeout.
- **Dead-letter queue.** Give the queue a redrive policy to a DLQ, with
  `maxReceiveCount` of about 5. A malformed envelope, or a payload the map
  cannot turn into a finding, is never deleted by Vigil: it is received again
  until the redrive policy moves it to the DLQ. Each such receive is counted
  on the source's Integration Health with the reason (for example
  `unmapped: title path does not resolve`). Alarm on the DLQ's depth and the
  queue's `ApproximateAgeOfOldestMessage`.
- **Retention.** Messages wait for Vigil up to the queue's retention period
  (default 4 days, at most 14); size it for the longest outage you plan for.
- **Replay.** Re-send the original envelope unchanged (SQS "Start DLQ
  redrive", or `SendMessage` of the same body). Keeping `delivery_id` makes a
  replay of a delivery Vigil already stored a duplicate, deleted without a
  second finding. Fix the field map first when the message failed on it.
- **Deduplication** holds only while the matching finding is retained; after
  retention removes it, the same `delivery_id` stores again.
- **Switching a source off** stops polling at once (a poll in flight is
  released back to the queue). Nothing is purged; messages wait for the
  source to come back on.

## What Integration Health shows

Each instance has its own row. A long poll that worked is its last success,
so "last confirmed working" is the last successful poll; the last stored
finding is the record's last data time. Messages left for the DLQ and
messages below the severity floor show as dropped records with their reason;
a duplicate delivery shows as the `duplicate` label; an unconfirmed store, an
AWS error or a configuration error (bad queue URL, missing credentials, a
refused endpoint) is a failed attempt with its reason. The daemon's `/status`
(health port) lists per-source counts under `sqs_relay`: polls, received,
stored, duplicates, filtered, unmapped, not stored, AWS errors and the last
poll and store times. Payloads, message bodies and credentials are never
logged.
