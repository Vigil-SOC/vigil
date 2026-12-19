---
enabled: true
instance_of: sqs-relay
fields:
  queue_url: https://sqs.us-east-1.amazonaws.com/123456789012/vigil-github
  title_path: alert.rule.description
  description_path: alert.html_url
  severity_path: alert.rule.security_severity_level
  hostnames_path: repository.full_name
  users_path: sender.login
---

GitHub code scanning alerts (`code_scanning_alert` webhook), relayed through
an SQS Standard queue in your AWS account. The relay verifies the
`X-Hub-Signature-256` header against the original body, then writes the
version 1 envelope with `X-GitHub-Delivery` as its `delivery_id`. The rule's
description is the finding's title, the alert's link its description, and the
repository and the sender are kept as entity keys. Nothing else in the
webhook is stored.

The daemon reads the queue with its own AWS credentials (default credential
chain); nothing secret goes here. See docs/sqs-relay.md.
