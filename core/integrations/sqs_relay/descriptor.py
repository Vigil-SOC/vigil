"""SQS webhook relay descriptor: a queue a customer's relay writes webhooks to.

No MCP server and no inbound path: the daemon long-polls the queue over an
outbound connection (``services/daemon/sqs_relay.py``). Each instance
(``sqs-relay-<label>``) is one queue and one source, with its own field map and
Integration Health record. AWS credentials come from boto3's default chain,
never from the form; a queue's ``role_arn`` (and ``external_id``) is assumed
from it. A queue in ``auth_mode`` ``roles_anywhere`` instead exchanges its saved
certificate and key for ``role_arn``'s credentials. The envelope a relay writes is in ``docs/sqs-relay.md``.
"""

from core.integrations._base import aws
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)
from core.integrations.sqs_relay.fields import MAP_FIELDS

_AS_TIME = "A path, as for Time Path."
_ONE_ITEM = "A single value becomes a one-item list."
# Each map field's label and help; the order is the form's.
_PATH_FORM = {
    "time_path": (
        "Time Path",
        "A path into the envelope's payload, to an ISO-8601 time or a Unix epoch "
        "timestamp in seconds or milliseconds (number or digits-only text): "
        "dot-separated keys, a digit indexing a list (additional_data.src_ip, "
        "metadata.agents.0). A key holding dots is written as it is "
        "(output_fields.k8s.pod.name). Unset: the envelope's received_at. A time "
        "that does not parse, or an implausible epoch number, leaves the message "
        "on the queue for its dead-letter queue.",
    ),
    "title_path": ("Title Path", _AS_TIME),
    "description_path": ("Description Path", _AS_TIME),
    "severity_path": (
        "Severity Path",
        f"{_AS_TIME} A value other than low, medium, high or critical, or a number "
        "Severity Bands does not map, is stored as no severity.",
    ),
    "agents_path": (
        "Agents Path",
        f"{_AS_TIME} Agent keys a hunt can take. {_ONE_ITEM}",
    ),
    "users_path": ("Users Path", f"{_AS_TIME} Account keys. {_ONE_ITEM}"),
    "src_ips_path": ("Source IPs Path", f"{_AS_TIME} {_ONE_ITEM}"),
    "hostnames_path": ("Hostnames Path", f"{_AS_TIME} {_ONE_ITEM}"),
    "arns_path": (
        "ARNs Path",
        "A path, as for Time Path, to AWS ARNs (EventBridge resources, a GuardDuty "
        "finding's detail.arn). Findings that share an ARN are linked. " + _ONE_ITEM,
    ),
    "gcp_resources_path": (
        "Google Cloud Resources Path",
        "A path, as for Time Path, to Google Cloud full resource names "
        "(//storage.googleapis.com/projects/_/buckets/b). Findings that share one "
        "are linked. " + _ONE_ITEM,
    ),
    "azure_resources_path": (
        "Azure Resources Path",
        "A path, as for Time Path, to Azure resource IDs "
        "(/subscriptions/<id>/resourceGroups/rg/providers/...), compared without "
        "case. Findings that share one are linked. " + _ONE_ITEM,
    ),
    "processes_path": (
        "Processes Path",
        f"{_AS_TIME} Process paths or names (Falco's proc.exepath). {_ONE_ITEM}",
    ),
    "techniques_path": (
        "Techniques Path",
        f"{_AS_TIME} ATT&CK technique ids (T1059, T1059.004), such as Falco's tags. "
        "Other values are dropped and the post kept; with none left, no labels.",
    ),
    "namespace_path": (
        "Namespace Path",
        f"{_AS_TIME} A Kubernetes namespace. With Workload Path or Pod Path it "
        "names the workload, <namespace>/<name>; with Rule Path, it keys a "
        "namespaced Tetragon policy. Nothing else is stored from it.",
    ),
    "workload_path": (
        "Workload Path",
        f"{_AS_TIME} A workload's name, written after the namespace. Unset or "
        "empty: the pod's name. No namespace: no workload.",
    ),
    "pod_path": ("Pod Path", f"{_AS_TIME} Pod names. {_ONE_ITEM}"),
    "container_path": ("Container Path", f"{_AS_TIME} Container names. {_ONE_ITEM}"),
    "rule_path": (
        "Rule Path",
        f"{_AS_TIME} The runtime rule that fired: a Falco rule (Falco's "
        "rule), a Tetragon policy (process_kprobe.policy_name) or a SecLang rule's "
        "id (the edge's matched rule id). Vigil resolves it to that rule's "
        "version in the inventory, its Vigil copy first, so Caught and Accurate "
        "grade it; with Namespace Path, a namespaced policy is tried as "
        "<namespace>/<name> first.",
    ),
    "ticket_path": (
        "Ticket Path",
        f"{_AS_TIME} The ticket this alert is about, such as a Jira issue key (VIG-12). "
        "An alert that names a ticket Vigil exported is always queued for "
        "investigation, whatever triage or the severity list says, and joins the "
        "open case holding that ticket or opens a new case linked to the closed "
        "one. A key Vigil never exported is an ordinary alert.",
    ),
}

SQS_RELAY = register_descriptor(
    IntegrationDescriptor(
        id="sqs-relay",
        category="SIEM / Data Lake",  # findings, as HTTP Push's
        # Field order is the form's.
        fields=(
            IntegrationField(
                "queue_url",
                label="Queue URL",
                required=True,
                placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/vigil-webhooks",
                help=(
                    "An SQS Standard queue (not FIFO) that carries the relay envelope "
                    "(docs/sqs-relay.md). Vigil does not create the queue: give it a "
                    "dead-letter queue (redrive policy) and a visibility timeout well "
                    "above processing time. Authentication is per queue, below."
                ),
            ),
            # Read in-process by the daemon and the backend: no file_env.
            *aws.auth_fields(
                options=((aws.IAM_ROLE, "IAM Role"),),
                help=(
                    "IAM Role: the default AWS credential chain (instance or pod role, "
                    "a mounted shared config, environment), optionally assuming a "
                    "queue-specific role. IAM Roles Anywhere: a certificate and key "
                    "saved here, exchanged for the role's credentials. There are no "
                    "access keys. See docs/aws-credentials.md."
                ),
                role_placeholder="arn:aws:iam::123456789012:role/vigil-sqs-relay",
                role_help=(
                    "IAM Role: optional, a role to assume for this queue from the "
                    "default AWS credentials; unset, those credentials read the queue "
                    "themselves. The daemon and the Vigil backend must share that "
                    "credential source: the daemon polls, the backend runs Test, which "
                    "reads only the queue's attributes."
                ),
            ),
            IntegrationField(
                "region",
                label="AWS Region",
                placeholder="us-east-1",
                help="Unset: the region in the queue URL.",
            ),
            IntegrationField(
                "endpoint_url",
                label="Endpoint Override",
                help=(
                    "Only for an SQS VPC endpoint or an SQS-compatible emulator; unset, "
                    "the regional SQS endpoint."
                ),
            ),
            IntegrationField(
                "min_severity",
                kind="select",
                label="Severity Floor",
                form_default="",
                options=(
                    ("", "None"),
                    ("low", "Low"),
                    ("medium", "Medium"),
                    ("high", "High"),
                    ("critical", "Critical"),
                ),
                help=(
                    "Findings below it, or with no severity, are deleted from the "
                    "queue unstored and counted."
                ),
            ),
            IntegrationField(
                "severity_bands",
                label="Severity Bands",
                placeholder="4,7,9",
                server_checked=True,
                help=(
                    "Three rising numbers where medium, high and critical begin, e.g. "
                    "4,7,9 (GuardDuty's bands). Set: a numeric severity, or text that "
                    "reads as a number, maps through them; below the first is low. "
                    "Unset: only low, medium, high or critical are kept."
                ),
            ),
            *(
                IntegrationField(
                    f,
                    label=_PATH_FORM[f][0],
                    help=_PATH_FORM[f][1],
                    section="Field map",
                    server_checked=True,
                )
                for f in MAP_FIELDS
            ),
        ),
        instances=True,
        name="SQS Webhook Relay",
        description=(
            "Webhooks a relay in your AWS account writes to an SQS Standard queue. The "
            "daemon long-polls the queue over an outbound connection, so Vigil needs no "
            "public endpoint; a field map turns each payload into a finding, and a "
            "message is deleted only once its finding is stored. Add another instance "
            "for each further queue."
        ),
        functionality_type="Detection Feed",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/sqs-relay.md",
        # the base queue's findings; an instance's carry its own id
        data_source="sqs-relay",
        badge=SourceBadge("SQS Relay"),
    )
)


def is_relay_source(integration_id: str) -> bool:
    """``sqs-relay`` or one of its instances, by form alone (no database read)."""
    from core.integrations.integration_bridge_service import base_of

    return integration_id == SQS_RELAY.id or base_of(integration_id) == SQS_RELAY.id
