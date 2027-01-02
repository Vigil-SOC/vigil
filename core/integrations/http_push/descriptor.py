"""HTTP push descriptor: a tool that posts its own JSON webhook to the daemon.

No MCP server and no outbound call: the daemon's webhook server takes
``POST /ingest/<id>`` (``services/daemon/push.py``). Each instance
(``http-push-<label>``) is another source, with its own secret, field map, cap
and Integration Health record. The ``*_path`` fields are the map
(``core.integrations.http_push.fields``).
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    SourceBadge,
    register_descriptor,
)
from core.integrations.http_push.fields import PATH_FIELDS

_AS_ID = "A path, as for ID Path."
_ONE_ITEM = "A single value becomes a one-item list."
# Each map field's label and help; the order is the form's.
_PATH_FORM = {
    "id_path": (
        "ID Path",
        "A path into the posted JSON: dot-separated keys, a digit indexing a list "
        "(additional_data.src_ip, metadata.agents.0); no spaces or empty segments. "
        "A key holding dots is written as it is (output_fields.k8s.pod.name). "
        "Unset: the SHA-256 of the whole post, so a retried post is stored once.",
    ),
    "time_path": (
        "Time Path",
        "A path, as for ID Path, to an ISO-8601 time or a Unix epoch timestamp in "
        "seconds or milliseconds (number or digits-only text). Unset: the time "
        "Vigil received the post. A time that does not parse, or an implausible "
        "epoch number, drops the post.",
    ),
    "title_path": ("Title Path", _AS_ID),
    "description_path": ("Description Path", _AS_ID),
    "severity_path": (
        "Severity Path",
        f"{_AS_ID} A value other than low, medium, high or critical, or a number "
        "Severity Bands does not map, is stored as no severity.",
    ),
    "agents_path": (
        "Agents Path",
        f"{_AS_ID} Agent keys a hunt can take. {_ONE_ITEM}",
    ),
    "users_path": ("Users Path", f"{_AS_ID} Account keys. {_ONE_ITEM}"),
    "src_ips_path": ("Source IPs Path", f"{_AS_ID} {_ONE_ITEM}"),
    "hostnames_path": ("Hostnames Path", f"{_AS_ID} {_ONE_ITEM}"),
    "arns_path": (
        "ARNs Path",
        "A path, as for ID Path, to AWS ARNs (EventBridge resources, a GuardDuty "
        "finding's detail.arn). Findings that share an ARN are linked. " + _ONE_ITEM,
    ),
    "gcp_resources_path": (
        "Google Cloud Resources Path",
        "A path, as for ID Path, to Google Cloud full resource names "
        "(//storage.googleapis.com/projects/_/buckets/b). Findings that share one "
        "are linked. " + _ONE_ITEM,
    ),
    "azure_resources_path": (
        "Azure Resources Path",
        "A path, as for ID Path, to Azure resource IDs "
        "(/subscriptions/<id>/resourceGroups/rg/providers/...), compared without "
        "case. Findings that share one are linked. " + _ONE_ITEM,
    ),
    "processes_path": (
        "Processes Path",
        f"{_AS_ID} Process paths or names (Falco's proc.exepath). {_ONE_ITEM}",
    ),
    "techniques_path": (
        "Techniques Path",
        f"{_AS_ID} ATT&CK technique ids (T1059, T1059.004), such as Falco's tags. "
        "Other values are dropped and the post kept; with none left, no labels.",
    ),
    "namespace_path": (
        "Namespace Path",
        f"{_AS_ID} A Kubernetes namespace. With Workload Path or Pod Path it "
        "names the workload, <namespace>/<name>; with Rule Path, it keys a "
        "namespaced Tetragon policy. Nothing else is stored from it.",
    ),
    "workload_path": (
        "Workload Path",
        f"{_AS_ID} A workload's name, written after the namespace. Unset or "
        "empty: the pod's name. No namespace: no workload.",
    ),
    "pod_path": ("Pod Path", f"{_AS_ID} Pod names. {_ONE_ITEM}"),
    "container_path": ("Container Path", f"{_AS_ID} Container names. {_ONE_ITEM}"),
    "rule_path": (
        "Rule Path",
        f"{_AS_ID} The runtime rule that fired: a Falco rule (Falco's "
        "rule), a Tetragon policy (process_kprobe.policy_name) or a SecLang rule's "
        "id (the edge's matched rule id). Vigil resolves it to that rule's "
        "version in the inventory, its Vigil copy first, so Caught and Accurate "
        "grade it; with Namespace Path, a namespaced policy is tried as "
        "<namespace>/<name> first.",
    ),
    "ticket_path": (
        "Ticket Path",
        f"{_AS_ID} The ticket this alert is about, such as a Jira issue key (VIG-12). "
        "An alert that names a ticket Vigil exported is always queued for "
        "investigation, whatever triage or the severity list says, and joins the "
        "open case holding that ticket or opens a new case linked to the closed "
        "one. A key Vigil never exported is an ordinary alert.",
    ),
}

HTTP_PUSH = register_descriptor(
    IntegrationDescriptor(
        id="http-push",
        category="SIEM / Data Lake",  # findings, as the HTTP feed's
        fields=(
            IntegrationField(
                "token",
                secret=True,
                label="Secret",
                required=True,
                help=(
                    "Point the tool at the daemon: POST http://<daemon-host>:8081/"
                    "ingest/<this integration's id>/<secret> (e.g. /ingest/"
                    "http-push-canary/<secret>), or POST /ingest/<id> with "
                    "Authorization: Bearer <secret>. Nothing is accepted until a "
                    "secret is set."
                ),
            ),
            IntegrationField(
                "max_per_hour",
                value_type="int",
                default=60,
                label="Max Findings per Hour",
                server_checked=True,
                help=(
                    "Posts over the cap are stored nowhere and counted on "
                    'Integration Health. They are answered 202 {"accepted": false}, '
                    "or 429 with Sender Retries on."
                ),
            ),
            # On: over the cap answers 429 and an unmapped item 400, for a sender
            # that retries and dead-letters (EventBridge). Off: 202 and 200.
            IntegrationField(
                "sender_retries",
                value_type="bool",
                default=False,
                label="Sender Retries",
                help=(
                    "For a sender that retries and keeps a dead-letter queue, such "
                    "as an EventBridge API destination. On: a post over the cap is "
                    "answered 429 (retry) and takes none of the cap, and a post any "
                    "item of which the map cannot read is answered 400 with nothing "
                    "stored. Off: 202 and 200, which a decoy sender reads as "
                    "delivered."
                ),
            ),
            IntegrationField(
                "min_severity",
                kind="select",
                label="Severity Floor",
                options=(
                    ("", "None"),
                    ("low", "Low"),
                    ("medium", "Medium"),
                    ("high", "High"),
                    ("critical", "Critical"),
                ),
                help="Findings below it, or with no severity, are dropped and counted.",
            ),
            IntegrationField(
                "severity_bands",
                label="Severity Bands",
                placeholder="4,7,9",
                server_checked=True,
                help=(
                    "Three rising numbers where medium, high and critical begin, "
                    "e.g. 4,7,9 (GuardDuty's bands). Set: a numeric severity, or "
                    "text that reads as a number, maps through them; below the "
                    "first is low. Unset: only low, medium, high or critical are kept."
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
                for f in PATH_FIELDS
            ),
        ),
        instances=True,
        name="HTTP Push",
        description=(
            "A tool that posts its own JSON webhook, such as a canary token server "
            "or an MCP decoy. A field map turns each post into a finding; Vigil "
            "sets the source name, and only mapped fields are kept. Add another "
            "instance for each further tool."
        ),
        functionality_type="Detection Feed",
        docs_url="https://github.com/Vigil-SOC/vigil/blob/main/docs/http-push.md",
        data_source="http-push",
        badge=SourceBadge("HTTP Push"),
    )
)


def is_push_source(integration_id: str) -> bool:
    """``http-push`` or one of its instances, by form alone (no database read)."""
    from core.integrations.integration_bridge_service import base_of

    return integration_id == HTTP_PUSH.id or base_of(integration_id) == HTTP_PUSH.id
