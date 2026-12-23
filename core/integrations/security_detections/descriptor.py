"""Security Detections descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    register_descriptor,
)

# Reads rule repositories cloned under ~/security-detections: nothing to configure,
# so the card is only switched on.
SECURITY_DETECTIONS = register_descriptor(
    IntegrationDescriptor(
        id="security-detections",
        category="Internal / Platform",
        mcp_servers={
            "security-detections": {
                "command": "npx",
                "args": ["-y", "security-detections-mcp@3.3.4"],
                "env": {
                    "SIGMA_PATHS": "${HOME}/security-detections/sigma/rules",
                    "SPLUNK_PATHS": "${HOME}/security-detections/security_content/detections",
                    "ELASTIC_PATHS": "${HOME}/security-detections/detection-rules/rules",
                    "KQL_PATHS": "${HOME}/security-detections/Hunting-Queries-Detection-Rules",
                    "STORY_PATHS": "${HOME}/security-detections/security_content/stories",
                },
            },
        },
        fields=(),
        name="Security Detections",
        description=(
            "Searches across 30,000+ detection rules (Sigma, Splunk, Elastic, KQL). "
            "Powers detection gap analysis and rule recommendations."
        ),
    )
)
