"""Url Analysis integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

URL_ANALYSIS = register_descriptor(
    IntegrationDescriptor(
        id="url-analysis",
        category="Sandbox / Analysis",
        mcp_server_names=("url-analysis",),
        fields=(
            IntegrationField(
                "service",
                kind="select",
                form_default="urlscan",
                label="Analysis Service",
                required=True,
                options=(
                    ("urlscan", "URLScan.io"),
                    ("google_safe_browsing", "Google Safe Browsing"),
                ),
            ),
        ),
        name="URL Analysis",
        description="Analyze suspicious URLs for phishing, malware, and other threats.",
        functionality_type="Data Enrichment",
        docs_url="https://urlscan.io/docs/api/",
    )
)
