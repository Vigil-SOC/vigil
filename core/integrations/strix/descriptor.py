"""Strix integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

STRIX = register_descriptor(
    IntegrationDescriptor(
        id="strix",
        # No Source Tier, as Caldera: a weakness test observes nothing.
        category="Adversary Emulation",
        mcp_servers={
            # Operator-installed Strix (usestrix/strix). strix_test starts one
            # detached `strix -n -t <url>` run per call on a listed test target
            # and reads it back by handle. Every model call goes through Bifrost;
            # telemetry and update checks are off. Disabled by default; saving
            # config runs nothing.
            "strix": {
                "command": "python3",
                "args": ["core/integrations/strix/tool.py"],
                "cwd": "${workspaceFolder}",
                # The stdio child's env is narrow: Strix's model calls need
                # the backend's Bifrost address.
                "env": {"BIFROST_URL": "${BIFROST_URL:-http://localhost:8080}"},
            },
        },
        fields=(
            IntegrationField(
                "path",
                label="Strix path",
                required=True,
                form_default="strix",
                placeholder="strix",
                help=(
                    "The strix program (or your wrapper), on the backend's PATH "
                    "or as a full path. Install with `pipx install strix-agent`."
                ),
            ),
            IntegrationField(
                "model",
                label="Model",
                required=True,
                placeholder="openrouter/anthropic/claude-haiku-5.5",
                help=(
                    "The model as Bifrost serves it (<provider>/<model>). Strix "
                    "calls it through Bifrost, never the provider directly."
                ),
            ),
            IntegrationField(
                "runs_dir",
                label="Runs directory",
                placeholder="~/.vigil/strix-runs",
                help=(
                    "Each run gets its own folder here. Empty: strix-runs under "
                    "Vigil's state directory."
                ),
            ),
            IntegrationField(
                "docker_host",
                label="DOCKER_HOST",
                placeholder="unix:///var/run/docker.sock",
                help=(
                    "Where Strix starts its sandbox container. Empty: Docker's "
                    "default socket."
                ),
            ),
            IntegrationField(
                "scan_mode",
                label="Scan mode",
                kind="select",
                form_default="quick",
                options=(
                    ("quick", "Quick"),
                    ("standard", "Standard"),
                    ("deep", "Deep"),
                ),
                help="Strix's -m. Unset: Strix's own default (deep).",
            ),
        ),
        name="Strix",
        description=(
            "Test one web application listed under Settings → Limits & "
            "autonomy → Test targets with Strix, an AI pentester that files a "
            "weakness only with a working proof of concept. Strix is Apache 2.0 "
            "licensed; the operator installs it, and Vigil ships no Strix code."
        ),
        summary=(
            "Run one Strix test of a listed web application and read its proven "
            "weaknesses. Disabled until toggled; saving config runs nothing."
        ),
        functionality_type="Adversary Emulation",
        docs_url="https://github.com/usestrix/strix",
    )
)
