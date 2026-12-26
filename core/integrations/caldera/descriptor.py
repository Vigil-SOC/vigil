"""MITRE Caldera integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

CALDERA = register_descriptor(
    IntegrationDescriptor(
        id="caldera",
        # No Source Tier, as Atomic: an emulation runner observes nothing.
        category="Adversary Emulation",
        mcp_servers={
            # Operator-run Caldera server, reached over its REST API (/api/v2,
            # KEY header). Configure url and api_key (a red API key from
            # Caldera's conf/local.yml) in Settings → Integrations, and run a
            # sandcat agent on each host listed under Settings → Limits &
            # autonomy → Emulators. caldera_execute runs one ability on one
            # alive agent of a listed host, in an operation with no adversary
            # profile; caldera_list_abilities reads abilities and runs nothing.
            # Disabled by default; saving config calls nothing.
            "caldera": {
                "command": "python3",
                "args": ["core/integrations/caldera/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "url",
                kind="url",
                label="Caldera Server URL",
                required=True,
                placeholder="http://caldera.lab:8888",
                help="Your Caldera server's address; Vigil calls <url>/api/v2.",
            ),
            IntegrationField(
                "api_key",
                secret=True,
                label="API Key",
                required=True,
                help=(
                    "A red API key (api_key_red in Caldera's conf/local.yml), sent "
                    "as the KEY header. Change it from Caldera's shipped ADMIN123 "
                    "first: Test reads failed while it is the default."
                ),
            ),
        ),
        name="Caldera",
        description=(
            "Run one MITRE Caldera ability for an ATT&CK technique on one agent "
            "of a host listed under Settings → Limits & autonomy; any other host "
            "is refused, and no adversary profile is ever started. Caldera is "
            "Apache 2.0 licensed; the operator installs and runs it, and Vigil "
            "ships no Caldera code."
        ),
        summary=(
            "Run one Caldera ability on a host the operator has listed. Disabled "
            "until toggled; saving config calls nothing."
        ),
        functionality_type="Adversary Emulation",
        docs_url="https://github.com/mitre/caldera",
    )
)
