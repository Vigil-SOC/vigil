"""Atomic Red Team integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ATOMIC_RED_TEAM = register_descriptor(
    IntegrationDescriptor(
        id="atomic-red-team",
        # No Source Tier, as before: an emulation runner observes nothing.
        category="Adversary Emulation",
        mcp_servers={
            # Operator-installed Atomic Red Team runner. Configure runner_path (and
            # optional atomics_path) in Settings → Integrations. The runner takes
            # --technique and --hostname, plus --target <host> when a call names a
            # target, --test-guid <guid> when a call names one atomic test, and
            # --atomics-path when set. atomic_red_team_list_tests reads
            # <atomics_path>/<T>/<T>.yaml and runs nothing. Vigil refuses any host not
            # listed under Settings → Limits & autonomy → Emulators, and everything
            # while that list is empty. Disabled by default; saving config does not
            # invoke the runner.
            "atomic-red-team": {
                "command": "python3",
                "args": ["core/integrations/atomic_red_team/tool.py"],
                "cwd": "${workspaceFolder}",
            },
        },
        fields=(
            IntegrationField(
                "runner_path",
                label="Runner path",
                required=True,
                placeholder="/usr/local/bin/art-runner",
                help=(
                    "Operator-installed executable. Invoked as `<runner> --technique "
                    "<id> --hostname <host>` with optional `--atomics-path`."
                ),
            ),
            IntegrationField(
                "atomics_path",
                label="Atomics path",
                placeholder="/opt/atomic-red-team/atomics",
                help=(
                    "Directory of Atomic YAML tests. Leave empty if the runner has "
                    "its own default."
                ),
            ),
        ),
        name="Atomic Red Team",
        description=(
            "Invoke one Atomic Red Team technique on a host listed under "
            "Settings → Limits & autonomy; any other host is refused. Operator "
            "installs the runner; Vigil does not vendor the atomics repo."
        ),
        summary=(
            "Invoke one Atomic Red Team technique on a host the operator has "
            "listed. Disabled until toggled; saving config does not run the runner."
        ),
        functionality_type="Adversary Emulation",
        docs_url="https://github.com/redcanaryco/atomic-red-team",
    )
)
