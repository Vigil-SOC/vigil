"""Atomic Red Team integration descriptor — source of truth for its registry entries."""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ATOMIC_RED_TEAM = register_descriptor(
    IntegrationDescriptor(
        id="atomic-red-team",
        category="Forensics & Analysis",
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
            IntegrationField("runner_path"),
            IntegrationField("atomics_path"),
        ),
    )
)
