"""LogLM descriptor — display data for its intake row only.

LogLM pushes findings to the daemon; its one switch is the ``loglm`` row's
``enabled`` (``core/integrations/loglm_status.py``). No fields and no tool
server: the console shows the intake row and never offers LogLM as a card.
"""

from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    register_descriptor,
)

LOGLM = register_descriptor(
    IntegrationDescriptor(
        id="loglm",
        category="DeepTempo",
        name="LogLM",
        description=(
            "DeepTempo LogLM anomaly findings pushed to Vigil. The switch accepts or "
            "refuses them."
        ),
    )
)
