"""An investigation's run id. A leaf with no imports from core, so the shared
tier (``core.platform``, ``core.storage``) can derive it as well as the domains."""

import uuid

# An investigation id is ours and is not a uuid; a run id is. Derived rather than
# stored so the same investigation always addresses the same run.
RUNS = uuid.UUID("6ba7b813-9dad-11d1-80b4-00c04fd430c8")


def run_id_for(investigation_id: str) -> str:
    return str(uuid.uuid5(RUNS, investigation_id))
