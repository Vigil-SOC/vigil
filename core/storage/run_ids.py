"""An investigation's run id, derived rather than stored so the same
investigation always addresses the same run. Stdlib only: the shared tier
(notices) and the agents domain (projections) both need it."""

import uuid

# An investigation id is ours and is not a uuid; a run id is.
RUNS = uuid.UUID("6ba7b813-9dad-11d1-80b4-00c04fd430c8")


def run_id_for(investigation_id: str) -> str:
    return str(uuid.uuid5(RUNS, investigation_id))
