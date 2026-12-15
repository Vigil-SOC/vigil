# One ending per run. A record written before migration 0166 can hold two terminals, and
# every reader names the first; this is that rule for SQL that reads agent_events as ``e``.
# Python's other readers say ``ORDER BY seq LIMIT 1``.
FIRST_TERMINAL = (
    "e.kind = 'terminal' AND NOT EXISTS (SELECT 1 FROM agent_events earlier "
    "WHERE earlier.run_id = e.run_id AND earlier.kind = 'terminal' "
    "AND earlier.seq < e.seq)"
)
