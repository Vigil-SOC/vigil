-- The disagreements list on Cases (#7060) reads a case's own entries, and every
-- close and reopen in a period. The trail was indexed by seq alone, so either
-- read walked all of it. Neither index changes the chain: they only point at rows.

-- One case's entries in order: the history a close or reopen is paired within.
CREATE INDEX IF NOT EXISTS audit_trail_case_idx
    ON public.audit_trail ((payload->>'case_id'), seq);

-- Every close and reopen in a period, for the entries that start a disagreement.
-- Partial, so it holds only those two actions.
CREATE INDEX IF NOT EXISTS audit_trail_case_changes_idx
    ON public.audit_trail (occurred_at)
    WHERE payload->>'action' IN ('case.close', 'case.reopen');
