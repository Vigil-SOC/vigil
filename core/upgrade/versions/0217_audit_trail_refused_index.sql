-- The disagreements list on Cases (#7115) also reads a run's refused close: the
-- ``case.close.refused`` entry. Partial, so it holds only those entries, and the
-- list finds them in a period without a scan.
CREATE INDEX IF NOT EXISTS audit_trail_refused_idx
    ON public.audit_trail (occurred_at)
    WHERE payload->>'action' = 'case.close.refused';
