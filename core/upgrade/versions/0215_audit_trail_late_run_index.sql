-- The disagreements list on Cases (#7074) also reads a late run's note: the
-- journal entry that names its run (``late_run``). Partial, so it holds only
-- those entries, and the list finds them in a period without a scan.
CREATE INDEX IF NOT EXISTS audit_trail_late_run_idx
    ON public.audit_trail (occurred_at)
    WHERE payload->>'action' = 'case.journal' AND payload->>'late_run' IS NOT NULL;
