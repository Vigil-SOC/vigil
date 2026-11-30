-- Ties a read of episodic memory to the Case and the Parallel Run it was made
-- under (#5466), so the Case page can sum what the run's hold withheld. The held
-- count itself rides in the existing dropped jsonb. Nullable: older and
-- unheld reads leave both empty. Not caller_id, which the model supplies.
ALTER TABLE public.episodic_read_log
    ADD COLUMN IF NOT EXISTS own_case text,
    ADD COLUMN IF NOT EXISTS hold_run_id text;

CREATE INDEX IF NOT EXISTS idx_episodic_read_log_own_case
    ON public.episodic_read_log (own_case) WHERE own_case IS NOT NULL;
