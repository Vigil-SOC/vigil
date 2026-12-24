-- A close made in Jira is neither a person's nor an agent's (#6941), so memory
-- stores it under its own Trust word. It is a third value of the one column, not a
-- new column: the two constraints that listed two words list three. Stored rows are
-- not changed.
ALTER TABLE public.episodic_verdicts
    DROP CONSTRAINT IF EXISTS episodic_verdicts_trust_check;
ALTER TABLE public.episodic_verdicts
    ADD CONSTRAINT episodic_verdicts_trust_check
    CHECK (trust IN ('analyst', 'agent', 'jira'));

ALTER TABLE public.episodic_coverage_entries
    DROP CONSTRAINT IF EXISTS episodic_coverage_entries_trust_check;
ALTER TABLE public.episodic_coverage_entries
    ADD CONSTRAINT episodic_coverage_entries_trust_check
    CHECK (trust IN ('agent', 'analyst', 'jira'));
