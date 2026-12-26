-- The disagreements list on Cases (#7140) also reads an agent's challenge to a
-- person's conclusion: the ``case.challenge`` entry. Partial, so it holds only
-- those entries, and the list finds a challenge raised in a period, whenever the
-- person closed, without a scan.
CREATE INDEX IF NOT EXISTS audit_trail_challenge_idx
    ON public.audit_trail (occurred_at)
    WHERE payload->>'action' = 'case.challenge';
