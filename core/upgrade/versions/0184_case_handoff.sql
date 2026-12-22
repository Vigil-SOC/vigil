-- A handoff a person made in Vigil (#6750): recipient, hander, when, due, and the
-- overdue notice's outcome, one JSONB on the case. It counts only while its
-- recipient owns the open case. Nothing is filled: no existing assignment waits on
-- an acknowledgment, so the upgrade sends nothing.
ALTER TABLE public.cases
    ADD COLUMN IF NOT EXISTS handoff JSONB;
