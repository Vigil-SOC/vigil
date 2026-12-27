-- An SLA's response is only known to be "not answered yet" when Vigil recorded every
-- way of answering from the case's start (#6893). Every SLA that exists now reads as
-- "not recorded", whatever its ``response_completed_at``; nothing is backfilled.
ALTER TABLE public.case_slas
    ADD COLUMN IF NOT EXISTS response_recorded boolean NOT NULL DEFAULT false;
