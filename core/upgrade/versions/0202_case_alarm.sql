-- A confirmed attack's alarm (#7019): the runs and evidence it rests on, who has
-- it, who owes it, its notices and how it last ended, one JSONB on the case.
-- Nothing is filled: runs from before the upgrade open no alarm and send nothing.
ALTER TABLE public.cases
    ADD COLUMN IF NOT EXISTS alarm JSONB;
