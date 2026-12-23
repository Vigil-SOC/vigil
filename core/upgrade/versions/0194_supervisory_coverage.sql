-- The coverage record (#6956): per check that counts a model's work, keyed by its
-- registered name, the function, the model in force, the evidence counted under
-- it against the floor, what was left out, and when. Rewritten by each tick.
ALTER TABLE public.supervisory_worker_state
    ADD COLUMN IF NOT EXISTS coverage JSONB NOT NULL DEFAULT '{}'::jsonb;
