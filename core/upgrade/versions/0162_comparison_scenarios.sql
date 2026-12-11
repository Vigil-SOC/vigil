-- Each candidate's shipped use case scenarios (#6071): one entry per finished
-- scenario, and the reason its scenario part stopped short. A row written
-- before this reads with no scenarios.
ALTER TABLE public.investigation_replay
    ADD COLUMN scenarios jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN scenarios_reason text;
