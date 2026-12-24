-- An agent's challenge to a person's standing conclusion (#7005): what the agent
-- would conclude, its evidence, the runs, and the person's conclusion as it stood,
-- one JSONB on the case's closure row. Nothing is filled.
ALTER TABLE public.case_closure_info
    ADD COLUMN IF NOT EXISTS challenge JSONB;
