-- An agent's challenge to a person's standing conclusion (#7005): the agent's
-- conclusion, its evidence (text and alert ids, per run), and the person's
-- conclusion as it stood, one JSONB on the closure row. Nothing is filled.
ALTER TABLE public.case_closure_info
    ADD COLUMN IF NOT EXISTS challenge JSONB;
