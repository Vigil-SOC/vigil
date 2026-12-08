-- Who made each call, what it served, how it ended and every request it took
-- (#5903). LLMRouter.dispatch writes one row per call; older rows keep NULL.
ALTER TABLE public.llm_interaction_logs
    ADD COLUMN IF NOT EXISTS caller text,
    ADD COLUMN IF NOT EXISTS served text,
    ADD COLUMN IF NOT EXISTS provider_type text,
    ADD COLUMN IF NOT EXISTS outcome text,
    ADD COLUMN IF NOT EXISTS attempts jsonb,
    ADD COLUMN IF NOT EXISTS usage_reported boolean;

CREATE INDEX IF NOT EXISTS idx_llm_interaction_caller
    ON public.llm_interaction_logs (caller, created_at);
CREATE INDEX IF NOT EXISTS idx_llm_interaction_served
    ON public.llm_interaction_logs (served);
