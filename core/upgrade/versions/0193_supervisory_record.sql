-- The supervisory record (#6936): what a suggestion predicted, the context of
-- each apply and what the follow-up measured, and a held_back state for a
-- change that read worse and was undone, held while its context is the same.

-- Which registered check made a suggestion, and when it last found it.
ALTER TABLE public.supervisory_suggestions
    ADD COLUMN IF NOT EXISTS check_name TEXT,
    ADD COLUMN IF NOT EXISTS found_at TIMESTAMP WITH TIME ZONE;

-- applied only: {version, model} at the apply.
ALTER TABLE public.supervisory_history
    ADD COLUMN IF NOT EXISTS context JSONB,
-- applied only: the follow-up's verdict word, each measure before and after, and
-- whether the suggestion's prediction held. Null until followed up.
    ADD COLUMN IF NOT EXISTS result JSONB;

-- held_back: the same change read worse and was undone; held while the Vigil
-- version and the function's model are the ones it was applied under.
ALTER TABLE public.supervisory_suggestions
    DROP CONSTRAINT IF EXISTS supervisory_suggestions_state_check;
ALTER TABLE public.supervisory_suggestions
    ADD CONSTRAINT supervisory_suggestions_state_check
    CHECK (state IN ('open', 'held', 'held_back', 'dismissed', 'applied', 'undone', 'superseded'));

-- One live or held-back suggestion per setting: propose replaces either.
DROP INDEX IF EXISTS public.uq_supervisory_suggestions_live;
CREATE UNIQUE INDEX uq_supervisory_suggestions_live
    ON public.supervisory_suggestions (setting_key)
    WHERE state IN ('open', 'held', 'held_back');

GRANT UPDATE (result) ON TABLE public.supervisory_history TO vigil_app;
