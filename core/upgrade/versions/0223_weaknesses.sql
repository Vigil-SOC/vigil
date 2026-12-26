-- A weakness an outside weakness_test tool proved at the site (#7381), one row
-- per (tool, the tool's weakness id, listed target). Only proven entries are
-- stored, every text redacted of secret shapes (core/detections/weaknesses.py).
CREATE TABLE IF NOT EXISTS public.weaknesses (
    id VARCHAR(36) PRIMARY KEY,
    tool TEXT NOT NULL,
    weakness_id TEXT NOT NULL,
    -- The listed test target, in its listed spelling: a hostname or an agent: key.
    target TEXT NOT NULL,
    title TEXT,
    steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    change TEXT,
    state TEXT NOT NULL DEFAULT 'proven'
        CONSTRAINT weaknesses_state_check
        CHECK (state IN ('proven', 'blocked', 'fixed', 'closed', 'reopened', 'unknown')),
    -- Append-only [{state, at, source}], the source a run id or an act id.
    history JSONB NOT NULL DEFAULT '[]'::jsonb,
    case_id VARCHAR(50) REFERENCES public.cases (case_id) ON DELETE SET NULL,
    act_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- The engagement of the latest test that proved it.
    engagement_id VARCHAR(36)
        REFERENCES public.engagements (engagement_id) ON DELETE SET NULL,
    first_proven_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    last_tested_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    CONSTRAINT weaknesses_key UNIQUE (tool, weakness_id, target)
);

CREATE INDEX IF NOT EXISTS weaknesses_last_tested_idx
    ON public.weaknesses (last_tested_at DESC);

-- The test an engagement records, "<tool>\n<handle>\n<target>": each read of
-- one handle adds its steps to the same engagement.
ALTER TABLE public.engagements ADD COLUMN IF NOT EXISTS test_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS engagements_test_key_idx
    ON public.engagements (test_key) WHERE test_key IS NOT NULL;
