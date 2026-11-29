-- An engagement: an attack Vigil did not start, recorded by an operator with a
-- window, a scope of site selectors and where the attacker runs from. It
-- authorizes nothing. Its steps are the attacker's own record, imported; each
-- is set aside with a reason or scored once, its verdict kept (core/detections/
-- engagements.py).

CREATE TABLE IF NOT EXISTS public.engagements (
    engagement_id VARCHAR(36) PRIMARY KEY,
    name TEXT NOT NULL
        CONSTRAINT engagements_name_check CHECK (char_length(name) BETWEEN 1 AND 200),
    starts_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ends_at TIMESTAMP WITH TIME ZONE NOT NULL,
    -- Selectors in core/site.parse_selector's stored form.
    scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Addresses (normal spelling) or hostnames the attacker runs from.
    attacker JSONB NOT NULL DEFAULT '[]'::jsonb,
    recorded_by TEXT NOT NULL,
    recorded_by_principal_id TEXT,
    ended_at TIMESTAMP WITH TIME ZONE,
    ended_by TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    CONSTRAINT engagements_window_check CHECK (ends_at > starts_at)
);

CREATE INDEX IF NOT EXISTS engagements_created_at_idx
    ON public.engagements (created_at DESC);

-- One row per (engagement, step): a step reported again under its id replaces it.
CREATE TABLE IF NOT EXISTS public.engagement_steps (
    engagement_id VARCHAR(36) NOT NULL
        REFERENCES public.engagements (engagement_id) ON DELETE CASCADE,
    -- "id:<the step's id>", else a hash of technique, host, address and start.
    step_key TEXT NOT NULL,
    -- The published fields (docs/emulators.md), then address and campaign
    -- (read), then parent, agent and action (evidence, never scored).
    step_id TEXT,
    technique_id TEXT,
    hostname TEXT,
    address TEXT,
    campaign TEXT,
    parent TEXT,
    agent TEXT,
    action TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    ended_at TIMESTAMP WITH TIME ZONE,
    -- Whether the step carried exit at all; a step that did not reads unknown.
    exit_reported BOOLEAN NOT NULL DEFAULT false,
    exit_code BIGINT,
    state TEXT NOT NULL
        CONSTRAINT engagement_steps_state_check CHECK (state IN ('kept', 'set_aside')),
    -- time | window | scope | technique, for a set-aside step.
    set_aside_kind TEXT,
    verdict TEXT
        CONSTRAINT engagement_steps_verdict_check
        CHECK (verdict IN ('rule', 'loglm', 'both', 'missed', 'unknown')),
    citations JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Why it was set aside, or why its verdict is unknown.
    reason TEXT,
    -- Unknown for a reason time changes (LAG, a cut-off read): a read scores it again.
    rescore BOOLEAN NOT NULL DEFAULT false,
    reported_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    scored_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (engagement_id, step_key),
    CONSTRAINT engagement_steps_scored_check CHECK (
        (state = 'kept' AND verdict IS NOT NULL AND set_aside_kind IS NULL)
        OR (state = 'set_aside' AND verdict IS NULL AND set_aside_kind IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS engagement_steps_page_idx
    ON public.engagement_steps (engagement_id, state, started_at, step_key);
CREATE INDEX IF NOT EXISTS engagement_steps_rescore_idx
    ON public.engagement_steps (engagement_id) WHERE rescore;

GRANT SELECT, INSERT, UPDATE ON TABLE public.engagements TO vigil_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.engagement_steps TO vigil_app;
