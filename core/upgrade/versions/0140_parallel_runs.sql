-- A Parallel Run: a stretch of days in which Vigil works the live alerts beside
-- the team's analysts (core/reporting/parallel_run.py). Its state (open, grace,
-- waiting for tickets, frozen) is worked out from these times on every read and
-- never stored. Naive UTC like the rest of the schema (core/time.py).
CREATE TABLE IF NOT EXISTS public.parallel_runs (
    run_id VARCHAR(36) PRIMARY KEY,
    started_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    planned_end TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    -- Whole days, rounded up from the span; planned_end is the exact end.
    length_days INTEGER NOT NULL
        CONSTRAINT parallel_runs_length_check CHECK (length_days BETWEEN 1 AND 60),
    -- The switched-on alert sources' ids when it started.
    sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_by TEXT NOT NULL,
    frozen_at TIMESTAMP WITHOUT TIME ZONE,
    freeze_reason TEXT
        CONSTRAINT parallel_runs_freeze_reason_check
        CHECK (freeze_reason IN ('tickets', 'without_tickets')),
    CONSTRAINT parallel_runs_window_check CHECK (planned_end > started_at),
    CONSTRAINT parallel_runs_frozen_check
        CHECK ((frozen_at IS NULL) = (freeze_reason IS NULL))
);

-- One at a time: a second row with frozen_at null cannot be inserted.
CREATE UNIQUE INDEX IF NOT EXISTS parallel_runs_one_unfrozen_idx
    ON public.parallel_runs ((true)) WHERE frozen_at IS NULL;

CREATE INDEX IF NOT EXISTS parallel_runs_started_at_idx
    ON public.parallel_runs (started_at DESC);

GRANT SELECT, INSERT, UPDATE ON TABLE public.parallel_runs TO vigil_app;
