-- The connected pull of the analysts' tickets for a Parallel Run (#5468): one row
-- per (run, source) it was tried for, with when and why it failed. Naive UTC.
CREATE TABLE IF NOT EXISTS public.parallel_run_pulls (
    run_id VARCHAR(36) NOT NULL
        REFERENCES public.parallel_runs(run_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    tried_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    -- Null when the last try succeeded. Never holds a credential.
    failure TEXT,
    PRIMARY KEY (run_id, source)
);

-- A Sentinel incident last modified after the cut-off: closed, but when is unknown.
ALTER TABLE public.parallel_run_tickets
    ADD COLUMN IF NOT EXISTS close_unknown BOOLEAN NOT NULL DEFAULT false;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.parallel_run_pulls TO vigil_app;
