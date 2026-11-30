-- The analysts' tickets for a Parallel Run (core/reporting/parallel_run_tickets.py),
-- apart from history_tickets: a run's tickets never write memory and never touch
-- the Day 1 history. Naive UTC like the rest of the schema (core/time.py).
-- ticket_text is data from a file, stored and never executed or followed.
-- Who closed a ticket is not stored. A row with no closed_at is open.
CREATE TABLE IF NOT EXISTS public.parallel_run_tickets (
    id BIGSERIAL PRIMARY KEY,
    run_id VARCHAR(36) NOT NULL
        REFERENCES public.parallel_runs(run_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    ticket_id TEXT NOT NULL,
    -- The vendor's alert ids the ticket named.
    alert_ids TEXT[] NOT NULL DEFAULT '{}',
    -- The vendor's creation time of the ticket.
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    closed_at TIMESTAMP WITHOUT TIME ZONE,
    closed_approximate BOOLEAN NOT NULL DEFAULT false,
    -- A ClosureCategory value; null when closed with no verdict.
    category TEXT,
    bulk_closed BOOLEAN NOT NULL DEFAULT false,
    title TEXT NOT NULL DEFAULT '',
    ticket_text TEXT NOT NULL DEFAULT '',
    CONSTRAINT parallel_run_tickets_run_source_ticket_key
        UNIQUE (run_id, source, ticket_id)
);

-- One row per (run, source) whose tickets arrived, even when every row was set
-- aside. counts is what that arrival kept and set aside, and outlives the rows.
CREATE TABLE IF NOT EXISTS public.parallel_run_arrivals (
    run_id VARCHAR(36) NOT NULL
        REFERENCES public.parallel_runs(run_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    arrived_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (run_id, source)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.parallel_run_tickets TO vigil_app;
GRANT USAGE, SELECT ON SEQUENCE public.parallel_run_tickets_id_seq TO vigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.parallel_run_arrivals TO vigil_app;
