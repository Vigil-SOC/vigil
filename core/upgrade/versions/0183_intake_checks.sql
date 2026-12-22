-- Intake check (#6748): per federation source and settled UTC hour
-- [window_start, window_start + 1h), the upstream alert IDs against the findings
-- stored for them. Counts are null when the hour could not be checked; the ID
-- lists hold at most 100 each while the counts stay exact. min_severity is the
-- floor the hour was judged under. reason is set only on could_not_check.
CREATE TABLE public.intake_checks (
    source_id text NOT NULL,
    window_start timestamp without time zone NOT NULL,
    state text NOT NULL
        CHECK (state IN ('verified', 'recovered', 'missed', 'could_not_check')),
    reason text CHECK (reason IN
        ('listing_incomplete', 'rate_limited', 'upstream_error', 'auth_failed')),
    checked_at timestamp without time zone NOT NULL DEFAULT now(),
    min_severity text,
    upstream integer,
    stored integer,
    filtered integer,
    recovered integer,
    missed integer,
    missed_ids jsonb,
    recovered_ids jsonb,
    PRIMARY KEY (source_id, window_start)
);
