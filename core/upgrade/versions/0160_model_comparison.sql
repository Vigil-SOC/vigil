-- Model comparison (#6058): Investigation Replay keeps one row per candidate per
-- comparison, and every row is kept. The one existing row becomes a
-- one-candidate comparison with no baseline and no per-case list.

ALTER TABLE public.investigation_replay DROP CONSTRAINT investigation_replay_one;
ALTER TABLE public.investigation_replay ALTER COLUMN id TYPE integer;
CREATE SEQUENCE public.investigation_replay_id_seq AS integer
    OWNED BY public.investigation_replay.id;
-- The single row could only be id 1.
SELECT setval('public.investigation_replay_id_seq', 1);
ALTER TABLE public.investigation_replay
    ALTER COLUMN id SET DEFAULT nextval('public.investigation_replay_id_seq');

ALTER TABLE public.investigation_replay
    ADD COLUMN comparison_id character varying(36),
    ADD COLUMN effort character varying(16),
    ADD COLUMN provider_type character varying(64),
    ADD COLUMN provider_class character varying(32),
    ADD COLUMN vigil_version character varying(64),
    ADD COLUMN model_digest character varying(128),
    ADD COLUMN baseline boolean NOT NULL DEFAULT false,
    ADD COLUMN cases jsonb NOT NULL DEFAULT '[]'::jsonb;
UPDATE public.investigation_replay SET comparison_id = gen_random_uuid()::text;
ALTER TABLE public.investigation_replay ALTER COLUMN comparison_id SET NOT NULL;

ALTER TABLE public.investigation_replay DROP CONSTRAINT investigation_replay_status_check;
ALTER TABLE public.investigation_replay ADD CONSTRAINT investigation_replay_status_check CHECK (
    status::text = ANY (ARRAY[
        'pending'::varchar, 'running'::varchar, 'succeeded'::varchar,
        'failed'::varchar, 'stopped'::varchar, 'not_run'::varchar
    ])
);

CREATE INDEX investigation_replay_comparison_idx
    ON public.investigation_replay (comparison_id);
CREATE INDEX investigation_replay_model_started_idx
    ON public.investigation_replay (model_id, started_at DESC);

-- Kept rows are never deleted. UPDATE stays: progress, the purge's per-case
-- clear, and the erasure of started_by (core/audit/retention.py).
REVOKE DELETE, TRUNCATE ON TABLE public.investigation_replay FROM vigil_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.investigation_replay TO vigil_app;
GRANT USAGE, SELECT ON SEQUENCE public.investigation_replay_id_seq TO vigil_app;
