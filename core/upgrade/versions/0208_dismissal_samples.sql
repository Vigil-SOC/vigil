-- The dismissals an agent made that were drawn for a person to check (#7061): one
-- row per finding, with how it was dismissed (triage, or a run), the reason as it
-- stood at the draw, and the answer, null until a signed-in person gives one.
-- Nothing is filled.
CREATE TABLE IF NOT EXISTS public.dismissal_samples (
    finding_id character varying(50) NOT NULL,
    drawn_at timestamp without time zone DEFAULT now() NOT NULL,
    kind text NOT NULL,
    run_id text,
    reason text,
    answer text,
    answered_by text,
    answered_at timestamp without time zone,
    CONSTRAINT dismissal_samples_pkey PRIMARY KEY (finding_id),
    CONSTRAINT dismissal_samples_kind_check CHECK (kind IN ('triage', 'run')),
    CONSTRAINT dismissal_samples_answer_check
        CHECK (answer IS NULL OR answer IN ('real', 'noise')),
    CONSTRAINT dismissal_samples_finding_id_fkey FOREIGN KEY (finding_id)
        REFERENCES public.findings (finding_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dismissal_samples_drawn_at
    ON public.dismissal_samples USING btree (drawn_at);

REVOKE ALL ON TABLE public.dismissal_samples FROM vigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dismissal_samples TO vigil_app;
