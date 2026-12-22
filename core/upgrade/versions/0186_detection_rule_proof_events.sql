-- Up to 5 whole events (64 KB each) read from the SIEM that proved an overlay
-- copy at save (#6769), the hit as returned ({_id, _source}). Keyed by rule, not
-- version: each later version and exception edit is checked against them
-- (checks['kept']). A save with new proof replaces a copy's rows; sync deletes
-- them when it marks the copy removed. Nothing is filled: no proof was kept before.
CREATE TABLE IF NOT EXISTS public.detection_rule_proof_events (
    id bigserial NOT NULL,
    rule_id integer NOT NULL,
    siem text NOT NULL,
    event_id text NOT NULL,
    document jsonb NOT NULL,
    kept_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT detection_rule_proof_events_pkey PRIMARY KEY (id),
    CONSTRAINT detection_rule_proof_events_rule_id_fkey FOREIGN KEY (rule_id)
        REFERENCES public.detection_rules (id)
);

CREATE INDEX IF NOT EXISTS idx_detection_rule_proof_events_rule
    ON public.detection_rule_proof_events USING btree (rule_id);

REVOKE ALL ON TABLE public.detection_rule_proof_events FROM vigil_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.detection_rule_proof_events TO vigil_app;
GRANT USAGE ON SEQUENCE public.detection_rule_proof_events_id_seq TO vigil_app;
