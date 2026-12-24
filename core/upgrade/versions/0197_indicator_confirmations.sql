-- Feed indicators confirmed as really seen on a case (#6969): one row per case
-- and STIX id, deleted on withdrawal; a merge moves it to the target. Nothing
-- is filled.
CREATE TABLE IF NOT EXISTS public.case_indicator_confirmations (
    id serial NOT NULL,
    case_id character varying(50) NOT NULL,
    source character varying(64) NOT NULL,
    stix_id character varying(255) NOT NULL,
    pattern text,
    indicator_type character varying(32) NOT NULL,
    value character varying(2048) NOT NULL,
    confirmed_by character varying(255) NOT NULL,
    confirmed_by_kind character varying(16) NOT NULL,
    confirmed_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT case_indicator_confirmations_pkey PRIMARY KEY (id),
    CONSTRAINT case_indicator_confirmations_case_stix UNIQUE (case_id, stix_id),
    CONSTRAINT case_indicator_confirmations_kind_check
        CHECK (confirmed_by_kind IN ('person', 'agent')),
    CONSTRAINT case_indicator_confirmations_case_id_fkey FOREIGN KEY (case_id)
        REFERENCES public.cases (case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_case_indicator_confirmations_stix
    ON public.case_indicator_confirmations USING btree (stix_id);

REVOKE ALL ON TABLE public.case_indicator_confirmations FROM vigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.case_indicator_confirmations TO vigil_app;
GRANT USAGE ON SEQUENCE public.case_indicator_confirmations_id_seq TO vigil_app;
