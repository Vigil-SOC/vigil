-- A person's word that triage's verdict was wrong and the alert is real
-- (#6114). A later noise mark by a person clears it.
ALTER TABLE public.findings
    ADD COLUMN rescued_at timestamp without time zone,
    ADD COLUMN rescued_by character varying(50),
    ADD COLUMN rescue_reason text;
