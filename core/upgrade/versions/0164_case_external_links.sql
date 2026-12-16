-- A case's links outside Vigil (#6223). external_ref is the Jira issue key;
-- cursor is what the poll has already read, as text.
CREATE TABLE public.case_external_links (
    link_id SERIAL PRIMARY KEY,
    case_id character varying(50) NOT NULL
        REFERENCES public.cases(case_id) ON DELETE CASCADE,
    system text NOT NULL,
    external_ref text NOT NULL,
    cursor text,
    created_at timestamp without time zone NOT NULL DEFAULT now(),
    updated_at timestamp without time zone NOT NULL DEFAULT now(),
    CONSTRAINT uq_case_external_links UNIQUE (case_id, system, external_ref)
);

-- Where a comment came from: null for Vigil's own, else 'jira' (or 'slack').
ALTER TABLE public.case_comments ADD COLUMN source text;

-- A mapped Jira resolution is a person's close, made outside Vigil.
ALTER TABLE public.case_closure_info
    DROP CONSTRAINT IF EXISTS case_closure_info_close_channel_check;
ALTER TABLE public.case_closure_info
    ADD CONSTRAINT case_closure_info_close_channel_check
    CHECK (close_channel IN ('cookie', 'agent', 'jira'));
