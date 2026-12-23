-- Saved views on Cases and Triage (#6865): a screen's URL query under a name,
-- private to its owner or shared with one team. Nothing is filled.
CREATE TABLE IF NOT EXISTS public.saved_views (
    view_id character varying(50) NOT NULL,
    screen text NOT NULL,
    name text NOT NULL,
    query text NOT NULL,
    principal_id text NOT NULL,
    team_id character varying(50),
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    updated_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT saved_views_pkey PRIMARY KEY (view_id),
    CONSTRAINT saved_views_screen_check CHECK (screen IN ('cases', 'triage')),
    CONSTRAINT saved_views_principal_id_fkey FOREIGN KEY (principal_id)
        REFERENCES public.principals (principal_id) ON DELETE RESTRICT,
    CONSTRAINT saved_views_team_id_fkey FOREIGN KEY (team_id)
        REFERENCES public.teams (team_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_saved_views_owner
    ON public.saved_views USING btree (principal_id, screen);
CREATE INDEX IF NOT EXISTS idx_saved_views_team
    ON public.saved_views USING btree (team_id, screen);

REVOKE ALL ON TABLE public.saved_views FROM vigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.saved_views TO vigil_app;
