-- Which KEV-copy entries each host carries, per source (#5915). A source's
-- complete read replaces its rows in one transaction; a failed read leaves
-- them. Matched against the copy in effect when served, so a copy change needs
-- no rewrite. Each source's last complete read, hosts covered and last failure
-- live in system_config ('kev.sources'). Rows of a source whose last complete
-- read is over 7 days old are deleted by the refresh.
CREATE TABLE IF NOT EXISTS public.kev_host_entries (
    id BIGSERIAL PRIMARY KEY,
    source TEXT NOT NULL,
    -- Lower-cased as the source reports it; short_name is its first label.
    host TEXT NOT NULL,
    short_name TEXT NOT NULL,
    device_id TEXT,
    cve_id TEXT NOT NULL,
    -- The vendor's state, labelled: 'detected', 'under evaluation in Wazuh'.
    vendor_state TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kev_host_entries_source_cve
    ON public.kev_host_entries (source, cve_id);
CREATE INDEX IF NOT EXISTS idx_kev_host_entries_short_name
    ON public.kev_host_entries (short_name);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.kev_host_entries TO vigil_app;
GRANT USAGE, SELECT ON SEQUENCE public.kev_host_entries_id_seq TO vigil_app;
