-- Site traffic (#6516): per UTC day and source, totals between declared ends
-- (zone:<name>, crown_jewel:<name>, administrators:<crown jewel>, undeclared,
-- internet). No address, machine name or record from the traffic is kept.
-- port is null on the "other" row (folded counts the ports folded into it) and
-- where the source read no port. outcome is null where the source reads none.
-- first_seen and last_seen come from first-pass rows only. A fingerprint is a
-- short hash of the end's declaration that day; null for undeclared and internet.
CREATE TABLE public.site_traffic_totals (
    id BIGSERIAL PRIMARY KEY,
    day date NOT NULL,
    source text NOT NULL,
    from_end text NOT NULL,
    to_end text NOT NULL,
    port integer,
    folded integer NOT NULL DEFAULT 0,
    outcome text CHECK (outcome IN ('blocked', 'not_blocked')),
    direction_known boolean NOT NULL DEFAULT true,
    connections bigint NOT NULL,
    from_machines integer NOT NULL,
    to_machines integer NOT NULL,
    first_seen timestamp without time zone,
    last_seen timestamp without time zone,
    from_fingerprint text,
    to_fingerprint text
);
CREATE INDEX ix_site_traffic_totals_day ON public.site_traffic_totals (day, source);

-- One row per day and source: read, first pass only, or not read with why.
CREATE TABLE public.site_traffic_reads (
    day date NOT NULL,
    source text NOT NULL,
    state text NOT NULL
        CHECK (state IN ('read', 'first_pass_only', 'not_read')),
    reason text CHECK (reason IN
        ('cut_off', 'source_failed', 'no_records', 'no_network_index')),
    detail text,
    read_at timestamp without time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (day, source)
);
