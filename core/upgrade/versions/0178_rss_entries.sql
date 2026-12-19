-- RSS (#6553): each feed's recent entries, as the publisher wrote them, plain
-- text and length-limited. entry_key is the GUID or Atom id, else the link, else
-- a hash of title and date. first_seen_at is when Vigil first stored the entry;
-- an update never moves it. Removing the feed's integration row removes its rows.
CREATE TABLE public.rss_entries (
    id BIGSERIAL PRIMARY KEY,
    feed_id character varying(100) NOT NULL
        REFERENCES public.integration_configs (integration_id) ON DELETE CASCADE,
    entry_key text NOT NULL,
    title text NOT NULL,
    link text,
    summary text NOT NULL,
    published_at timestamp without time zone,
    first_seen_at timestamp without time zone NOT NULL DEFAULT now(),
    CONSTRAINT uq_rss_entries_feed_key UNIQUE (feed_id, entry_key)
);
CREATE INDEX ix_rss_entries_seen ON public.rss_entries (first_seen_at, id);
CREATE INDEX ix_rss_entries_feed_seen ON public.rss_entries (feed_id, first_seen_at, id);
