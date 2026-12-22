-- Entity Links (#6581, epic #6573 D2): two Entity Keys that name one subject,
-- with the source (a server id) whose fact read stated it. key_a sorts before
-- key_b, so a pair has one row per source. stated_by_key is the key whose read
-- stated it; a later good read of that key no longer stating it sets ended_at.
-- core/memory/entity_links.py is the only writer. Naive UTC (core/time.py).

CREATE TABLE IF NOT EXISTS public.entity_links (
    id BIGSERIAL PRIMARY KEY,
    key_a VARCHAR(512) NOT NULL,
    key_b VARCHAR(512) NOT NULL,
    source VARCHAR(64) NOT NULL,
    stated_by_key VARCHAR(512) NOT NULL,
    first_stated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    last_stated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    ended_at TIMESTAMP WITHOUT TIME ZONE
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_entity_links_pair_source
    ON public.entity_links (key_a, key_b, source);
-- linked() reads by either key; key_a is the unique index's prefix.
CREATE INDEX IF NOT EXISTS idx_entity_links_key_b ON public.entity_links (key_b);
-- Ending: the open links one read of one key from one source stated.
CREATE INDEX IF NOT EXISTS idx_entity_links_stated
    ON public.entity_links (source, stated_by_key) WHERE ended_at IS NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.entity_links TO vigil_app;
GRANT USAGE, SELECT ON SEQUENCE public.entity_links_id_seq TO vigil_app;
