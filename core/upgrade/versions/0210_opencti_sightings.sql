-- The sighting Vigil keeps in OpenCTI for each confirmed indicator (#7247): one
-- row per STIX id, with the organization it was written as, OpenCTI's sighting
-- id, the count and dates last written and when, and the last attempt's error
-- kind (null when it took). Only the sighting writer fills it.
CREATE TABLE IF NOT EXISTS public.opencti_sightings (
    stix_id character varying(255) NOT NULL,
    organization character varying(255) NOT NULL,
    sighting_id character varying(255),
    count integer,
    first_seen text,
    last_seen text,
    written_at timestamp without time zone,
    error character varying(32),
    CONSTRAINT opencti_sightings_pkey PRIMARY KEY (stix_id)
);

REVOKE ALL ON TABLE public.opencti_sightings FROM vigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.opencti_sightings TO vigil_app;
