-- A finding one of Vigil's own emulated steps explains (#6773): the compose run,
-- the step, its technique and host, and when it was marked. Null on every other
-- finding; written once, never cleared. No index: no read filters on it alone.
ALTER TABLE public.findings
    ADD COLUMN IF NOT EXISTS emulation JSONB;
