-- The absolute end under the length in force when the sign-in started, and the
-- instant that length is counted from (#5410). A later raise does not pass the
-- cap. Both stay null on rows from before they were recorded: those still
-- lengthen on a raise, counted from started_at. Not ends_at, which stays an
-- end sooner than the policy's; a password sign-in never has one. Not
-- confirmed_at: a later confirm moves that.
ALTER TABLE public.sign_ins
    ADD COLUMN IF NOT EXISTS capped_at TIMESTAMP WITHOUT TIME ZONE,
    ADD COLUMN IF NOT EXISTS counted_from TIMESTAMP WITHOUT TIME ZONE;
