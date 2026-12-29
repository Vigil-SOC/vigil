-- A link a person removed stays, marked removed with who, when and why, so the
-- next hunt reads the reason (#7594). Every link that exists now is active.
ALTER TABLE public.case_relationships
    ADD COLUMN IF NOT EXISTS removed_at timestamp without time zone,
    ADD COLUMN IF NOT EXISTS removed_by character varying(100),
    ADD COLUMN IF NOT EXISTS removed_reason text;
