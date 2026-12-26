-- A role an admin marks as a wall display (#7119, epic #6988): its replies hide every
-- IP, and its sign-in lasts up to 24 hours with no idle limit. A column of its own,
-- not a key in roles.permissions: that document is read as a permission map.
ALTER TABLE public.roles
    ADD COLUMN IF NOT EXISTS is_display BOOLEAN NOT NULL DEFAULT FALSE;
