-- A comment added to a closed case (#6965): the closed_at of the close it
-- followed, written with the comment and never changed, so a reopen leaves it.
-- Null on any other comment; comments from before this revision stay null.
ALTER TABLE public.case_comments
    ADD COLUMN IF NOT EXISTS after_close timestamp without time zone;
