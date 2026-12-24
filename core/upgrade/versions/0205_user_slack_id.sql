-- The Slack member ID an admin binds to an account (#7102). A thread reply from
-- that Slack user is attributed to the account. Unique: many NULLs are allowed.
ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS slack_user_id TEXT;
ALTER TABLE public.users
    ADD CONSTRAINT users_slack_user_id_key UNIQUE (slack_user_id);
