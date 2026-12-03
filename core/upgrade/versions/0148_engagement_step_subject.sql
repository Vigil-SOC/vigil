-- An engagement step may name the identity it targets (#5592): one Entity Key
-- string such as user:svc-agent@corp or url:https://mcp.corp/sse, beside or
-- instead of hostname/address. Nullable, no backfill.
ALTER TABLE public.engagement_steps ADD COLUMN IF NOT EXISTS subject TEXT;
