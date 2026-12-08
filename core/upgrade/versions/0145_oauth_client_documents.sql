-- OAuth clients identified by a client ID metadata document (MCP 2026-07-28).
-- Such a client's id is the https URL its document is published at, up to 2000
-- characters, so the id and both columns that reference it widen. The row is a
-- cache of the document, not a registration: core/auth/oauth_cimd.py refetches
-- it once expires_at passes. Naive UTC like the rest of the schema.
ALTER TABLE public.oauth_clients ALTER COLUMN client_id TYPE VARCHAR(2000);
ALTER TABLE public.oauth_pending ALTER COLUMN client_id TYPE VARCHAR(2000);
ALTER TABLE public.mcp_credentials ALTER COLUMN oauth_client_id TYPE VARCHAR(2000);

-- source: 'dynamic' (RFC 7591) or 'metadata_document'. The rest are null on a
-- dynamically registered client.
ALTER TABLE public.oauth_clients
    ADD COLUMN IF NOT EXISTS document JSONB,
    ADD COLUMN IF NOT EXISTS fetched_at TIMESTAMP WITHOUT TIME ZONE,
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP WITHOUT TIME ZONE,
    ADD COLUMN IF NOT EXISTS etag TEXT,
    ADD COLUMN IF NOT EXISTS last_modified TEXT;
