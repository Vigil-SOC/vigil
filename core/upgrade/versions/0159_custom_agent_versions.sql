-- Every saved file of a custom agent, by number (#5936). put_manifest writes
-- one row per save that changes the file; saved_at is the agent's updated_at
-- for that save. No foreign key to custom_agents: versions outlive a delete,
-- and an id saved again keeps counting from its highest number.
CREATE TABLE IF NOT EXISTS public.custom_agent_versions (
    agent_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    saved_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    -- A user id; null when the save is not attributed.
    saved_by TEXT,
    -- console, api or mcp; null when not known.
    saved_via TEXT,
    PRIMARY KEY (agent_id, version)
);

-- The current version's number.
ALTER TABLE public.custom_agents ADD COLUMN IF NOT EXISTS version INTEGER;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.custom_agent_versions TO vigil_app;
