-- The spend read (#5905) scans the ledger's spend events by time; agent_events has
-- no index on ts. Partial, so the rest of the ledger is not indexed for it.
CREATE INDEX IF NOT EXISTS idx_agent_events_spend_ts
    ON public.agent_events (ts) WHERE kind = 'spend';
