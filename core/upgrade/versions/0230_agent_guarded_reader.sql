-- The guarded reader switch (#7700), the ceiling row's guarded_reader value only. A view,
-- so vigil_agent sees that one value and no other setting. The raw JSON: an absent key
-- reads null, and the agent decides what absent means.
CREATE VIEW public.agent_guarded_reader AS
SELECT value->'guarded_reader' AS value FROM public.system_config WHERE key = 'autonomy.ceiling';

GRANT SELECT ON TABLE public.agent_guarded_reader TO vigil_agent;
