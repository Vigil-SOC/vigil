-- The guarded reader switch (#7700): the autonomy ceiling's guarded_reader value only.
-- A view, so vigil_agent sees that one value and no other setting. The raw JSON value:
-- absent stays absent (NULL), for the agent to read as it decides.
CREATE VIEW public.agent_guarded_reader AS
SELECT value->'guarded_reader' AS value FROM public.system_config WHERE key = 'autonomy.ceiling';

GRANT SELECT ON TABLE public.agent_guarded_reader TO vigil_agent;
