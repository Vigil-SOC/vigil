-- The personal-data masking setting (#7002), the one system_config row the agent layer
-- reads. A view, so vigil_agent sees that row and no other install setting.
CREATE VIEW public.agent_personal_data_masking AS
SELECT value FROM public.system_config WHERE key = 'llm.personal_data_masking';

GRANT SELECT ON TABLE public.agent_personal_data_masking TO vigil_agent;
