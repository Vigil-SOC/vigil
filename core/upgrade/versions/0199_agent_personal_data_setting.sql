-- The personal-data masking setting (#7002), as the agent reads it at each run's start.
-- A view, not a grant on system_config: vigil_agent reads this one row and no other
-- install setting. The view runs with its owner's rights, so no grant on the table.
CREATE VIEW public.agent_personal_data_masking AS
    SELECT value FROM public.system_config WHERE key = 'llm.personal_data_masking';

GRANT SELECT ON public.agent_personal_data_masking TO vigil_agent;
