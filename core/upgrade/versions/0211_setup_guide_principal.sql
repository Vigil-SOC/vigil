-- The setup guide built-in (AgentId.SETUP_GUIDE), seeded as 0131 seeded the site context agent.
INSERT INTO public.principals (principal_id, kind, label) VALUES
    ('agent:setup_guide', 'agent', 'Setup guide')
ON CONFLICT (principal_id) DO NOTHING;
