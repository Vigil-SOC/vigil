-- A tool block is an act, classed irreversible as each shipped act is
-- (#5814); unblock and the state read keep their 0151 classes. A row a
-- person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
VALUES ('agentgateway_agw_block_tool', 'irreversible', 'system')
ON CONFLICT (tool_name) DO NOTHING;
