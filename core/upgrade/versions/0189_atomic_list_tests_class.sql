-- Atomic Red Team's atomic_red_team_list_tests reads one technique's YAML from
-- the operator's atomics folder and runs nothing, so it is a read and the MITRE
-- analyst does not wait in Approvals to list tests (#6787). Both spellings, as
-- 0116 lists the execute tool. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('atomic-red-team_atomic_red_team_list_tests', 'read'),
    ('atomic_red_team_list_tests', 'read')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
