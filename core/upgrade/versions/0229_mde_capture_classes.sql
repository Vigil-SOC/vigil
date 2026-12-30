-- Defender's capture tools (#7657): the collect is an act, classed like the
-- isolate it follows; the package fetch is a read. A row a person already set
-- wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('microsoft-defender_mde_collect_package', 'irreversible'),
    ('microsoft-defender_mde_get_package', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
