-- Contain and release are acts, classed irreversible as each shipped act is
-- (#5814); the state read is a read. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('tetragon_tg_contain_workload', 'irreversible'),
    ('tetragon_tg_release_workload', 'irreversible'),
    ('tetragon_tg_read_containment', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
