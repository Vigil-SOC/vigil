-- Mark and unmark are acts, classed irreversible as each shipped act is
-- (#7597): Vigil cannot know what the site's own rule does to the address. A
-- row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('palo-alto_pan_mark_ip', 'irreversible'),
    ('palo-alto_pan_unmark_ip', 'irreversible')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
