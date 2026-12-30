-- Mark and unmark are acts, classed irreversible as each shipped act is
-- (#5814); the state read is a read. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('coraza_caddy_mark_ip', 'irreversible'),
    ('coraza_caddy_unmark_ip', 'irreversible'),
    ('coraza_caddy_read_mark', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
