-- Block and unblock are acts, classed irreversible as each shipped act is
-- (#5814); the state read is a read. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('coraza_coraza_block_request', 'irreversible'),
    ('coraza_coraza_unblock_request', 'irreversible'),
    ('coraza_coraza_read_block', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
