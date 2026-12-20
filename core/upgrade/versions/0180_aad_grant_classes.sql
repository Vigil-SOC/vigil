-- revoke_grant's act and its Restore (#6585), seeded irreversible (epic #6575
-- decision 1) as 0130 seeded an undo. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('azure-ad_aad_revoke_grant', 'irreversible'),
    ('azure-ad_aad_restore_grant', 'irreversible')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
