-- Entra's account lookup (a user, else a service principal) is a read, classed
-- like aad_get_user (0017), so the disable_user carrier's lookup does not wait
-- for approval (#6584). A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('azure-ad_aad_get_account', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
