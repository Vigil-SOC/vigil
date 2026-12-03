-- Entra's service-principal lookup is a read, classed like aad_get_user (0017),
-- so an investigating run's call does not wait for approval (#5565). A row a
-- person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('azure-ad_aad_get_service_principal', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
