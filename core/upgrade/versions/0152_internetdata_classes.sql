-- The InternetData server's two lookups are reads of an outside service, classed
-- read_unverified as ip-geolocation's are (0017). A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('internetdata_lookup_ip', 'read_unverified'),
    ('internetdata_lookup_ip_batch', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
