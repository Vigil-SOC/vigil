-- A WAF custom rule that blocks requests to one listed application is an act,
-- and its removal undoes one: both irreversible, as cf_waf_block_ip and
-- cf_waf_unblock_ip are (0017). A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('cloudflare_cf_waf_block_request', 'irreversible'),
    ('cloudflare_cf_waf_unblock_request', 'irreversible')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
