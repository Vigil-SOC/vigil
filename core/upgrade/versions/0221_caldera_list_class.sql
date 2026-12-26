-- Caldera's caldera_list_abilities reads one technique's abilities from the
-- operator's Caldera and runs nothing, so it is a read and the MITRE analyst
-- does not wait in Approvals to list abilities (#7379). Both spellings, as 0189
-- lists Atomic's. caldera_execute gets no row: unclassified gates irreversible.
-- A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('caldera_caldera_list_abilities', 'read'),
    ('caldera_list_abilities', 'read')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
