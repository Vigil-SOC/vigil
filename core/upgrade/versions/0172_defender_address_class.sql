-- Defender's address read is a read of an outside service, classed
-- read_unverified as Defender's other reads are (0115). A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
VALUES ('microsoft-defender_mde_address_devices', 'read_unverified', 'system')
ON CONFLICT (tool_name) DO NOTHING;
