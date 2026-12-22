-- Defender's traffic read is a read of an outside service, classed
-- read_unverified as its address read is (0172). A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
VALUES ('microsoft-defender_mde_network_traffic', 'read_unverified', 'system')
ON CONFLICT (tool_name) DO NOTHING;
