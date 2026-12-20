-- Google SCC's tools, from the git-pinned upstream server: muting a finding is
-- reversible (unmute restores it), the searches and reads are reads. Unclassed,
-- every one would wait for a person. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('gcp-scc_set_finding_mute', 'reversible'),
    ('gcp-scc_search_findings', 'read_unverified'),
    ('gcp-scc_get_finding_details', 'read_unverified'),
    ('gcp-scc_search_findings_by_compliance', 'read_unverified'),
    ('gcp-scc_top_vulnerability_findings', 'read_unverified'),
    ('gcp-scc_get_finding_remediation', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
