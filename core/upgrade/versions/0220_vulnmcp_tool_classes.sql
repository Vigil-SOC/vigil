-- VulnMCP's tools (#7371), on the operator's own server: a sighting is written
-- to the Vulnerability-Lookup instance it points at, and published there when
-- that instance is public, with no tool to remove it, so it is irreversible.
-- The lookups, searches and classifiers are reads. A row a person already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('vulnmcp_create_sighting', 'irreversible'),
    ('vulnmcp_get_vulnerability', 'read_unverified'),
    ('vulnmcp_search_vulnerabilities', 'read_unverified'),
    ('vulnmcp_search_sightings', 'read_unverified'),
    ('vulnmcp_get_most_sighted_vulnerabilities', 'read_unverified'),
    ('vulnmcp_list_kev_entries', 'read_unverified'),
    ('vulnmcp_search_comments', 'read_unverified'),
    ('vulnmcp_search_bundles', 'read_unverified'),
    ('vulnmcp_guess_cpes', 'read_unverified'),
    ('vulnmcp_get_recent_vulnerabilities_by_cwe', 'read_unverified'),
    ('vulnmcp_classify_severity', 'read_unverified'),
    ('vulnmcp_classify_cwe', 'read_unverified'),
    ('vulnmcp_classify_attack_techniques', 'read_unverified'),
    ('vulnmcp_list_gna_entries', 'read_unverified'),
    ('vulnmcp_get_gna_entry', 'read_unverified'),
    ('vulnmcp_search_gna', 'read_unverified'),
    ('vulnmcp_list_gcve_references', 'read_unverified'),
    ('vulnmcp_search_cna_partners', 'read_unverified'),
    ('vulnmcp_get_cna_partner', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
