-- The AWS MCP server's knowledge tools (documentation, skills, regions) are
-- reads. run_script, get_presigned_url and get_tasks act as the card's IAM
-- identity and stay unclassed, so they wait for a person. A row a person
-- already set wins.
INSERT INTO public.tool_effect_classes (tool_name, effect_class, classified_by)
SELECT tool_name, effect_class, 'system'
FROM (VALUES
    ('aws-mcp_aws___retrieve_skill', 'read_unverified'),
    ('aws-mcp_aws___search_documentation', 'read_unverified'),
    ('aws-mcp_aws___read_documentation', 'read_unverified'),
    ('aws-mcp_aws___list_regions', 'read_unverified'),
    ('aws-mcp_aws___get_regional_availability', 'read_unverified')
) AS seed (tool_name, effect_class)
ON CONFLICT (tool_name) DO NOTHING;
