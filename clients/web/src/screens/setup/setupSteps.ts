// enrichment / output / identity / sandbox / forensics are not telemetry
export const DATA_SOURCE_CATEGORIES = new Set<string>([
  'SIEM',
  'EDR/XDR',
  'Cloud Security',
  'Network Security',
  'Data Pipeline',
  'Detection & AI',
  // a served definition's category is its card group (MCP_CATEGORIES)
  'SIEM / Data Lake',
  'EDR / XDR',
])
