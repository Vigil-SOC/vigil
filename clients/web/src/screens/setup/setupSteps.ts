// enrichment / output / identity / sandbox / forensics are not telemetry
export const DATA_SOURCE_CATEGORIES = new Set<string>([
  'SIEM',
  'EDR/XDR',
  // a descriptor-served card's group label (MCP_CATEGORIES)
  'SIEM / Data Lake',
  'EDR / XDR',
  'Cloud Security',
  'Network Security',
  'Data Pipeline',
  'Detection & AI',
])
