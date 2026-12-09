/**
 * Which datasets the Exports screen offers, by permission and by what the
 * connected sources send. Only type imports, so it can be tested on its own.
 */
import type { SourceCapabilities } from '../../services/api'
import type { ExportDataset } from '../../services/exportQuery'

export interface DatasetInfo {
  id: ExportDataset
  label: string
  description: string
  /** takes the finding filters (source, severity, state, score); else the case filters */
  findingFilters: boolean
}

const DATASETS: DatasetInfo[] = [
  {
    id: 'findings',
    label: 'Findings',
    description: 'One row per finding: source, severity, state, score, entities and ATT&CK.',
    findingFilters: true,
  },
  {
    id: 'cases',
    label: 'Cases',
    description: 'One row per case you can read: status, priority, assignee, findings and techniques.',
    findingFilters: false,
  },
  {
    id: 'case-metrics',
    label: 'Case metrics',
    description: 'Per case, the times Metrics averages: to first activity (MTTD) and to close (MTTR).',
    findingFilters: false,
  },
  {
    id: 'evidence',
    label: 'Evidence records',
    description: 'One row per source evidence record on the matching findings, with the record’s own fields.',
    findingFilters: true,
  },
]

export function availableDatasets(
  hasPermission: (permission: string) => boolean,
  caps: Pick<SourceCapabilities, 'source_evidence'>,
): DatasetInfo[] {
  return DATASETS.filter((dataset) => {
    if (dataset.id === 'cases' || dataset.id === 'case-metrics') return hasPermission('cases.read')
    if (dataset.id === 'evidence') return caps.source_evidence
    return true
  })
}
