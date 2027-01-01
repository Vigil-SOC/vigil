import { Link } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import SourceChip from '../../shared/SourceChip'
import { Pseudonym } from '../../shared/PseudonymPivot'
import type { ColumnDef } from '../../shared/DataTable'
import { NO_CONFIDENCE, type Finding } from '../../data/data'
import { STATE_RANK, stateWord, type TerminalState } from '../../shared/findingState'

const NDASH = '—'

const SEV_RANK: Record<Finding['sev'], number> = {
  Critical: 4, High: 3, Medium: 2, Low: 1, Unrated: 0,
}
// the .status pill tones
const STATE_TONE: Record<TerminalState, string> = {
  waiting: 'open', scoring: 'open', working: 'investigating', case_idle: 'open', needs_you: 'investigating',
  resolved_auto: 'closed', resolved_person: 'closed', resolved_jira: 'closed', resolved_other: 'closed', dismissed: 'dropped', excluded: 'dropped',
}

/** comparable time key: epoch-ms `ts` when the source supplied a time */
function timeKey(f: Finding): number {
  return typeof f.ts === 'number' ? f.ts : 0
}

function labelFor(key: string): string {
  return key.replace(/[._-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

export function baseFindingColumns(
  onView: (f: Finding) => void,
  onInvestigate?: (f: Finding) => void,
): ColumnDef<Finding>[] {
  return [
    {
      key: 'id', label: 'Finding ID',
      render: (f) => {
        const isExcluded = Boolean(f.excludedIps?.length || f.excludedBy?.length)
        const byLabels = (f.excludedBy ?? [])
          .map((e) => (e.entity_keys ?? []).join(' + '))
          .filter(Boolean)
        const excludedTitle = byLabels.length
          ? `Matches exclusion: ${byLabels.join('; ')}`
          : `Names excluded IP ${(f.excludedIps ?? []).join(', ')}`
        return (
          <span className="id-cell">
            {f.id}
            {isExcluded && (
              <span className="tag excluded-tag" title={excludedTitle}>excluded</span>
            )}
          </span>
        )
      },
      searchVal: (f) => f.id,
    },
    {
      key: 'sev', label: 'Severity',
      render: (f) => <span className={`sev ${f.sev.toLowerCase()}`}><span className="dot" />{f.sev}</span>,
      sortVal: (f) => SEV_RANK[f.sev], defaultDir: 'desc',
    },
    {
      key: 'tech', label: 'MITRE Technique',
      render: (f) => <><span className="tag">{f.tech}</span> <span className="muted">{f.conf === null ? NO_CONFIDENCE : `${f.conf}%`}</span></>,
      searchVal: (f) => f.tech,
    },
    { key: 'tactic', label: 'Tactic', render: (f) => f.tactic },
    {
      key: 'src', label: 'Source',
      render: (f) => <>
        <SourceChip source={f.src} />
        {f.volume && <span className="muted"> · {f.volume}</span>}
      </>,
      searchVal: (f) => f.src,
    },
    {
      key: 'host', label: 'Host',
      // wraps, then clamps: a pseudonym with its attribute (#6994) is longer than a name
      render: (f) => <span className="mono cell-clamp whitespace-normal break-words max-w-[240px]"><Pseudonym value={f.host} findingId={f.id} /></span>,
      searchVal: (f) => f.host,
    },
    {
      key: 'user', label: 'User',
      render: (f) => <span className="mono muted cell-clamp whitespace-normal break-words max-w-[240px]"><Pseudonym value={f.user} findingId={f.id} /></span>,
      searchVal: (f) => f.user,
    },
    {
      key: 'time', label: 'Time',
      render: (f) => <span className="muted">{f.time}</span>,
      sortVal: timeKey, defaultDir: 'desc',
    },
    {
      key: 'status', label: 'Status',
      render: (f) => (
        f.caseId && !f.caseRestricted && stateWord(f.status, f.caseId).startsWith('Case ') ? (
          <Link
            className={`status underline ${f.status ? STATE_TONE[f.status] : ''}`}
            to={`/cases?case=${encodeURIComponent(f.caseId)}`}
            onClick={(event) => event.stopPropagation()}
          >
            {stateWord(f.status, f.caseId)}
          </Link>
        ) : (
          <span className={`status ${f.status ? STATE_TONE[f.status] : ''}`}>{stateWord(f.status, f.caseId, f.caseRestricted)}</span>
        )
      ),
      // status reads best in board order (New first); the rest read best high->low
      sortVal: (f) => (f.status ? STATE_RANK[f.status] : Number.POSITIVE_INFINITY), defaultDir: 'asc',
    },
    {
      key: 'actions', label: 'Actions', headless: true,
      render: (f) => (
        <span className="row-act">
          <button title="View" onClick={(e) => { e.stopPropagation(); onView(f) }}><Icon name="eye" /></button>
          {onInvestigate && <button title="Investigate with Vigil" onClick={(e) => { e.stopPropagation(); onInvestigate(f) }}><Icon name="brain" /></button>}
        </span>
      ),
    },
  ]
}

/**
 * Columns for whatever source-specific entity keys the loaded rows carry.
 *
 * Derived from the data rather than declared, so a source that sends a field no
 * other source does (CrowdStrike's device_id) shows up without a code change.
 * Hidden by default — they're additive detail, not part of the default view.
 */
export function extraFindingColumns(rows: Finding[]): ColumnDef<Finding>[] {
  const keys = new Set<string>()
  for (const r of rows) {
    if (r.extra) for (const k of Object.keys(r.extra)) keys.add(k)
  }
  return [...keys].sort().map((key) => ({
    key: `extra:${key}`,
    label: labelFor(key),
    visible: false,
    render: (f: Finding) => <span className="mono muted">{f.extra?.[key] || NDASH}</span>,
    searchVal: (f: Finding) => f.extra?.[key] || '',
  }))
}
