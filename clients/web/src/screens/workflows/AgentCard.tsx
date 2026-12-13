import type { ReactNode } from 'react'
import { Icon } from '../../shared/icons'
import { TabStrip } from '../../shared/TabStrip'
import { ShortMark } from './AgentVersions'

export type CardSide = 'summary' | 'yaml' | 'versions'
/** One summary row: a field, its value in a few words, and, when there is a base to compare with, the two values. */
export type CardRow = { label: string; value: string; mark?: [unknown, unknown] }
/** One group of the summary; `step` is the step that edits it, so the open step's group is highlighted. */
export type CardGroup = { title: string; step: number | null; rows: CardRow[]; action?: ReactNode }

/** The agent card beside every step: its id and line, then Summary, YAML and, once saved, Versions. */
export function AgentCard({ id, line, side, onSide, hasVersions, groups, openStep, yaml, versions }: {
  id: string
  line: string
  side: CardSide
  onSide: (s: CardSide) => void
  hasVersions: boolean
  groups: CardGroup[]
  openStep: number
  yaml: ReactNode
  versions: ReactNode
}) {
  return (
    <aside className="vg-ab-agent" aria-label="Agent">
      <div className="vg-ab-agent-head">
        <span className="vg-ab-agent-ico"><Icon name="bot" size={18} /></span>
        <span className="min-w-0">
          <span className="vg-ab-agent-id mono">{id}</span>
          <span className="vg-ab-agent-line">{line}</span>
        </span>
      </div>
      <TabStrip
        label="Agent views"
        tabs={[{ id: 'summary', label: 'Summary' }, { id: 'yaml', label: 'YAML' }, ...(hasVersions ? [{ id: 'versions', label: 'Versions' } as const] : [])] as const}
        active={side}
        onChange={onSide}
      />
      {side === 'summary' && groups.map((g) => (
        <section key={g.title} className={`vg-ab-grp${g.step === openStep ? ' open' : ''}`} aria-label={g.title}>
          <span className="vg-ab-grp-head">{g.title}{g.action}</span>
          {g.rows.map((r) => (
            <div key={r.label} className="vg-ab-kv">
              <span className="mono vg-ab-kv-k">{r.label}</span>
              <span className="vg-ab-kv-v">{r.value}</span>
              {r.mark ? <ShortMark mine={r.mark[0]} theirs={r.mark[1]} /> : <span />}
            </div>
          ))}
        </section>
      ))}
      {side === 'yaml' && yaml}
      {side === 'versions' && hasVersions && versions}
    </aside>
  )
}
