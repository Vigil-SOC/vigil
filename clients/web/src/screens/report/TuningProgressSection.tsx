import { InfoTip } from '../../shared/InfoTip'
import { reportStamp } from './stamp'

type Rule = {
  state: 'none' | 'unknown' | 'checked'
  line?: string
  name?: string
  native_key?: string
  status?: string
  changed_at?: string | null
  version?: number | null
  switched_off_at?: string | null
  switched_off_to?: string | null
}
type Counts = { k: number; n: number }
type Entry = {
  group: string
  source?: string | null
  label?: string | null
  text_note?: string | null
  ticket?: string | null
  rule: Rule
  recheck?: { top: Counts; control: Counts } | null
}
type Block = { list: 'history' | 'production'; recorded_at?: string | null; note?: string | null; entries: Entry[] }
type Body = {
  not_checked?: string
  lists?: Block[]
  recheck?: { note?: string; batch_id?: string; status?: string }
  restricted_left_out?: number
}

const TIP = {
  source:
    'The latest Day 1 Report tuning list and the latest Production Start Report tuning list, read as those reports froze them. Rule changes come from the detection inventory, after each list was made. Re-check counts come from this report’s capped re-check.',
  calculation:
    'Changed is a new rule version first seen after the list. Switched off is a move to disabled or removed after the list. The re-check count is the tickets of that entry Vigil re-decided as not real after the analysts closed them as not real, out of that entry’s tickets in the group.',
  limit:
    'Hidden without findings.read. Ticket titles need automation.read. Top and control are never pooled. Parallel Run pairs are not read yet. Findings on restricted cases are left out of the Production Start list.',
}

const LIST_NAME = { history: 'Day 1 Report tuning list', production: 'Production Start Report tuning list' }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function ruleLines(rule: Rule): string[] {
  if (rule.state !== 'checked') return [rule.line ?? 'not known']
  const lines = [`${rule.name ?? rule.native_key ?? 'Rule'}. Now ${rule.status}.`]
  lines.push(
    rule.changed_at
      ? `Changed since the list: new version${rule.version ? ` ${rule.version}` : ''}, ${reportStamp(rule.changed_at)}.`
      : 'Not changed since the list.',
  )
  lines.push(
    rule.switched_off_at
      ? `Switched off since the list: ${rule.switched_off_to}, ${reportStamp(rule.switched_off_at)}.`
      : 'Not switched off since the list.',
  )
  return lines
}

function recheckLine(name: string, counts: Counts): string {
  if (counts.n === 0) return `${name}: none of this entry's tickets were re-checked.`
  return `${name}: ${counts.k} of ${counts.n} closed as not real and re-decided not real. Measured.`
}

function EntryRow({ entry }: { entry: Entry }) {
  const head = [entry.label, entry.source].filter(Boolean).join(' · ')
  const kind = entry.group === 'rule' ? 'Rule' : entry.group === 'title' ? 'Title' : 'Entity'
  return (
    <div className="d1-row">
      <p>
        {kind}
        {head ? `: ${head}` : ''}
        {entry.ticket ? ` (ticket ${entry.ticket})` : ''}
      </p>
      {entry.text_note && <p className="d1-facts">{entry.text_note}</p>}
      {ruleLines(entry.rule).map((line) => (
        <p key={line} className="d1-facts">
          {line}
        </p>
      ))}
      {entry.recheck ? (
        <>
          <p className="d1-facts">{recheckLine('Top of the re-check list', entry.recheck.top)}</p>
          <p className="d1-facts">{recheckLine('Random control', entry.recheck.control)}</p>
        </>
      ) : (
        <p className="d1-facts">Not in the capped re-check.</p>
      )}
    </div>
  )
}

export function TuningProgressSection({ evidence, title = 'Tuning progress' }: { evidence: unknown; title?: string }) {
  const body = isRecord(evidence) ? (evidence as Body) : null
  return (
    <section className="d1-card" aria-label={title}>
      <div className="d1-card-head">
        <h2>{title}</h2>
        <InfoTip label="How tuning progress is judged" align="start" {...TIP} />
      </div>
      {!body && <p className="d1-quiet">Nothing to report in this section.</p>}
      {body?.not_checked && <p>{body.not_checked}</p>}
      {body && !body.not_checked && (
        <>
          {body.recheck?.note && <p className="d1-quiet">{body.recheck.note}</p>}
          {(body.lists ?? []).map((block) => (
            <div key={block.list}>
              <p className="d1-sub">
                {LIST_NAME[block.list]}
                {block.recorded_at ? `, ${reportStamp(block.recorded_at)}` : ''}
              </p>
              {block.note && <p className="d1-quiet">{block.note}</p>}
              {!block.note && block.entries.length === 0 && <p className="d1-quiet">No entries on this list.</p>}
              {block.entries.length > 0 && (
                <div className="d1-rows">
                  {block.entries.map((entry, index) => (
                    <EntryRow key={`${block.list}-${index}`} entry={entry} />
                  ))}
                </div>
              )}
            </div>
          ))}
          {body.restricted_left_out ? (
            <p className="d1-facts">Left out of the Production Start list: {body.restricted_left_out} on restricted cases.</p>
          ) : null}
        </>
      )}
    </section>
  )
}
