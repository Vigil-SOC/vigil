import { InfoTip } from '../../shared/InfoTip'
import { reportStamp } from './stamp'

type Row = {
  source: string
  last_arrival: string | null
  measured: boolean
  days_with_alerts?: number
  longest_gap_days?: number
  needs_a_person?: boolean
  note?: string
}
type Body = {
  not_checked?: string
  days?: number
  sources?: Row[]
}

const TIP = {
  source: 'Stored alerts by source over the 30 days ending where the report ends. Sample and probe alerts are not counted',
  calculation:
    'A day counts when it has at least one alert. The longest gap is the most days in a row with none, including at each edge of the window. A source needs a person when it has no alert in the last 7 days or a gap longer than 7 days.',
  limit:
    'A push source (Kafka, the daemon webhook) stores alerts under the sender\'s name, so only its last arrival is shown.',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

const days = (n: number) => `${n} ${n === 1 ? 'day' : 'days'}`

function DeliveryRow({ row, total }: { row: Row; total: number }) {
  const last = row.last_arrival ? `Last arrival ${reportStamp(row.last_arrival)}.` : 'No alert has arrived.'
  return (
    <div className="d1-row">
      {row.measured && (
        <span className={`state-pill ${row.needs_a_person ? 'needs' : 'good'}`}>
          <span className="state-dot" aria-hidden="true" />
          {row.needs_a_person ? 'Needs a person' : 'Delivering'}
        </span>
      )}
      <p>
        <b>{row.source}</b>
        {row.measured
          ? `: alerts on ${row.days_with_alerts ?? 0} of ${total} days. Longest gap ${days(row.longest_gap_days ?? 0)}. ${last}`
          : `: ${last} ${row.note ?? ''}`}
      </p>
    </div>
  )
}

export function DeliverySection({ evidence, title = 'Did each alert source deliver over the last 30 days' }: { evidence: unknown; title?: string }) {
  const body = isRecord(evidence) ? (evidence as Body) : null
  const rows = Array.isArray(body?.sources) ? body.sources : []
  return (
    <section className="d1-card" aria-label={title}>
      <div className="d1-card-head">
        <h2>{title}</h2>
        <InfoTip label="How alert delivery is judged" align="start" {...TIP} />
      </div>
      {!body && <p className="d1-quiet">Nothing to report in this section.</p>}
      {body?.not_checked && <p>{body.not_checked}</p>}
      {body && !body.not_checked && rows.length === 0 && <p className="d1-quiet">No alert source is switched on.</p>}
      {rows.length > 0 && (
        <div className="d1-rows">
          {rows.map((row) => (
            <DeliveryRow key={row.source} row={row} total={body?.days ?? 30} />
          ))}
        </div>
      )}
    </section>
  )
}
