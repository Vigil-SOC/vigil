/* The model record under a function's assignment (#6060): each model's evidence
   for investigation or triage, as GET /api/ai/model-record and /mcp return it.
   Read only; it shows with the supervisory model off. */
import { type ModelRecordFunction, type ModelRecordRate, type ModelRecordRow } from '../../services/api'
import { RESIDENCY_LABEL } from '../../shared/residency'
import { fmtCost } from '../../shared/cost'
import { mustsHeld } from '../../shared/useCase'

// The sample the model check asks for (core/supervisory/model_record.py FLOOR).
const FLOOR = 20

const KIND_LABEL: Record<string, string> = {
  investigate: 'investigations',
  hunt: 'hunts',
  root_cause: 'root-cause traces',
  compose: 'workflows',
}

function pct(v: number | null | undefined): string {
  return v == null ? '' : `${Math.round(v * 100)}%`
}

/** "40 of 44 · 91%" over its 95% range; an em dash when there is no sample. */
function Rate({ r }: { r: ModelRecordRate | null | undefined }) {
  if (!r) return <>—</>
  return (
    <>
      <div>{`${r.count} of ${r.of} · ${pct(r.rate)}`}</div>
      {r.low != null && r.high != null && <div className="aim-note">{`${pct(r.low)}–${pct(r.high)}`}</div>}
    </>
  )
}

function Evidence({ row, unit }: { row: ModelRecordRow; unit: string }) {
  if (row.source === 'none') return <>No evidence</>
  const short = row.cases < FLOOR
  // The comparison panel's own "old" mark and reasons (computed on read).
  const replay = row.source === 'replay' ? row.replay : null
  return (
    <>
      <div>
        {`${replay ? 'Replay' : 'Live'} · ${row.cases} ${unit}`}
        {replay && replay.old.length > 0 && <span className="aim-cmp-old">old</span>}
      </div>
      <div className="aim-note">
        {row.as_of ? row.as_of.slice(0, 10) : ''}
        {replay ? ` · effort ${replay.effort ?? 'default'}` : ''}
        {short ? ` · not sufficient, ${FLOOR} needed` : ''}
      </div>
      {replay && replay.old.length > 0 && <div className="aim-note">Old: {replay.old.join('; ')}.</div>}
      {/* The model check compares these with the newest kept result, live rows too. */}
      {row.replay?.musts && <div className="aim-note">{`Use case scenarios: ${mustsHeld(row.replay.musts)}`}</div>}
    </>
  )
}

// The run judge's flags (core/supervisory/checks/run_judge.py LABELS), short.
const FLAG_LABEL: Record<string, string> = {
  thin_evidence: 'thin evidence',
  gave_up: 'gave up on a tool',
  skipped_steps: 'no evidence gathered',
  out_of_turns: 'out of turns',
}

/** Each kind's most raised flag over its judged runs: "investigations: thin evidence 3 of 40". */
function flagsText(row: ModelRecordRow): string {
  if (row.flags.length === 0) return '—'
  return row.flags
    .map((f) => {
      const [flag, n] = Object.entries(f.flagged).reduce((a, b) => (b[1] > a[1] ? b : a), ['', 0])
      const kind = KIND_LABEL[f.kind] ?? f.kind
      return n ? `${kind}: ${FLAG_LABEL[flag] ?? flag} ${n} of ${f.runs}` : `${kind}: none of ${f.runs}`
    })
    .join(' · ')
}

function money(v: number | null | undefined): string {
  if (v == null) return '—'
  return fmtCost(v, undefined, v !== 0 && Math.abs(v) < 0.01 ? 4 : 2)
}

function seconds(v: number | null | undefined): string {
  return v == null ? '—' : `${v.toFixed(1)}s`
}

export function ModelRecordTable({ record, days }: { record: ModelRecordFunction; days: number }) {
  const triage = record.function === 'triage'
  const unit = triage ? 'judged' : 'scored'
  const left = record.unattributed
  return (
    <div className="aim-record">
      <p className="aim-replay-line">
        Model record, last {days} days: {triage ? 'missed attacks and false alarms on findings a person judged' : 'agreement with people and false closes on scored closes, and run flags'}, with cost and model time per case.
      </p>
      <div className="table-wrap">
        <table className="tbl aim-record-table">
          <thead>
            <tr>
              <th>Model</th>
              <th>Evidence</th>
              <th>{triage ? 'Missed attacks' : 'Agreement'}</th>
              <th>{triage ? 'False alarms' : 'False closes'}</th>
              {!triage && <th>Run flags</th>}
              <th>Cost per case</th>
              <th>Time per case</th>
            </tr>
          </thead>
          <tbody>
            {record.rows.map((row) => (
              <tr key={`${row.provider_id}/${row.model}`}>
                <td>
                  <div className="aim-model-name">
                    <span className="aim-record-id">{row.model}</span>
                    {row.current && <span className="aim-default-chip">in use</span>}
                  </div>
                  <div className="aim-note">
                    {row.provider_name} · {row.residency === 'unknown' ? 'Class not known' : RESIDENCY_LABEL[row.residency]}
                  </div>
                </td>
                <td className={row.source === 'none' || row.cases < FLOOR ? 'aim-muted' : undefined}>
                  <Evidence row={row} unit={unit} />
                </td>
                <td className="aim-record-num">
                  <Rate r={triage ? row.missed : row.source === 'replay' ? row.replay?.agreement : row.agreement} />
                </td>
                <td className="aim-record-num">
                  <Rate r={triage ? row.false_alarms : row.source === 'replay' ? row.replay?.false_closes : row.false_closes} />
                </td>
                {!triage && <td className="aim-record-flags">{flagsText(row)}</td>}
                <td className="aim-record-num">{money(row.cost_per_case)}</td>
                <td className="aim-record-num">{seconds(row.seconds_per_case)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {(left.cases > 0 || left.runs > 0) && (
        <p className="aim-note">
          Not given to one provider and model: {left.cases} {triage ? 'judged findings' : 'closes'} and {left.runs} {triage ? 'triaged findings' : 'runs'}.
        </p>
      )}
    </div>
  )
}
