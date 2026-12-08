/* ============================================================
   Settings · AI models · Spend

   Every model call Vigil records (#5905): agent runs from the run ledger plus the
   router's own calls. Totals, a caller table beside the model table, one trend block
   (cost, failed calls, request time) and a caller's recent calls, over a
   24h / 7d / 30d / All window or a deep link's window:
     ?section=ai-config&tab=spend&outcome=failed&from=<ISO>&to=<ISO>
   opens the failed calls of that window (Medic's incident pane links here).
   The caps that bound spend live in the Spending limit card and
   Settings › Autonomous investigation.
   ============================================================ */
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { EmptyState, SettingsCard } from '../../shared/ui'
import { Trend } from '../../shared/charts'
import './spend.css'
import { Cost, PROVENANCE_LABEL, fmtCost, type PricingSource } from '../../shared/cost'
import { utcClock, utcDay, utcDayClock } from '../../shared/utc'
import { fmtDuration, type ModelRow } from '../workflows/runRead'
import { ModelLine } from '../workflows/runSteps'
import {
  useCostAnalytics, useCostCalls,
  type CostCall, type CostCallsFilter, type CostData, type CostPoint, type CostTimeRange, type CostWindow,
} from './useSettings'

export const SPEND_CARD_ID = 'ai-spend'

const RANGE_LABEL: Record<CostTimeRange, string> = { '24h': '24h', '7d': '7d', '30d': '30d', all: 'All' }
const RANGES = Object.keys(RANGE_LABEL) as CostTimeRange[]

// colour rides on top of the shared label; the word carries the meaning
const PRICING_COLOR: Record<PricingSource, string> = {
  exact: 'var(--ok)',
  zero: 'var(--med)',
  unknown: 'var(--crit)',
}

// agent run kinds (services/agent/contracts/events.ts RUN_KINDS), then the router's callers
const CALLER_LABEL: Record<string, string> = {
  investigate: 'Investigations', hunt: 'Hunts', chat: 'Chat', compose: 'Compose', root_cause: 'Root cause',
  adjudicate: 'Adjudication', tally: 'Tally', subagent: 'Sub-agents',
  triage: 'Triage', ai_insights: 'AI insights', condense: 'Condense', hunt_claim: 'Hunt claims',
  skill_test: 'Skill tests', detection_drafting: 'Detection drafting', agent_generator: 'Agent generator',
  workflow_generator: 'Workflow generator', skill_generator: 'Skill generator', integration_generator: 'Integration generator',
  not_recorded: 'Not recorded',
}
const callerLabel = (c: string) => CALLER_LABEL[c] ?? c

const fmtTokens = (n: number) => (n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n >= 1_000 ? `${(n / 1_000).toFixed(1)}k` : String(n))
const fmtPct = (n: number) => `${(n * 100).toFixed(1)}%`
const fmtTimes = (p50: number | null, p90: number | null) => (p50 === null ? '—' : `${fmtDuration(p50)} / ${fmtDuration(p90)}`)
// two significant figures: an axis in fractions of a cent stays distinct and short
const fmtAxisUsd = (v: number) => (v === 0 ? '$0' : `$${Number(v.toPrecision(2))}`)
const fmtAxisMs = (v: number) => (v === 0 ? '0' : fmtDuration(Math.round(v)))
const fmtCount = (v: number) => (Number.isInteger(v) ? v.toLocaleString() : v.toFixed(1))

type Focus = { kind: 'caller'; source: 'run' | 'call'; caller: string } | { kind: 'model'; model: string } | { kind: 'all' }

/** The deep link's window, when both ends parse. */
function linkedWindow(params: URLSearchParams): CostWindow | null {
  const from = params.get('from')
  const to = params.get('to')
  if (!from || !to || Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to))) return null
  return { start: new Date(from).toISOString(), end: new Date(to).toISOString() }
}

export default function AiSpendPanel() {
  const [params, setParams] = useSearchParams()
  const linked = params.get('tab') === 'spend'
  const [span, setSpan] = useState<CostWindow | null>(() => (linked ? linkedWindow(params) : null))
  const [range, setRange] = useState<CostTimeRange>('7d')
  const [pick, setPick] = useState<Focus | null>(() => (linked && params.get('outcome') === 'failed' ? { kind: 'all' } : null))
  const [failedOnly, setFailedOnly] = useState(() => linked && params.get('outcome') === 'failed')
  const cost = useCostAnalytics(range, span)

  const filter: CostCallsFilter | null = pick && {
    ...(pick.kind === 'caller' ? { caller: pick.caller, source: pick.source } : pick.kind === 'model' ? { model: pick.model } : {}),
    ...(failedOnly ? { outcome: 'failed' as const } : {}),
  }
  const calls = useCostCalls(range, span, filter)

  const chooseRange = (k: CostTimeRange) => {
    setRange(k)
    if (span) clearWindow()
  }
  // drops the deep link's window and its query, so a reload lands on the tabs
  const clearWindow = () => {
    setSpan(null)
    const next = new URLSearchParams(params)
    ;['from', 'to', 'outcome'].forEach((k) => next.delete(k))
    setParams(next, { replace: true })
  }

  return (
    <SettingsCard
      wide
      id={SPEND_CARD_ID}
      title="Spend"
      desc="Cost, calls and request time of every model call Vigil records: agent runs (investigations, hunts, chat and the rest) and its own calls (triage, insights, condensing, hunt claims, skill tests, generators)."
      actions={
        <div className="range-tabs">
          {RANGES.map((k) => {
            const on = !span && k === range
            return <button key={k} className={on ? 'active' : ''} aria-pressed={on} onClick={() => chooseRange(k)}>{RANGE_LABEL[k]}</button>
          })}
        </div>
      }
    >
      {span && (
        <p className="spend-window">
          <span>Window <b className="font-mono">{utcDayClock(span.start)} → {utcDayClock(span.end)}</b> UTC</span>
          <button type="button" className="btn ghost" onClick={clearWindow}>Back to {RANGE_LABEL[range]}</button>
        </p>
      )}
      {cost.phase === 'loading' && <EmptyState loading compact icon="bars" title="Loading spend…" />}
      {cost.phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t read spend" body={cost.error} primary={{ label: 'Retry', onClick: cost.reload, icon: 'refresh' }} />}
      {cost.phase === 'ready' && cost.data && (
        cost.data.totals.calls === 0 ? (
          <>
            <EmptyState compact icon="bars" title="No model calls in this window" body="Spend appears after agent runs, chat, triage or another caller uses a configured provider." />
            <NotCounted data={cost.data} />
          </>
        ) : (
          <SpendBody
            data={cost.data}
            pick={pick}
            onPick={(p) => setPick((cur) => (cur && JSON.stringify(cur) === JSON.stringify(p) ? null : p))}
            calls={pick && (
              <CallsList
                pick={pick} failedOnly={failedOnly} onFailedOnly={setFailedOnly} onClose={() => setPick(null)}
                calls={calls.calls} phase={calls.phase} error={calls.error} reload={calls.reload}
              />
            )}
          />
        )
      )}
    </SettingsCard>
  )
}

// Extra text beside a figure: what the figure leaves out, counted, never as $0.
function costNotes(t: { unpriced_calls: number; unreported_calls: number }) {
  return [
    t.unpriced_calls ? `${t.unpriced_calls.toLocaleString()} unpriced` : null,
    t.unreported_calls ? `${t.unreported_calls.toLocaleString()} usage not reported` : null,
  ].filter(Boolean).join(' · ') || undefined
}

function failNotes(t: { failed_calls: number; stopped_calls: number; unrecorded_calls: number }) {
  return [
    `${t.failed_calls.toLocaleString()} failed`,
    t.stopped_calls ? `${t.stopped_calls.toLocaleString()} stopped` : null,
    t.unrecorded_calls ? `${t.unrecorded_calls.toLocaleString()} outcome not recorded` : null,
  ].filter(Boolean).join(' · ')
}

function NotCounted({ data }: { data: CostData }) {
  const scanner = data.not_counted.skill_scanner_model
  return (
    <p className="spend-note">
      Not in the total: investigation replay (its calls aren’t recorded yet)
      {scanner && <>, the skill scanner (<span className="font-mono">{scanner}</span> runs outside Vigil’s record)</>}
      , and tokens billed on requests whose usage the provider didn’t report.
    </p>
  )
}

function SpendBody({ data, pick, onPick, calls }: { data: CostData; pick: Focus | null; onPick: (p: Focus) => void; calls: ReactNode }) {
  const t = data.totals
  const on = (p: Focus) => !!pick && JSON.stringify(pick) === JSON.stringify(p)
  return (
    <>
      <div className="spend-kpis">
        <Kpi label="Total cost" value={fmtCost(t.cost_usd)} note={costNotes(t)} accent />
        <Kpi label="Calls" value={t.calls.toLocaleString()} note={failNotes(t)} />
        <Kpi label="Tokens (in/out)" value={`${fmtTokens(t.input_tokens)} / ${fmtTokens(t.output_tokens)}`} note={`cache hit ${fmtPct(t.cache_hit_rate)}`} />
        <Kpi label="Request time" value={fmtTimes(t.p50_ms, t.p90_ms)} note="median / slowest tenth, per request" />
      </div>
      <NotCounted data={data} />
      <TrendBlock data={data} pick={pick} onClear={() => onPick(pick!)} />
      <div className="spend-tables">
        <div className="table-wrap">
          <table className="tbl">
            <thead>
              <tr><th>Caller</th><th>Calls</th><th>Failed</th><th>Request time</th><th style={{ textAlign: 'right' }}>Cost</th></tr>
            </thead>
            <tbody>
              {data.by_caller.map((c) => {
                const p: Focus = { kind: 'caller', source: c.source, caller: c.caller }
                return (
                  <tr key={`${c.source}:${c.caller}`} className={on(p) ? 'sel' : undefined}>
                    <td>
                      <button type="button" className="spend-pick" aria-pressed={on(p)} onClick={() => onPick(p)}>{callerLabel(c.caller)}</button>
                      <span className="block text-[11px] text-tx-3">{c.source === 'run' ? 'agent run' : 'call'} · <span className="font-mono">{c.caller}</span></span>
                    </td>
                    <td>{c.calls.toLocaleString()}</td>
                    <td style={c.failed_calls ? { color: 'var(--poor)' } : undefined} className={c.failed_calls ? undefined : 'muted'}>{c.failed_calls.toLocaleString()}</td>
                    <td className="muted whitespace-nowrap">{fmtTimes(c.p50_ms, c.p90_ms)}</td>
                    <td style={{ textAlign: 'right' }}><RowCost row={c} /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <div className="table-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>Model</th><th>Calls</th><th>Failed</th>
                <th>Tokens</th><th>Request time</th><th style={{ textAlign: 'right' }}>Cost</th>
              </tr>
            </thead>
            <tbody>
              {data.by_model.map((m) => {
                const source: PricingSource = m.pricing_source in PRICING_COLOR ? m.pricing_source : 'unknown'
                const p: Focus = { kind: 'model', model: m.model }
                return (
                  <tr key={m.model} className={on(p) ? 'sel' : undefined}>
                    <td>
                      <button type="button" className="spend-pick font-mono text-xs" aria-pressed={on(p)} onClick={() => onPick(p)}>{m.model}</button>
                      <span className="block text-[11px] text-tx-3">{m.provider_type} · <span style={{ color: PRICING_COLOR[source] }}>{PROVENANCE_LABEL[source]}</span> · cache hit {fmtPct(m.cache_hit_rate)}</span>
                    </td>
                    <td>{m.calls.toLocaleString()}</td>
                    <td style={m.failed_calls ? { color: 'var(--poor)' } : undefined} className={m.failed_calls ? undefined : 'muted'}>{m.failed_calls.toLocaleString()}</td>
                    <td className="muted whitespace-nowrap">{fmtTokens(m.input_tokens)} / {fmtTokens(m.output_tokens)}</td>
                    <td className="muted whitespace-nowrap">{fmtTimes(m.p50_ms, m.p90_ms)}</td>
                    <td style={{ textAlign: 'right' }}><RowCost row={m} source={source} /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>
      {calls}
    </>
  )
}

function RowCost({ row, source }: { row: { cost_usd: number; unpriced_calls: number; unreported_calls: number }; source?: PricingSource }) {
  const notes = costNotes(row)
  return (
    <>
      <Cost usd={row.cost_usd} source={source} />
      {notes && <span className="block text-[11px] text-tx-faint whitespace-nowrap">{notes}</span>}
    </>
  )
}

/** Each bucket of the window, with no calls where the read has no point. */
function series(buckets: string[], points: CostPoint[] | undefined) {
  const at = new Map((points ?? []).map((p) => [p.at, p]))
  return buckets.map((b) => at.get(b) ?? { at: b, calls: 0, failed_calls: 0, cost_usd: 0, p50_ms: null, p90_ms: null })
}

function TrendBlock({ data, pick, onClear }: { data: CostData; pick: Focus | null; onClear: () => void }) {
  const { buckets } = data.trend
  const hourly = data.window.bucket === 'hour'
  const scoped = pick?.kind === 'caller' ? pick : pick?.kind === 'model' ? pick : null
  const points = useMemo(
    () => series(buckets, scoped?.kind === 'caller' ? data.trend.by_caller[`${scoped.source}:${scoped.caller}`] : scoped?.kind === 'model' ? data.trend.by_model[scoped.model] : data.trend.overall),
    [buckets, data.trend, scoped],
  )
  // four axis labels at any bucket count: the charts sit three abreast
  const every = Math.max(1, Math.ceil(buckets.length / 4))
  const labels = buckets.map((b, i) => (i % every === 0 ? (hourly ? utcClock(b) : utcDay(b)?.replace(/, \d{4}$/, '')) ?? '' : ''))
  const pointLabels = buckets.map((b) => (hourly ? `${utcDayClock(b)} UTC` : utcDay(b) ?? b))
  return (
    <section className="spend-trend" aria-label="Spend over time">
      <h4>
        Over time, {hourly ? 'by hour' : 'by day'} · {scoped ? (scoped.kind === 'caller' ? callerLabel(scoped.caller) : <span className="font-mono">{scoped.model}</span>) : 'all calls'}
        {scoped && <button type="button" className="btn ghost" onClick={onClear}>All calls</button>}
      </h4>
      <div className="spend-charts">
        <figure>
          <figcaption>Cost (priced calls)</figcaption>
          <Trend seriesA={points.map((p) => p.cost_usd)} seriesB={[]} labels={labels} pointLabels={pointLabels} names={['Cost', '']} colors={['var(--ac)', 'var(--ac)']} fmt={fmtAxisUsd} h={150} />
        </figure>
        <figure>
          <figcaption><Swatch color="var(--tx2)" />Calls · <Swatch color="var(--poor)" />failed</figcaption>
          <Trend seriesA={points.map((p) => p.calls)} seriesB={points.map((p) => p.failed_calls)} labels={labels} pointLabels={pointLabels} names={['Calls', 'Failed']} colors={['var(--tx2)', 'var(--poor)']} fmt={fmtCount} h={150} />
        </figure>
        <figure>
          <figcaption><Swatch color="var(--ac)" />Median · <Swatch color="var(--fair)" />slowest tenth, per request</figcaption>
          <Trend seriesA={points.map((p) => p.p50_ms ?? 0)} seriesB={points.map((p) => p.p90_ms ?? 0)} labels={labels} pointLabels={pointLabels} names={['Median', 'p90']} colors={['var(--ac)', 'var(--fair)']} fmt={fmtAxisMs} h={150} />
        </figure>
      </div>
    </section>
  )
}

const Swatch = ({ color }: { color: string }) => <span className="spend-swatch" style={{ background: color }} />

/** A recorded call in ModelLine's shape: who made it, its model, its requests, its error. Tokens
 *  are null when the provider reported no usage, as ModelLine reads them. */
function modelRow(c: CostCall): ModelRow {
  const timed = c.attempts.filter((a) => typeof a.duration_ms === 'number')
  return {
    role: callerLabel(c.caller),
    model_id: c.model,
    outcome: c.outcome === 'ok' ? 'ok' : c.outcome === 'not_recorded' ? 'unrecorded' : 'failed',
    duration_ms: timed.length ? timed.reduce((n, a) => n + (a.duration_ms ?? 0), 0) : undefined,
    tokens: c.usage_reported === false ? null : { input: c.input_tokens, output: c.output_tokens },
    cost_usd: c.cost_usd,
    retries: Math.max(0, c.attempts.length - 1),
    attempts: c.attempts,
    error: c.outcome === 'stopped' ? `stopped before an answer${c.error ? ` · ${c.error}` : ''}` : c.error ?? undefined,
  }
}

function CallCost({ c }: { c: CostCall }) {
  if (c.cost_usd !== null) return <>{fmtCost(c.cost_usd, undefined, 4)}</>
  // a call with no answer has no price, and its usage is never reported
  if (c.outcome === 'failed' || c.outcome === 'stopped') return <span className="text-tx-faint">—</span>
  return <span className="text-tx-faint">{c.usage_reported === false ? 'usage not reported' : 'unpriced'}</span>
}

function CallLink({ c }: { c: CostCall }) {
  if (c.run_id) return <Link to={`/workflows?run=${encodeURIComponent(c.run_id)}`}>Open run</Link>
  if (c.finding_id) return <Link to={`/overview?alert=${encodeURIComponent(c.finding_id)}`}>Open alert</Link>
  return null
}

function CallsList({ pick, failedOnly, onFailedOnly, onClose, calls, phase, error, reload }: {
  pick: Focus
  failedOnly: boolean
  onFailedOnly: (v: boolean) => void
  onClose: () => void
  calls: CostCall[]
  phase: 'loading' | 'ready' | 'error'
  error: string | null
  reload: () => void
}) {
  const what = pick.kind === 'caller' ? callerLabel(pick.caller) : pick.kind === 'model' ? pick.model : 'all callers'
  return (
    <section className="spend-calls" aria-label="Recent calls">
      <h4>
        <span>{failedOnly ? 'Failed calls' : 'Recent calls'} · <span className={pick.kind === 'model' ? 'font-mono' : undefined}>{what}</span></span>
        <span className="grow" />
        <label className="spend-toggle"><input type="checkbox" checked={failedOnly} onChange={(e) => onFailedOnly(e.target.checked)} /> Failed only</label>
        <button type="button" className="btn ghost" onClick={onClose}>Close</button>
      </h4>
      {phase === 'loading' && <EmptyState loading compact icon="bars" title="Loading calls…" />}
      {phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t read calls" body={error ?? undefined} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />}
      {phase === 'ready' && calls.length === 0 && <p className="spend-note">No {failedOnly ? 'failed ' : ''}calls in this window.</p>}
      {phase === 'ready' && calls.length > 0 && (
        <ul className="spend-call-list">
          {calls.map((c) => (
            <li key={c.key} className={c.run_id || c.finding_id ? 'clamp' : undefined}>
              <span className="font-mono text-[12px] text-tx-2 whitespace-nowrap">{utcDayClock(c.at)}</span>
              <span className="min-w-0 flex flex-col gap-0.5">
                <ModelLine model={modelRow(c)} />
                {c.served && !c.finding_id && <span className="text-[11px] text-tx-2 font-mono break-words">for {c.served}</span>}
              </span>
              <span className="text-[12px] whitespace-nowrap text-right"><CallCost c={c} /></span>
              <span className="text-[12px] whitespace-nowrap text-right"><CallLink c={c} /></span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

function Kpi({ label, value, note, accent }: { label: string; value: string; note?: string; accent?: boolean }) {
  return (
    <div className="card card-sq p-3 flex flex-col gap-1 min-w-0">
      <span className="text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3">{label}</span>
      <span className="text-[22px] font-semibold tracking-[-0.02em] whitespace-nowrap" style={accent ? { color: 'var(--accent-2)' } : undefined}>{value}</span>
      {note && <span className="text-xs text-tx-faint">{note}</span>}
    </div>
  )
}
