/* A wide hunt's run page (#7609): its parts and their state, cost against the limit, what is not
   covered, facts the lead passed, disagreements, the lead's changes beside the notes that led
   to them, and its answer. All of it is the server's one read (core/workflows/wide_hunt.py). */
import { useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { fmtCost } from '../../shared/cost'
import { spanText } from '../../shared/duration'
import { UtcTime } from '../../shared/UtcTime'
import { explanationColor, explanationWord, wordDisplay } from '../cases/caseFold'
import { Heading, Limit, NoData, PlaybookReport } from './WatchPanels'
import { IN_FLIGHT, type WfRunDetail, type WideHuntChange, type WideHuntPart, type WideHuntRead } from './runRead'
import { RunModal, Steer, StopRun, WIDE_HUNT_WF, type RunSeed } from './WorkflowsScreen'

const CARD = 'rounded-[12px] bg-[var(--bg1)] border border-[var(--ln0)]'
const ROW = `wh-row flex flex-col gap-1 min-w-0 px-3 py-2.5 ${CARD}`

const STATE_WORD: Record<string, string> = {
  not_started: 'Not started',
  done: 'Done',
  ended_by_lead: 'Ended by the lead',
  stopped_at_budget: 'Stopped at the wide hunt’s budget',
  stopped: 'Stopped by a person',
  failed: 'Failed',
  out_of_budget: 'Out of budget',
}
const STATE_TONE: Record<string, string> = {
  done: 'var(--good)', running: 'var(--ac)', ended_by_lead: 'var(--fair)', stopped_at_budget: 'var(--fair)',
  stopped: 'var(--fair)', out_of_budget: 'var(--fair)', failed: 'var(--poor)',
}
const stateWord = (state: string) => STATE_WORD[state] ?? wordDisplay(state)

const runHref = (id: string) => `/workflows?run=${encodeURIComponent(id)}`
const usd = (n: number) => fmtCost(n)
const pct = (n: number, of: number) => (of > 0 ? Math.max(0, Math.min(100, Math.round((100 * n) / of))) : 0)

function PartLink({ part, runId }: { part: string; runId?: string | null }) {
  if (!runId) return <span className="font-mono">{part}</span>
  return <Link className="font-mono text-[var(--ac)] underline-offset-2 hover:underline" to={runHref(runId)} title={`Open part ${part}’s hunt (${runId})`}>{part}</Link>
}

/** What a part covers: its zone, else its Entity Keys. */
function coverOf(p: { zone: string | null; entity_keys: string[] }): string {
  return p.zone ? `zone ${p.zone}` : p.entity_keys.length > 0 ? p.entity_keys.join(', ') : 'the whole scope'
}

function took(p: WideHuntPart): string | null {
  if (!p.started_at) return null
  const from = Date.parse(p.started_at)
  const to = p.ended_at ? Date.parse(p.ended_at) : Date.now()
  return Number.isFinite(from) && Number.isFinite(to) ? spanText((to - from) / 1000) : null
}

function PartRow({ p, stray = false }: { p: WideHuntPart; stray?: boolean }) {
  const verdicts = p.verdicts ?? []
  const time = took(p)
  // a row with no link has nothing to focus, so its prose wraps in full
  const clamp = p.run_id ? 'wh-clamp ' : ''
  return (
    <div className={ROW} role="listitem" aria-label={`Part ${p.part_id}`}>
      <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px]">
        <b className="text-[var(--tx0)]"><PartLink part={p.part_id} runId={p.run_id} /></b>
        <span className="chip shrink-0" style={{ color: STATE_TONE[p.state] ?? 'var(--tx2)' }}>{stateWord(p.state)}</span>
        <span className="text-[var(--tx2)] break-all">{coverOf(p)}</span>
        {stray && <span className="text-[var(--tx2)]">not in the latest split</span>}
        <span className="grow" />
        {p.run_id && (
          <span className="font-mono tabular-nums text-[var(--tx1)]">
            {usd(p.cost_usd ?? 0)}{p.max_cost_usd ? ` of ${usd(p.max_cost_usd)}` : ''}
          </span>
        )}
        {time && <span className="font-mono tabular-nums text-[var(--tx2)]" title={p.ended_at ? 'Time it ran' : 'Time running so far'}>{time}</span>}
      </span>
      <span className={`${clamp}text-[12.5px] leading-[1.45] text-[var(--tx1)] break-words`}>{p.hypothesis}</span>
      {p.why && p.state !== 'not_started' && <span className={`${clamp}text-[12px] leading-[1.45] text-[var(--tx2)] break-words`}>Why: {p.why}</span>}
      {verdicts.length > 0 && (
        <span className="flex flex-col gap-0.5 text-[11.5px]" aria-label="Verdicts">
          {verdicts.slice(0, 3).map((v) => {
            const word = explanationWord(v.status, 0, 0)
            return (
              <span key={v.hypothesis_id} className="wh-clamp min-w-0 break-words">
                <b style={{ color: explanationColor(word) }}>{word}</b> <span className="text-[var(--tx2)]">{v.statement}</span>
              </span>
            )
          })}
          {verdicts.length > 3 && <span className="text-[var(--tx2)]">+{verdicts.length - 3}</span>}
        </span>
      )}
    </div>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2 min-w-0" aria-label={title}>
      <Heading>{title}</Heading>
      {children}
    </section>
  )
}

function NotCovered({ w }: { w: WideHuntRead }) {
  if (w.not_covered.length === 0) return <NoData>Every part of the latest split was hunted, and it takes up the whole scope.</NoData>
  return (
    <div className="flex flex-col gap-1.5" role="list">
      {w.not_covered.map((n) => (
        <div key={n.kind === 'part' ? `part:${n.part_id}` : `${n.kind}:${n.name}`} className={ROW} role="listitem">
          <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px]">
            {n.kind === 'part'
              ? <><b><PartLink part={n.part_id} runId={n.run_id} /></b><span className="chip shrink-0" style={{ color: STATE_TONE[n.state] ?? 'var(--tx2)' }}>{stateWord(n.state)}</span><span className="text-[var(--tx2)] break-all">{coverOf(n)}</span></>
              : <><span className="chip shrink-0">{n.kind === 'entity_key' ? 'Entity Key' : wordDisplay(n.kind)}</span><span className={`text-[var(--tx0)] ${n.kind === 'hypothesis' ? 'break-words' : 'font-mono break-all'}`}>{n.name}</span></>}
          </span>
          <span className={`${n.kind === 'part' && n.run_id ? 'wh-clamp ' : ''}text-[12px] leading-[1.45] text-[var(--tx1)] break-words`}>{n.why}</span>
        </div>
      ))}
    </div>
  )
}

/** What an ended wide hunt left not covered, as a new wide hunt's seed (#7639): a part's own
 *  zone or keys with its hypothesis; a zone or key nobody took up with the scope's hypotheses;
 *  an untested hypothesis on the scope's zones and keys. Case, objective and limits carry over. */
function restartSeed(w: WideHuntRead, t: Record<string, unknown>): RunSeed {
  const lines = new Set<string>()
  const zones = new Set<string>()
  const subjects = new Map<string, Set<string>>()
  const on = (line: string, keys: string[]) => {
    lines.add(line)
    if (keys.length === 0) return
    const held = subjects.get(line) ?? new Set<string>()
    keys.forEach((k) => held.add(k))
    subjects.set(line, held)
  }
  for (const n of w.not_covered) {
    if (n.kind === 'part') {
      if (n.zone) zones.add(n.zone)
      on(n.hypothesis, n.zone ? [] : n.entity_keys)
    } else if (n.kind === 'zone') {
      zones.add(n.name)
      w.scope.hypotheses.forEach((h) => on(h, []))
    } else if (n.kind === 'entity_key') {
      w.scope.hypotheses.forEach((h) => on(h, [n.name]))
    } else {
      w.scope.zones.forEach((z) => zones.add(z))
      on(n.name, w.scope.entity_keys)
    }
  }
  const num = (v: unknown) => (typeof v === 'number' ? v : undefined)
  const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined)
  return {
    caseId: str(t.case_id),
    objective: str(t.context),
    hypothesis: [...lines].join('\n'),
    subjects: subjects.size ? Object.fromEntries([...subjects].map(([line, keys]) => [line, [...keys]])) : undefined,
    zones: [...zones],
    maxCost: num(t.max_cost_usd),
    maxWall: num(t.max_wall_minutes),
    maxParts: num(t.max_parts),
  }
}

function Restart({ w, d }: { w: WideHuntRead; d: WfRunDetail }) {
  const [seed, setSeed] = useState<RunSeed | null>(null)
  const navigate = useNavigate()
  const may = useAuth().can('post /api/workflows/{workflow_id}/execute')
  if (!may) return null
  return (
    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
      <button type="button" className="btn ghost" onClick={() => setSeed(restartSeed(w, d.trigger_context ?? {}))}>Start again on what is not covered</button>
      <span className="text-[12px] leading-[1.45] text-[var(--tx2)] break-words min-w-0">Opens a new wide hunt on these, with this one’s Case, objective and limits. You can change them before it starts.</span>
      {seed && (
        <RunModal
          wf={WIDE_HUNT_WF}
          seed={seed}
          onStarted={() => setSeed(null)}
          onWatch={(id) => { setSeed(null); navigate(runHref(id)) }}
          onClose={() => setSeed(null)}
        />
      )}
    </div>
  )
}

function Facts({ w }: { w: WideHuntRead }) {
  if (w.facts_passed.length === 0) return <NoData>The lead has passed no fact between parts.</NoData>
  return (
    <div className="flex flex-col gap-1.5" role="list">
      {w.facts_passed.map((f) => (
        <div key={`${f.source_part}|${f.record}|${f.text}`} className={ROW} role="listitem">
          <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[12px] text-[var(--tx2)]">
            From <PartLink part={f.source_part} runId={f.source_run} /> · record <span className="font-mono break-all">{f.record}</span>
            {f.entity_key && <> · <span className="font-mono break-all">{f.entity_key}</span></>}
            {' '}→ {f.to.map((t, i) => <span key={t.part_id}>{i > 0 && ', '}<PartLink part={t.part_id} runId={t.run_id} /></span>)}
          </span>
          <span className="text-[12.5px] leading-[1.45] text-[var(--tx1)] break-words">{f.text}</span>
        </div>
      ))}
    </div>
  )
}

function Disagreements({ w }: { w: WideHuntRead }) {
  if (w.disagreements.length === 0) return <NoData>No two parts settled one explanation differently on one entity.</NoData>
  return (
    <div className="flex flex-col gap-1.5" role="list">
      {w.disagreements.map((d) => (
        <div key={`${d.entity_key}|${d.hypothesis}`} className={ROW} role="listitem">
          <span className="font-mono text-[12px] text-[var(--tx0)] break-all">{d.entity_key}</span>
          <span className="wh-clamp text-[12px] leading-[1.45] text-[var(--tx2)] break-words">{d.hypothesis}</span>
          <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-[12px]">
            {d.sides.map((s) => {
              const word = explanationWord(s.status, 0, 0)
              return <span key={s.run_id}><PartLink part={s.part_id} runId={s.run_id} />: <b style={{ color: explanationColor(word) }}>{word}</b></span>
            })}
          </span>
        </div>
      ))}
    </div>
  )
}

function changeWords(c: WideHuntChange): string {
  if (c.tool === 'set_parts') return `Split the scope${c.parts?.length ? ` into ${c.parts.join(', ')}` : ''}`
  if (c.tool === 'start_part') return `Started ${c.part_id ?? 'a part'}`
  const how = c.steer === 'abort' ? 'Ended' : c.steer === 'extend' ? 'Extended' : c.steer === 'lead' ? 'Passed a lead to' : 'Steered'
  return `${how} ${c.part_id ?? 'a part'}`
}

function Change({ c }: { c: WideHuntChange }) {
  return (
    <div className="flex flex-col gap-0.5 min-w-0 text-[12px]" role="listitem">
      <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
        <UtcTime className="font-mono tabular-nums text-[var(--tx2)]" at={c.at} fallback="" />
        <b className="text-[var(--tx0)] font-semibold">{changeWords(c)}</b>
        {!c.ok && <span className="chip shrink-0" style={{ color: 'var(--poor)' }}>refused</span>}
      </span>
      {c.reason && <span className="leading-[1.45] text-[var(--tx1)] break-words">{c.reason}</span>}
      {c.refused && <span className="leading-[1.45] text-[var(--tx2)] break-words">Refused: {c.refused}</span>}
    </div>
  )
}

function Changes({ w }: { w: WideHuntRead }) {
  if (!w.ledger_read) return <NoData>The lead’s record could not be read just now.</NoData>
  if (w.changes.length === 0 && w.directions.length === 0) return <NoData>The lead has not split the scope yet.</NoData>
  return (
    <div className="flex flex-col gap-1.5">
      {w.changes.length > 0 && <div className={`${ROW} gap-2`} role="list">{w.changes.map((c, i) => <Change key={i} c={c} />)}</div>}
      {w.directions.map((d, i) => (
        <div key={i} className={`${ROW} gap-2`} style={{ borderColor: 'var(--vio)' }} aria-label="A person’s direction and what the lead changed after it">
          <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[12px]">
            <UtcTime className="font-mono tabular-nums text-[var(--tx2)]" at={d.at} fallback="" />
            <b style={{ color: 'var(--vio)' }}>{d.actor}</b>
            <span className="text-[var(--tx2)]">{d.kind}</span>
          </span>
          <span className="text-[12.5px] leading-[1.45] text-[var(--tx0)] break-words">{d.text || '(no text)'}</span>
          <div className="flex flex-col gap-2 pl-3 border-l-2 border-[var(--ln1)]" role="list">
            {d.followed_by.length === 0
              ? <span className="text-[12px] text-[var(--tx2)]">No change by the lead since.</span>
              : d.followed_by.map((c, j) => <Change key={j} c={c} />)}
          </div>
        </div>
      ))}
    </div>
  )
}

function Limits({ w, live }: { w: WideHuntRead; live: boolean }) {
  const { cost, limits } = w
  const share = pct(cost.spent_usd, cost.limit_usd)
  return (
    <>
      <Limit
        label="Cost"
        value={<span className="font-mono tabular-nums">{usd(cost.spent_usd)} of {usd(cost.limit_usd)}</span>}
        pct={share}
        note={`Lead ${usd(cost.lead_spent_usd)} · parts ${usd(cost.parts_spent_usd)} · ${usd(Math.max(0, cost.remainder_usd))} left once running parts’ ceilings are held. ${cost.note}`}
      />
      <Limit
        label="Parts at once"
        value={<span className="font-mono tabular-nums">{limits.running} of {limits.parts_at_once.limit}</span>}
        note={`Held by ${limits.parts_at_once.held_by}.`}
      />
      <Limit
        label="Time"
        value={<span className="font-mono tabular-nums">{live ? `${limits.minutes_left} of ${limits.minutes} min left` : `${limits.minutes} min limit`}</span>}
      />
    </>
  )
}

/** The wide hunt's page body: `d.wide_hunt` is joined by the server on every read of the run. */
export function WideHuntRun({ d, onSteered }: { d: WfRunDetail; onSteered: () => void }) {
  const live = IN_FLIGHT.includes(d.status)
  const w = d.wide_hunt
  const controls = live && (
    <div className={`flex flex-col gap-2 px-3.5 py-2.5 ${CARD}`}>
      <div className="flex flex-wrap items-center gap-2.5">
        <StopRun runId={d.run_id} canStop={d.can_stop} onStopped={onSteered} what="wide hunt and its running parts" />
        <span className="text-[12px] text-[var(--tx2)]">Stop also stops every part still running. To write to one hunt, open its part.</span>
      </div>
      <Steer runId={d.run_id} hunt={false} onSteered={onSteered} />
    </div>
  )
  if (!w) {
    return (
      <>
        {controls}
        <NoData>{d.wide_hunt === null ? 'This wide hunt’s parts could not be read just now.' : 'Starting…'}</NoData>
      </>
    )
  }
  return (
    <>
      {controls}
      <div className="wh-grid">
        <div className="flex flex-col gap-3.5 min-w-0">
          <Section title={`Parts · ${w.parts.length}`}>
            {w.parts.length === 0 && w.runs_not_in_split.length === 0
              ? <NoData>No parts yet: the lead has not split the scope.</NoData>
              : (
                <div className="flex flex-col gap-1.5" role="list">
                  {w.parts.map((p) => <PartRow key={p.part_id} p={p} />)}
                  {w.runs_not_in_split.map((p) => <PartRow key={p.run_id ?? p.part_id} p={p} stray />)}
                </div>
              )}
          </Section>
          <Section title={`Not covered · ${w.not_covered.length}`}>
            <NotCovered w={w} />
            {!live && w.not_covered.length > 0 && <Restart w={w} d={d} />}
          </Section>
          <Section title="Facts passed"><Facts w={w} /></Section>
          <Section title="Disagreements"><Disagreements w={w} /></Section>
          <PlaybookReport d={d} />
        </div>
        <div className="flex flex-col gap-2.5 min-w-0">
          <Heading>Limits used</Heading>
          <Limits w={w} live={live} />
          <Section title="What the lead changed (times UTC)"><Changes w={w} /></Section>
        </div>
      </div>
    </>
  )
}
