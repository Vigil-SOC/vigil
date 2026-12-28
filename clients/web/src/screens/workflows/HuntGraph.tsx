/* A hunt drawn as lanes (rows) and turns (columns), from the same `d.hunt` the list reads. Hand-built SVG in
   the style of screens/sitemap/SiteMapDrawing.tsx (1 unit = 1 CSS px): lane and column place every mark, no
   layout engine, no pan or zoom. Stretches of turns fold with the step bar's own rule (foldSteps). */
import { Fragment, useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { workflowApi, type RunEntity } from '../../services/api'
import { useWidth } from '../../shared/charts'
import { extractApiError } from '../../shared/formKit'
import { endingText, runEnding } from '../../shared/runEnding'
import { utcWhen } from '../../shared/utc'
import { explanationColor, explanationWord, wordDisplay } from '../cases/caseFold'
import { HypothesisWord } from './huntParts'
import {
  moveWord, recordOf,
  type HuntCheckpoint, type HuntDirective, type HuntEvidence, type HuntMove, type HuntQuestion, type HuntRecall, type HuntReview, type HuntStanding, type HuntView, type WfRunDetail,
} from './runRead'
import { FOLD_PX, STEP_PX, foldSteps } from './WatchRun'

export const GRAPH_CEILING = 1000
const NULL_CHECK = 'null_check'

type Lane = 'start' | 'move' | 'evidence' | 'gap' | 'review' | 'lead' | 'person'
type Rec =
  | { kind: 'scope'; scope: Record<string, unknown> }
  | { kind: 'recall'; recall: HuntRecall }
  | { kind: 'move'; move: HuntMove; step: number }
  | { kind: 'evidence' | 'gap'; row: HuntEvidence }
  | { kind: 'review'; review: HuntReview }
  | { kind: 'lead'; lead: HuntQuestion }
  | { kind: 'directive'; directive: HuntDirective; next: number | null }
  | { kind: 'checkpoint'; checkpoint: HuntCheckpoint; answer: HuntDirective | null; next: number | null }
/** `col` 0 is the start; step i sits in column i + 1. */
type Mark = Rec & { key: string; lane: Lane; col: number; name: string }
type Pick = { kind: 'mark'; key: string } | { kind: 'hypothesis'; id: string } | { kind: 'cell'; keys: string[]; title: string }

const LANES: { id: Lane; label: string; slots: number }[] = [
  { id: 'start', label: 'Start', slots: 2 },
  { id: 'move', label: 'Turns', slots: 1 },
  { id: 'evidence', label: 'Evidence', slots: 4 },
  { id: 'gap', label: 'Blind spots', slots: 2 },
  { id: 'review', label: 'Reviewer', slots: 2 },
  { id: 'lead', label: 'Open leads', slots: 2 },
  { id: 'person', label: 'People', slots: 2 },
]
const KIND_WORD: Record<Rec['kind'], string> = {
  scope: 'Scope', recall: 'Recalled from earlier hunts', move: 'Turn', evidence: 'Evidence', gap: 'Blind spot',
  review: 'Reviewer verdict', lead: 'Open lead', directive: 'Direction from a person', checkpoint: 'Checkpoint',
}

const isPolicy = (c: HuntCheckpoint) => !!c.resolution && !c.resolution.directive_id
const short = (s: string, n = 90) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
const fit = (text: string, px: number, size = 12) => short(text, Math.max(3, Math.floor(px / (size * 0.56))))
const onKey = (fn: () => void) => (e: KeyboardEvent) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn() }
}
/** Evidence colour follows how it bears: weakening anything reads first, since that is what rules a line out. */
const evidenceTone = (row: HuntEvidence) =>
  row.bears_on?.some((b) => b.relation === 'weakens') ? 'var(--fair)' : row.bears_on?.some((b) => b.relation === 'supports') ? 'var(--good)' : 'var(--tx2)'
const RELATION: Record<string, { stroke: string; dash?: string; word: string }> = {
  supports: { stroke: 'var(--good)', word: 'supports' },
  weakens: { stroke: 'var(--fair)', dash: '5 3', word: 'goes against' },
  neither: { stroke: 'var(--tx3)', dash: '1 3', word: 'neither' },
}
const relationOf = (r: string) => RELATION[r] ?? RELATION.neither

/** The record split into what each lane draws. Gaps are `is_gap` rows plus declared gaps, deduped; critic
 *  verdicts are drawn once, as reviews, so their null-check evidence rows are left out. */
function partsOf(hunt: HuntView) {
  const ledger = [...(hunt.evidence ?? [])].reverse().filter((e) => e.provenance !== NULL_CHECK)
  const declared = (hunt.declared_gaps ?? []).filter((e) => e.provenance !== NULL_CHECK)
  const seen = new Set(declared.map((g) => g.evidence_id))
  // ledger order, so a gap declared later never pushes one already drawn down a slot
  const inLedger = new Set(ledger.map((e) => e.evidence_id))
  const gaps = [...ledger.filter((e) => e.is_gap || seen.has(e.evidence_id)), ...declared.filter((g) => !inLedger.has(g.evidence_id))]
  const evidence = ledger.filter((e) => !e.is_gap && !seen.has(e.evidence_id))
  // a checkpoint answered by a person carries that answer; its directive is not drawn twice
  const answers = new Set((hunt.checkpoints ?? []).map((c) => c.resolution?.directive_id).filter(Boolean))
  const directives = (hunt.directives ?? []).filter((x) => !answers.has(x.directive_id))
  return { evidence, gaps, directives, reviews: hunt.reviews ?? [], leads: hunt.open_questions ?? [], checkpoints: hunt.checkpoints ?? [] }
}

/** Why the graph will not draw this run, or null when it will. It draws a whole run or nothing. */
export function graphRefusal(hunt: HuntView): string | null {
  const moves = hunt.moves?.length ?? 0
  const rows = hunt.evidence?.length ?? 0
  if (moves < hunt.iteration) return `The graph draws a whole run, and this read holds ${moves} of its ${hunt.iteration} turns. Showing the list.`
  if (rows < hunt.evidence_count) return `The graph draws a whole run, and this read holds ${rows} of its ${hunt.evidence_count} evidence rows. Showing the list.`
  const p = partsOf(hunt)
  const n = 1 + (hunt.recall ? 1 : 0) + hunt.hypotheses.length + moves + p.evidence.length + p.gaps.length + p.reviews.length + p.leads.length + p.directives.length + p.checkpoints.length
  if (n > GRAPH_CEILING) return `This run has ${n.toLocaleString()} marks, more than the ${GRAPH_CEILING.toLocaleString()} the graph draws. Showing the list.`
  return null
}

function marksOf(hunt: HuntView, moves: HuntMove[], ending: string | null): Mark[] {
  const p = partsOf(hunt)
  const statement = new Map(hunt.hypotheses.map((h) => [h.hypothesis_id, h.statement]))
  const about = (id?: string | null) => (id && statement.get(id) ? ` · on “${short(statement.get(id)!, 60)}”` : '')
  // an iteration sits in the column of its turn; one with no turn of its own, in the turn before it
  const colOfIteration = (it: number) => {
    let col = 0
    moves.forEach((m, i) => { if (m.iteration <= it) col = i + 1 })
    return it <= 0 ? 0 : col
  }
  const at = (iso?: string | null) => (iso ? Date.parse(iso) : NaN)
  const colOfTime = (iso?: string | null) => {
    let col = 0
    moves.forEach((m, i) => { if (at(m.created_at) <= at(iso)) col = i + 1 })
    return col
  }
  const nextAfter = (iso?: string | null) => {
    const i = moves.findIndex((m) => at(m.created_at) > at(iso))
    return i < 0 ? null : i
  }
  const marks: Mark[] = [{ kind: 'scope', scope: hunt.scope ?? {}, key: 'scope', lane: 'start', col: 0, name: 'Scope · the start of the hunt' }]
  if (hunt.recall) marks.push({ kind: 'recall', recall: hunt.recall, key: 'recall', lane: 'start', col: 0, name: `Recalled from earlier hunts · ${hunt.recall.keys.length} keys` })
  moves.forEach((m, i) => {
    const end = i === moves.length - 1 && ending ? ` · the run ${ending}` : ''
    marks.push({ kind: 'move', move: m, step: i, key: `move:${m.decision_id}`, lane: 'move', col: i + 1, name: `Turn ${m.iteration} · ${moveWord(m.action)}${about(m.target_hypothesis_id)}${end}` })
  })
  for (const row of p.evidence) marks.push({ kind: 'evidence', row, key: `ev:${row.evidence_id}`, lane: 'evidence', col: colOfIteration(row.iteration), name: `Evidence · turn ${row.iteration} · ${short(row.summary)}` })
  for (const row of p.gaps) marks.push({ kind: 'gap', row, key: `gap:${row.evidence_id}`, lane: 'gap', col: colOfIteration(row.iteration), name: `Blind spot · turn ${row.iteration} · ${short(row.summary)}` })
  p.reviews.forEach((review, i) => marks.push({ kind: 'review', review, key: `review:${i}`, lane: 'review', col: colOfIteration(review.iteration), name: `Reviewer verdict · turn ${review.iteration} · ${review.survives ? 'survives' : 'does not survive'}${about(review.hypothesis_id)}` }))
  for (const lead of p.leads) marks.push({ kind: 'lead', lead, key: `lead:${lead.question_id}`, lane: 'lead', col: colOfIteration(lead.spawned_iteration ?? 0), name: `Open lead · turn ${lead.spawned_iteration ?? 0} · ${short(lead.question)}` })
  for (const c of p.checkpoints) {
    const answer = (hunt.directives ?? []).find((x) => x.directive_id === c.resolution?.directive_id) ?? null
    const said = !c.resolution ? 'not answered yet' : isPolicy(c) ? `answered by policy: ${c.resolution.answer}` : `answered by ${c.resolution.actor}: ${c.resolution.answer}`
    marks.push({ kind: 'checkpoint', checkpoint: c, answer, next: c.resolution?.resolved_at ? nextAfter(c.resolution.resolved_at) : null, key: `cp:${c.checkpoint_id}`, lane: 'person', col: colOfIteration(c.raised_iteration ?? 0), name: `Checkpoint · turn ${c.raised_iteration ?? 0} · ${short(c.question, 60)} · ${said}` })
  }
  for (const directive of p.directives) marks.push({ kind: 'directive', directive, next: nextAfter(directive.created_at), key: `dir:${directive.directive_id}`, lane: 'person', col: colOfTime(directive.created_at), name: `Direction from ${directive.actor} · ${directive.kind} · ${short(directive.text)}` })
  return marks
}

/** Every Entity Key the run holds, as the entities route collects them. */
const runKeysOf = (hunt: HuntView) => [...new Set([
  ...[...(hunt.evidence ?? []), ...(hunt.declared_gaps ?? [])].flatMap((e) => e.entity_keys ?? []),
  ...hunt.hypotheses.flatMap((h) => h.subjects ?? []),
  ...[...(hunt.open_questions ?? []), ...(hunt.directives ?? [])].map((x) => x.entity_key ?? ''),
].filter(Boolean))]
/** The keys one mark names. */
function keysOf(m: Mark): string[] {
  if (m.kind === 'evidence' || m.kind === 'gap') return m.row.entity_keys ?? []
  if (m.kind === 'lead') return m.lead.entity_key ? [m.lead.entity_key] : []
  if (m.kind === 'directive') return m.directive.entity_key ? [m.directive.entity_key] : []
  if (m.kind === 'checkpoint') return m.answer?.entity_key ? [m.answer.entity_key] : []
  return []
}
type Entities = { byKey: Map<string, RunEntity>; error: string | null }
const entityLabel = (key: string, e?: RunEntity) => e?.subject || e?.display_name || key

/** Which hypotheses a mark's lines run to, and how. */
function linksOf(m: Mark): { id: string; stroke: string; dash?: string }[] {
  if (m.kind === 'move') return m.move.target_hypothesis_id ? [{ id: m.move.target_hypothesis_id, stroke: 'var(--ac)' }] : []
  if (m.kind === 'evidence') return (m.row.bears_on ?? []).map((b) => ({ id: b.hypothesis_id, ...relationOf(b.relation) }))
  if (m.kind === 'gap') return (m.row.bears_on ?? []).map((b) => ({ id: b.hypothesis_id, stroke: 'var(--tx3)', dash: '2 3' }))
  if (m.kind === 'review') return [{ id: m.review.hypothesis_id, stroke: m.review.survives ? 'var(--good)' : 'var(--fair)', dash: '6 2 1 2' }]
  if (m.kind === 'lead') return m.lead.hypothesis_id ? [{ id: m.lead.hypothesis_id, stroke: 'var(--ac)', dash: '1 3' }] : []
  return []
}

/** One mark's shape at (x, y). Kinds differ by shape as well as colour, so none rests on colour alone. */
function Shape({ m, x, y }: { m: Mark; x: number; y: number }) {
  switch (m.kind) {
    case 'scope': return <rect x={x - 5} y={y - 5} width={10} height={10} rx={2} fill="var(--tx1)" />
    case 'recall': return <rect x={x - 5} y={y - 5} width={10} height={10} rx={2} fill="var(--bg1)" stroke="var(--tx1)" strokeWidth={1.5} />
    case 'move': return <path d={`M${x},${y - 6}L${x + 6},${y}L${x},${y + 6}L${x - 6},${y}Z`} fill="var(--ac)" />
    case 'evidence': return <circle cx={x} cy={y} r={5} fill={evidenceTone(m.row)} />
    case 'gap': return <g><circle cx={x} cy={y} r={5} fill="var(--bg1)" stroke="var(--tx2)" strokeWidth={1.5} strokeDasharray="2 2" /><path d={`M${x - 3.5},${y + 3.5}L${x + 3.5},${y - 3.5}`} stroke="var(--tx2)" strokeWidth={1.5} /></g>
    case 'review': return <path d={`M${x},${y - 6}L${x + 6},${y + 5}L${x - 6},${y + 5}Z`} fill={m.review.survives ? 'var(--good)' : 'var(--fair)'} />
    case 'lead': return <circle cx={x} cy={y} r={4.5} fill="var(--bg1)" stroke="var(--ac)" strokeWidth={1.75} />
    case 'directive': return <rect x={x - 5} y={y - 5} width={10} height={10} rx={2} fill="var(--vio)" />
    case 'checkpoint': {
      const tone = !m.checkpoint.resolution ? 'var(--poor)' : isPolicy(m.checkpoint) ? 'var(--tx2)' : 'var(--vio)'
      return <g><rect x={x - 5} y={y - 5} width={10} height={10} rx={2} fill="var(--bg1)" stroke={tone} strokeWidth={1.75} />{m.checkpoint.resolution && !isPolicy(m.checkpoint) && <circle cx={x} cy={y} r={2} fill={tone} />}</g>
    }
  }
}

// geometry, in CSS px
const AXIS = 22
const PAD = 7
const SLOT = 16
const TRACK = 34
const START_W = 34
const MIN_COL = 22
const MAX_COL = 64
const LANE_DX: Record<Lane, number> = { start: 0, move: 0, evidence: 2, gap: -3, review: 4, lead: -5, person: 0 }

export function HuntGraph({ d, hunt, steps, cursor, live, onJump }: { d: WfRunDetail; hunt: HuntView; steps: number; cursor: number; live: boolean; onJump: (i: number) => void }) {
  const [wrapRef, measured] = useWidth()
  const [pick, setPick] = useState<Pick | null>(null)
  const [hover, setHover] = useState<string | null>(null)
  const [focus, setFocus] = useState<string | null>(null)
  const moves = [...(hunt.moves ?? [])].reverse()
  const ended = live ? null : runEnding(d.status, recordOf(d), d)
  const ending = ended ? endingText(ended) : null
  const marks = marksOf(hunt, moves, ending)
  const byKey = new Map(marks.map((m) => [m.key, m]))
  const hyps = hunt.hypotheses

  // names: asked once when the view opens, and again only when the run's key set grows (never on the poll)
  const [entities, setEntities] = useState<Entities | null>(null)
  const [entity, setEntity] = useState<string | null>(null)
  const asked = useRef<Set<string>>(new Set())
  const keySig = runKeysOf(hunt).sort().join('\n')
  const latest = useRef(0)
  // an unmount (StrictMode's too) drops the read in flight and forgets what was asked, so a remount asks again
  useEffect(() => () => { latest.current = -1; asked.current = new Set() }, [])
  useEffect(() => {
    const keys = keySig ? keySig.split('\n') : []
    if (!keys.length || keys.every((k) => asked.current.has(k))) return
    asked.current = new Set(keys)
    const n = ++latest.current // only the newest read lands
    workflowApi.getRunEntities(d.run_id)
      .then((res) => { if (latest.current === n) setEntities({ byKey: new Map(res.data.entities.map((e) => [e.entity_key, e])), error: null }) })
      .catch((e) => { if (latest.current === n) { asked.current = new Set(); setEntities((cur) => ({ byKey: cur?.byKey ?? new Map(), error: extractApiError(e, 'Entity names could not be read.') })) } })
  }, [d.run_id, keySig])
  // a picked chip lights every mark naming that key or a key a link in force joins to it
  const lit = entity ? new Set([entity, ...(entities?.byKey.get(entity)?.links ?? []).map((l) => l.entity_key)]) : null
  const names = (keys: string[]) => !!lit && keys.some((k) => lit.has(k))

  // columns: a live run sizes them for its turn limit, so marks already drawn keep their place as turns arrive
  const W = Math.max(measured, 1)
  const gutter = Math.round(Math.min(280, Math.max(150, W * 0.22)))
  const avail = W - gutter - START_W - 8
  const planned = live ? Math.max(steps, hunt.budgets?.max_iterations ?? steps) : steps
  let colPx = Math.min(MAX_COL, Math.max(MIN_COL, avail / Math.max(1, planned)))
  // the step bar's fold, in its own units: a step there is STEP_PX, here colPx
  const items = foldSteps(steps, cursor, (avail * STEP_PX) / colPx)
  let foldW = (FOLD_PX * colPx) / STEP_PX
  // the fold keeps at least nine steps in view; in a narrow card those shrink rather than run past its edge
  const drawn = items.reduce((sum, item) => sum + (item.kind === 'step' ? colPx : foldW), 0)
  if (drawn > avail && drawn > 0) { colPx *= avail / drawn; foldW *= avail / drawn }
  const colX: (number | null)[] = [gutter + START_W / 2, ...Array<number | null>(steps).fill(null)]
  const folds: { from: number; to: number; x: number }[] = []
  let x0 = gutter + START_W
  for (const item of items) {
    if (item.kind === 'step') { colX[item.i + 1] = x0 + colPx / 2; x0 += colPx } else { folds.push({ from: item.from, to: item.to, x: x0 + foldW / 2 }); x0 += foldW }
  }
  const foldOf = (col: number) => folds.find((f) => col - 1 >= f.from && col - 1 <= f.to)

  // lanes top to bottom; explanations sit under the start as one track each
  const laneTop = new Map<Lane | 'hyp', number>()
  let y = AXIS
  const laneH = (l: (typeof LANES)[number]) => 2 * PAD + l.slots * SLOT + (l.id === 'move' ? SLOT : 0)
  laneTop.set('start', y); y += laneH(LANES[0])
  laneTop.set('hyp', y); y += 2 * PAD + Math.max(1, hyps.length) * TRACK
  for (const l of LANES.slice(1)) { laneTop.set(l.id, y); y += laneH(l) }
  const H = y + 4
  const trackY = new Map(hyps.map((h, i) => [h.hypothesis_id, laneTop.get('hyp')! + PAD + TRACK * (i + 0.5) + 6]))

  // each cell's marks in record order; one past the lane's slots folds the rest into "+N"
  const cells = new Map<string, Mark[]>()
  for (const m of marks) {
    if (m.col > 0 && colX[m.col] === null) continue
    const k = `${m.lane}:${m.col}`
    cells.set(k, [...(cells.get(k) ?? []), m])
  }
  const placed = new Map<string, { x: number; y: number; slot: number }>()
  const overflow: { x: number; y: number; keys: string[]; lane: Lane; col: number }[] = []
  for (const l of LANES) {
    for (let col = 0; col < colX.length; col++) {
      const list = cells.get(`${l.id}:${col}`)
      const x = colX[col]
      if (!list || x === null) continue
      const shown = list.length > l.slots ? l.slots - 1 : list.length
      const slotY = (j: number) => laneTop.get(l.id)! + PAD + SLOT * (j + 0.5)
      list.slice(0, shown).forEach((m, j) => placed.set(m.key, { x, y: slotY(j), slot: j }))
      if (shown < list.length) overflow.push({ x, y: slotY(shown), keys: list.slice(shown).map((m) => m.key), lane: l.id, col })
    }
  }
  const moveY = laneTop.get('move')! + PAD + SLOT / 2
  const moveAt = (step: number) => {
    const x = colX[step + 1]
    if (x !== null) return { x, y: moveY }
    const f = foldOf(step + 1)
    return f ? { x: f.x, y: moveY } : null
  }

  const hot = hover ?? focus ?? (pick?.kind === 'mark' ? pick.key : null)
  // a hovered or focused explanation card lights its lines, as a picked one does
  const hotHyp = hot?.startsWith('hyp:') ? hot.slice(4) : pick?.kind === 'hypothesis' ? pick.id : null
  const rowsOn = (id: string) => marks.filter((m) => (m.kind === 'evidence' || m.kind === 'gap') && m.row.bears_on?.some((b) => b.hypothesis_id === id))
  const open = (p: Pick) => { setEntity(null); setPick((cur) => (JSON.stringify(cur) === JSON.stringify(p) ? null : p)) }
  const choose = (m: Mark) => {
    if (m.kind === 'move') { setPick(null); setEntity(null); onJump(m.step) } else open({ kind: 'mark', key: m.key })
  }
  const dim = (on: boolean, m?: Mark) => (hot || hotHyp ? (on ? 1 : 0.12) : lit ? (m && names(keysOf(m)) ? 1 : 0.12) : 0.55)

  // the turn labels along the top: as many as fit
  const every = Math.max(1, Math.ceil(26 / colPx))
  const ready = measured > 0

  return (
    <div className="flex flex-col gap-3 min-w-0 rounded-[14px] bg-[var(--bg1)] border border-[var(--ln0)] px-4 py-3.5">
      <div ref={wrapRef} className="relative min-w-0 w-full" style={{ height: ready ? H : 200 }}>
        {ready && (
          <svg width={W} height={H} role="group" aria-label={`Graph of the hunt: ${marks.length} marks over ${steps} turns. The list holds the same record.`} className="block absolute top-0 left-0" style={{ fontFamily: 'var(--font-ui)' }}>
            {/* lane bands and labels */}
            {LANES.map((l) => (
              <Fragment key={l.id}>
                <line x1={0} x2={W} y1={laneTop.get(l.id)!} y2={laneTop.get(l.id)!} stroke="var(--ln0)" />
                <text x={0} y={laneTop.get(l.id)! + PAD + 11} fontSize={12} fontWeight={650} fill="var(--tx2)">{l.label}</text>
              </Fragment>
            ))}
            <line x1={0} x2={W} y1={laneTop.get('hyp')!} y2={laneTop.get('hyp')!} stroke="var(--ln0)" />
            {hyps.length === 0 && <text x={0} y={laneTop.get('hyp')! + PAD + 11} fontSize={12} fill="var(--tx2)">No explanations yet</text>}
            {/* turn axis */}
            <text x={0} y={14} fontSize={11} fill="var(--tx2)">Turn</text>
            {moves.map((m, i) => colX[i + 1] !== null && (i % every === 0 || i === moves.length - 1) && (
              <text key={m.decision_id} x={colX[i + 1]!} y={14} fontSize={11} textAnchor="middle" fill={i === cursor ? 'var(--tx0)' : 'var(--tx2)'} fontFamily="var(--font-mono)">{m.iteration}</text>
            ))}
            {/* explanation tracks */}
            {hyps.map((h) => {
              const ty = trackY.get(h.hypothesis_id)!
              const on = hotHyp === h.hypothesis_id
              return <line key={h.hypothesis_id} x1={gutter} x2={W - 4} y1={ty} y2={ty} stroke={on ? 'var(--tx1)' : 'var(--ln2)'} strokeWidth={on ? 1.5 : 1} />
            })}
            {/* lines under the marks */}
            {marks.map((m) => {
              const at = placed.get(m.key)
              if (!at) return null
              const lane = LANES.find((l) => l.id === m.lane)!
              const dx = LANE_DX[m.lane] + (at.slot - (lane.slots - 1) / 2) * 2
              const lines: ReactNode[] = []
              for (const link of linksOf(m)) {
                const ty = trackY.get(link.id)
                if (ty === undefined) continue
                const on = hot === m.key || hotHyp === link.id
                lines.push(
                  <g key={`${m.key}>${link.id}`} opacity={dim(on, m)} className="motion-safe:transition-opacity">
                    <path d={`M${at.x + dx},${at.y}L${at.x + dx},${ty}`} stroke={link.stroke} strokeDasharray={link.dash} strokeWidth={on ? 2 : 1.25} fill="none" />
                    <circle cx={at.x + dx} cy={ty} r={2.5} fill={link.stroke} />
                  </g>,
                )
              }
              const next = m.kind === 'directive' || m.kind === 'checkpoint' ? m.next : null
              const to = next === null ? null : moveAt(next)
              if (to) {
                const on = hot === m.key
                const mid = (at.y + to.y) / 2
                lines.push(<path key={`${m.key}>next`} opacity={dim(on, m)} className="motion-safe:transition-opacity" d={`M${at.x},${at.y}C${at.x},${mid} ${to.x},${mid} ${to.x},${to.y + 7}`} stroke="var(--vio)" strokeDasharray="3 3" strokeWidth={on ? 2 : 1.25} fill="none" />)
              }
              return <Fragment key={m.key}>{lines}</Fragment>
            })}
            {/* explanation cards in the gutter: status, counts, the claim */}
            {hyps.map((h) => {
              const ty = trackY.get(h.hypothesis_id)!
              const word = explanationWord(h.status, h.supports ?? 0, h.weakens ?? 0, h.unhunted)
              const rows = rowsOn(h.hypothesis_id).length
              const tally = `↑${h.supports ?? 0} ↓${h.weakens ?? 0}`
              const withRows = `${tally} · ${rows} row${rows === 1 ? '' : 's'}`
              // the rows count goes first when the card is too narrow for it (about 6.6px a character at 11px)
              const counts = rows > 0 && (wordDisplay(word).length + 2 + withRows.length) * 6.6 <= gutter - 24 ? withRows : tally
              const name = `Explanation · ${wordDisplay(word)} · ${h.supports ?? 0} supporting, ${h.weakens ?? 0} against · ${short(h.statement)}`
              const key = `hyp:${h.hypothesis_id}`
              return (
                <g key={key} role="button" tabIndex={0} aria-label={name} aria-pressed={pick?.kind === 'hypothesis' && pick.id === h.hypothesis_id} className="cursor-pointer outline-none"
                  onClick={() => open({ kind: 'hypothesis', id: h.hypothesis_id })} onKeyDown={onKey(() => open({ kind: 'hypothesis', id: h.hypothesis_id }))}
                  onFocus={() => setFocus(key)} onBlur={() => setFocus(null)} onMouseEnter={() => setHover(key)} onMouseLeave={() => setHover(null)}>
                  <rect x={0} y={ty - TRACK + 4} width={gutter - 8} height={TRACK - 2} rx={8} fill={hotHyp === h.hypothesis_id || hover === key ? 'var(--bg3)' : 'var(--bg2)'} stroke={focus === key ? 'var(--ac)' : names(h.subjects ?? []) ? 'var(--ac)' : 'var(--ln0)'} strokeWidth={focus === key ? 2 : 1} strokeDasharray={focus !== key && names(h.subjects ?? []) ? '3 2' : undefined} />
                  <text x={8} y={ty - TRACK + 17} fontSize={11} fontWeight={700} fill={explanationColor(word)}>
                    {fit(wordDisplay(word), 90, 11)}<tspan fontWeight={400} fill="var(--tx2)" fontFamily="var(--font-mono)">{`  ${counts}`}</tspan>
                  </text>
                  <text x={8} y={ty - TRACK + 31} fontSize={12} fill="var(--tx1)">{fit(h.statement, gutter - 24)}</text>
                </g>
              )
            })}
            {/* folded stretches of turns: one count in the turns lane, the lanes' own counts under it */}
            {folds.map((f) => {
              const inside = marks.filter((m) => m.col - 1 >= f.from && m.col - 1 <= f.to)
              const count = (lane: Lane) => inside.filter((m) => m.lane === lane).length
              const middle = Math.floor((f.from + f.to) / 2)
              const label = `Turns ${moves[f.from]?.iteration} to ${moves[f.to]?.iteration}, ${f.to - f.from + 1} folded${LANES.slice(2).map((l) => (count(l.id) ? `, ${count(l.id)} ${l.label.toLowerCase()}` : '')).join('')}. Open at turn ${moves[middle]?.iteration}`
              const key = `fold:${f.from}`
              const w = Math.min(foldW - 8, 60)
              return (
                <g key={key}>
                  <g role="button" tabIndex={0} aria-label={label} className="cursor-pointer outline-none" onClick={() => onJump(middle)} onKeyDown={onKey(() => onJump(middle))} onFocus={() => setFocus(key)} onBlur={() => setFocus(null)}>
                    <rect x={f.x - w / 2} y={moveY - 10} width={w} height={20} rx={10} fill="var(--bg2)" stroke={focus === key ? 'var(--ac)' : 'var(--ln1)'} strokeWidth={focus === key ? 2 : 1} />
                    <text x={f.x} y={moveY + 4} fontSize={11} textAnchor="middle" fill="var(--tx1)" fontFamily="var(--font-mono)">{`··· ${f.to - f.from + 1}`}</text>
                  </g>
                  {LANES.slice(2).map((l) => count(l.id) > 0 && (
                    <text key={l.id} aria-hidden x={f.x} y={laneTop.get(l.id)! + PAD + 12} fontSize={11} textAnchor="middle" fill="var(--tx2)" fontFamily="var(--font-mono)">{`×${count(l.id)}`}</text>
                  ))}
                </g>
              )
            })}
            {/* the marks */}
            {marks.map((m) => {
              const at = placed.get(m.key)
              if (!at) return null
              const current = m.kind === 'move' && m.step === cursor
              const ring = focus === m.key || current || (pick?.kind === 'mark' && pick.key === m.key)
              const named = names(keysOf(m))
              return (
                <g key={m.key} role="button" tabIndex={0} aria-label={named ? `${m.name} · names the picked entity` : m.name} opacity={lit && !named && !ring ? 0.35 : 1} aria-current={current ? 'step' : undefined} className="cursor-pointer outline-none"
                  onClick={() => choose(m)} onKeyDown={onKey(() => choose(m))}
                  onFocus={() => setFocus(m.key)} onBlur={() => setFocus(null)} onMouseEnter={() => setHover(m.key)} onMouseLeave={() => setHover(null)}>
                  <title>{m.name}</title>
                  {/* a hit area wider than the shape */}
                  <rect x={at.x - 8} y={at.y - 8} width={16} height={16} fill="transparent" />
                  {named && !ring && <circle cx={at.x} cy={at.y} r={9} fill="none" stroke="var(--ac)" strokeWidth={1.5} strokeDasharray="3 2" />}
                  {ring && <circle cx={at.x} cy={at.y} r={9} fill="none" stroke={focus === m.key ? 'var(--ac)' : 'var(--tx1)'} strokeWidth={focus === m.key ? 2 : 1.25} />}
                  <Shape m={m} x={at.x} y={at.y} />
                </g>
              )
            })}
            {overflow.map((o) => {
              const key = `more:${o.lane}:${o.col}`
              const title = `${LANES.find((l) => l.id === o.lane)!.label}${o.col > 0 ? ` · turn ${moves[o.col - 1]?.iteration}` : ' · start'}`
              return (
                <g key={key} role="button" tabIndex={0} aria-label={`${title}: ${o.keys.length} more. Open the list`} className="cursor-pointer outline-none"
                  onClick={() => open({ kind: 'cell', keys: o.keys, title })} onKeyDown={onKey(() => open({ kind: 'cell', keys: o.keys, title }))} onFocus={() => setFocus(key)} onBlur={() => setFocus(null)}>
                  <rect x={o.x - 11} y={o.y - 7} width={22} height={14} rx={7} fill="var(--bg2)" stroke={focus === key ? 'var(--ac)' : 'var(--ln1)'} strokeWidth={focus === key ? 2 : 1} />
                  <text x={o.x} y={o.y + 4} fontSize={11} textAnchor="middle" fill="var(--tx1)" fontFamily="var(--font-mono)">{`+${o.keys.length}`}</text>
                </g>
              )
            })}
            {/* how the run ended, under its last turn */}
            {ending && moves.length > 0 && colX[moves.length] !== null && (() => {
              const x = colX[moves.length]!
              const text = fit(`Ended: ${ending}`, x - gutter + colPx / 2, 11)
              return <text aria-hidden x={x + colPx / 2 - 2} y={moveY + SLOT + 4} fontSize={11} fontWeight={650} textAnchor="end" fill="var(--tx1)">{text}</text>
            })()}
          </svg>
        )}
      </div>
      <Legend />
      {pick && (
        <Detail pick={pick} hunt={hunt} marks={byKey} moves={moves} rowsOn={rowsOn} onOpen={(m) => choose(m)} onClose={() => { setPick(null); setEntity(null) }}
          entities={entities} entity={entity} onEntity={(k) => setEntity((cur) => (cur === k ? null : k))} lights={lit ? marks.filter((m) => names(keysOf(m))).length : 0} />
      )}
    </div>
  )
}

function Legend() {
  const mark = (m: Mark) => <svg width={16} height={16} aria-hidden className="shrink-0"><Shape m={m} x={8} y={8} /></svg>
  const line = (stroke: string, dash?: string) => <svg width={22} height={10} aria-hidden className="shrink-0"><line x1={1} x2={21} y1={5} y2={5} stroke={stroke} strokeDasharray={dash} strokeWidth={1.75} /></svg>
  const fake = (r: Rec): Mark => ({ ...r, key: '', lane: 'start', col: 0, name: '' }) as Mark
  const row: HuntEvidence = { evidence_id: '', iteration: 0, source_system: '', summary: '' }
  const cp = (resolution: HuntCheckpoint['resolution']): Mark => fake({ kind: 'checkpoint', checkpoint: { checkpoint_id: '', class: '', question: '', resolution }, answer: null, next: null })
  const items: [ReactNode, string][] = [
    [mark(fake({ kind: 'scope', scope: {} })), 'Scope'],
    [mark(fake({ kind: 'recall', recall: { keys: [], as_of: '' } })), 'Recalled'],
    [mark(fake({ kind: 'move', move: { decision_id: '', iteration: 0, action: '', rationale: '' }, step: 0 })), 'Turn'],
    [mark(fake({ kind: 'evidence', row: { ...row, bears_on: [{ hypothesis_id: '', relation: 'supports' }] } })), 'Evidence supports'],
    [mark(fake({ kind: 'evidence', row: { ...row, bears_on: [{ hypothesis_id: '', relation: 'weakens' }] } })), 'Evidence goes against'],
    [mark(fake({ kind: 'gap', row })), 'Blind spot'],
    [mark(fake({ kind: 'review', review: { iteration: 0, hypothesis_id: '', survives: true, strongest_benign_explanation: '' } })), 'Survives review'],
    [mark(fake({ kind: 'review', review: { iteration: 0, hypothesis_id: '', survives: false, strongest_benign_explanation: '' } })), 'Fails review'],
    [mark(fake({ kind: 'lead', lead: { question_id: '', question: '' } })), 'Open lead'],
    [mark(fake({ kind: 'directive', directive: { directive_id: '', actor: '', kind: '', text: '', created_at: '' }, next: null })), 'Direction'],
    [mark(cp({ answer: '', actor: '', directive_id: 'x' })), 'Answered by a person'],
    [mark(cp({ answer: '', actor: '' })), 'Answered by policy'],
    [mark(cp(null)), 'Not answered'],
    [line('var(--ac)'), 'Turn targets'],
    [line(RELATION.supports.stroke), 'Supports'],
    [line(RELATION.weakens.stroke, RELATION.weakens.dash), 'Goes against'],
    [line('var(--tx3)', '2 3'), 'Could not answer'],
    [line('var(--good)', '6 2 1 2'), 'Review of'],
    [line('var(--ac)', '1 3'), 'Lead from'],
    [line('var(--vio)', '3 3'), 'Turn that followed'],
  ]
  return (
    <ul aria-label="Legend" className="m-0 p-0 list-none flex flex-wrap gap-x-3.5 gap-y-1.5 text-[12px] text-[var(--tx2)]">
      {items.map(([icon, word]) => <li key={word} className="inline-flex items-center gap-1.5 whitespace-nowrap">{icon}{word}</li>)}
    </ul>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-[12px] text-[var(--tx2)]">{label}</dt>
      <dd className="m-0 text-[13px] leading-[1.45] text-[var(--tx0)] break-words min-w-0">{children}</dd>
    </>
  )
}
const when = (iso?: string | null) => { const t = utcWhen(iso); return t ? `${t} UTC` : null }

/** The record a mark stands for, in place, from fields the run detail already holds. */
function Detail({ pick, hunt, marks, moves, rowsOn, onOpen, onClose, entities, entity, onEntity, lights }: {
  pick: Pick; hunt: HuntView; marks: Map<string, Mark>; moves: HuntMove[]; rowsOn: (id: string) => Mark[]; onOpen: (m: Mark) => void; onClose: () => void
  entities: Entities | null; entity: string | null; onEntity: (key: string) => void; lights: number
}) {
  const box = useRef<HTMLElement>(null)
  // the record opens under the drawing: bring it into view
  useEffect(() => { box.current?.scrollIntoView({ block: 'nearest' }) }, [pick])
  const hyp = (id?: string | null) => hunt.hypotheses.find((h) => h.hypothesis_id === id)
  const claim = (id?: string | null) => hyp(id)?.statement ?? id ?? '—'
  const list = (items: Mark[]) => (
    <ul className="m-0 p-0 list-none flex flex-col gap-1">
      {items.map((m) => (
        <li key={m.key}>
          <button type="button" onClick={() => onOpen(m)} className="w-full text-left px-2.5 py-1.5 rounded-[8px] border border-[var(--ln0)] bg-[var(--bg2)] hover:bg-[var(--bg3)] text-[12px] leading-[1.45] text-[var(--tx1)] cursor-pointer break-words">{m.name}</button>
        </li>
      ))}
    </ul>
  )
  let title: string
  let body: ReactNode
  if (pick.kind === 'hypothesis') {
    const h = hyp(pick.id) as HuntStanding
    title = 'Explanation'
    body = (
      <>
        <Field label="Claim">{h.statement}</Field>
        <Field label="Status"><HypothesisWord status={h.status} supports={h.supports} weakens={h.weakens} unhunted={h.unhunted} /></Field>
        <Field label="Evidence">{`${h.supports ?? 0} supporting · ${h.weakens ?? 0} against`}</Field>
        {h.resolution_reason && <Field label="Why">{h.resolution_reason}</Field>}
        {h.attack_technique && <Field label="Technique"><span className="font-mono">{h.attack_technique}</span></Field>}
        <Field label="Rows on it">{rowsOn(h.hypothesis_id).length ? list(rowsOn(h.hypothesis_id)) : 'None.'}</Field>
        <Chips keys={h.subjects ?? []} entities={entities} entity={entity} onEntity={onEntity} lights={lights} />
      </>
    )
  } else if (pick.kind === 'cell') {
    title = pick.title
    body = <Field label="Marks">{list(pick.keys.map((k) => marks.get(k)).filter((m): m is Mark => !!m))}</Field>
  } else {
    const m = marks.get(pick.key)
    if (!m) return null
    title = KIND_WORD[m.kind]
    const chips = <Chips keys={keysOf(m)} entities={entities} entity={entity} onEntity={onEntity} lights={lights} />
    if (m.kind === 'scope') {
      const entries = Object.entries(m.scope).filter(([, v]) => v !== null && v !== undefined && v !== '')
      body = entries.length ? entries.map(([k, v]) => <Field key={k} label={wordDisplay(k)}>{typeof v === 'string' ? v : JSON.stringify(v)}</Field>) : <Field label="Scope">Not recorded.</Field>
    } else if (m.kind === 'recall') {
      const r = m.recall
      body = (
        <>
          <Field label="As of">{when(r.as_of) ?? r.as_of}</Field>
          {r.unavailable ? <Field label="Unavailable">{r.unavailable}</Field> : (
            <Field label="Read">{`${r.verdicts?.length ?? 0} verdicts · ${r.gaps?.length ?? 0} blind spots · ${r.sightings?.length ?? 0} sightings · ${r.notes?.length ?? 0} notes`}</Field>
          )}
          {(r.verdicts ?? []).slice(0, 5).map((v, i) => <Field key={i} label={wordDisplay(v.outcome)}>{v.statement}</Field>)}
        </>
      )
    } else if (m.kind === 'evidence' || m.kind === 'gap') {
      const r = m.row
      body = (
        <>
          <Field label="Summary">{r.summary}</Field>
          <Field label="Turn">{r.iteration}</Field>
          {r.source_system && <Field label="Source">{r.source_system}</Field>}
          {r.gap_detail && <Field label="Why it could not look">{r.gap_detail}</Field>}
          {r.why_notable && <Field label="Why notable">{r.why_notable}</Field>}
          {(r.bears_on ?? []).map((b) => <Field key={b.hypothesis_id} label={wordDisplay(relationOf(b.relation).word)}>{claim(b.hypothesis_id)}</Field>)}
          {r.attacker_influenceable !== undefined && <Field label="Attacker could write it">{r.attacker_influenceable ? 'yes' : 'no'}</Field>}
          {when(r.captured_at) && <Field label="Recorded">{when(r.captured_at)}</Field>}
        </>
      )
    } else if (m.kind === 'review') {
      const r = m.review
      body = (
        <>
          <Field label="Explanation">{claim(r.hypothesis_id)}</Field>
          <Field label="Verdict">{r.survives ? 'Survives' : 'Does not survive'}</Field>
          <Field label="Turn">{r.iteration}</Field>
          <Field label="Strongest benign explanation">{r.strongest_benign_explanation}</Field>
          {r.rationale && <Field label="Rationale">{r.rationale}</Field>}
        </>
      )
    } else if (m.kind === 'lead') {
      body = (
        <>
          <Field label="Question">{m.lead.question}</Field>
          {m.lead.hypothesis_id && <Field label="From">{claim(m.lead.hypothesis_id)}</Field>}
          {m.lead.spawned_iteration !== undefined && <Field label="Opened at turn">{m.lead.spawned_iteration}</Field>}
        </>
      )
    } else if (m.kind === 'directive' || m.kind === 'checkpoint') {
      const next = m.next === null ? null : moves[m.next]
      const followed = next ? `Turn ${next.iteration} · ${moveWord(next.action)}` : 'No turn after it yet.'
      if (m.kind === 'directive') {
        const x = m.directive
        body = (
          <>
            <Field label="From">{x.actor}</Field>
            <Field label="Kind">{wordDisplay(x.kind)}</Field>
            <Field label="Said">{x.text}</Field>
            {when(x.created_at) && <Field label="When">{when(x.created_at)}</Field>}
            {x.hypothesis_id && <Field label="Explanation">{claim(x.hypothesis_id)}</Field>}
            <Field label="Turn that followed">{followed}</Field>
          </>
        )
      } else {
        const c = m.checkpoint
        body = (
          <>
            <Field label="Asked">{c.question}</Field>
            <Field label="Class">{wordDisplay(c.class)}</Field>
            {c.raised_iteration !== undefined && <Field label="Raised at turn">{c.raised_iteration}</Field>}
            <Field label="Answer">{c.resolution ? `${wordDisplay(c.resolution.answer)}${isPolicy(c) ? ' · by policy' : ` · by ${c.resolution.actor}`}` : 'Not answered yet.'}</Field>
            {(c.resolution?.text || m.answer?.text) && <Field label="Said">{c.resolution?.text || m.answer?.text}</Field>}
            {when(c.resolution?.resolved_at) && <Field label="Answered">{when(c.resolution?.resolved_at)}</Field>}
            {c.resolution && <Field label="Turn that followed">{followed}</Field>}
          </>
        )
      }
    }
    body = <>{body}{chips}</>
  }
  return (
    <section ref={box} aria-label={title} className="flex flex-col gap-2 rounded-[10px] bg-[var(--bg2)] border border-[var(--ln0)] px-3.5 py-3">
      <div className="flex items-center gap-2">
        <span className="text-[13px] font-[650] text-[var(--tx0)] grow min-w-0">{title}</span>
        <button type="button" onClick={onClose} className="h-[28px] px-2.5 rounded-[10px] border border-[var(--ln2)] bg-transparent text-[var(--tx1)] text-[12px] font-semibold cursor-pointer">Close</button>
      </div>
      <dl className="m-0 grid grid-cols-[minmax(90px,max-content)_minmax(0,1fr)] gap-x-3 gap-y-1.5 max-w-[75ch]">{body}</dl>
    </section>
  )
}

/** A mark's keys as chips: the declared subject's name, else a held display name, else the key. Picking one
 *  lights the marks that name it or a key linked to it, and says each link's source. */
function Chips({ keys, entities, entity, onEntity, lights }: { keys: string[]; entities: Entities | null; entity: string | null; onEntity: (key: string) => void; lights: number }) {
  if (!keys.length) return null
  const picked = entity && keys.includes(entity) ? entities?.byKey.get(entity) : undefined
  return (
    <Field label="Entities">
      <div className="flex flex-col gap-1.5 min-w-0">
        <ul aria-label="Entities this record names" className="m-0 p-0 list-none flex flex-wrap gap-1.5 min-w-0">
          {keys.map((key) => {
            const e = entities?.byKey.get(key)
            const label = entityLabel(key, e)
            const on = entity === key
            const spoken = `${label}${label !== key ? `, ${key}` : ''}${e?.crown_jewel ? `, crown jewel${e.crown_jewel_name ? ` ${e.crown_jewel_name}` : ''}` : ''}. Light the marks that name it`
            return (
              <li key={key} className="min-w-0 max-w-full">
                <button type="button" aria-pressed={on} aria-label={spoken} title={label !== key ? key : undefined} onClick={() => onEntity(key)}
                  className={`inline-flex items-center gap-1.5 max-w-full h-[22px] px-2.5 rounded-full border text-[12px] cursor-pointer ${on ? 'border-[var(--ac-ln)] bg-[var(--ac-bg)] text-[var(--ac)]' : 'border-[var(--ln2)] bg-transparent text-[var(--tx1)] hover:bg-[var(--bg3)]'}`}>
                  {e?.crown_jewel && <span aria-hidden className="shrink-0 text-[11px] text-[var(--fair)]">◆</span>}
                  <span className={`truncate min-w-0 ${label === key ? 'font-mono text-[11px]' : ''}`}>{label}</span>
                  {/* a named chip keeps its key's kind, so two keys of one subject read apart */}
                  {label !== key && <span aria-hidden className={`shrink-0 font-mono text-[11px] ${on ? '' : 'text-[var(--tx2)]'}`}>{key.split(':')[0]}</span>}
                </button>
              </li>
            )
          })}
        </ul>
        {keys.some((k) => entities?.byKey.get(k)?.crown_jewel) && <span className="text-[12px] text-[var(--tx2)]"><span aria-hidden className="text-[var(--fair)]">◆</span> a declared crown jewel</span>}
        {picked && (
          <div role="status" className="flex flex-col gap-0.5 text-[12px] leading-[1.45] text-[var(--tx1)] min-w-0 break-words">
            <span>{`Lit: ${lights} mark${lights === 1 ? '' : 's'} naming ${entityLabel(picked.entity_key, picked)}${picked.links.length ? ' or a key linked to it' : ''}.`}</span>
            {picked.crown_jewel_name && <span>{`Crown jewel: ${picked.crown_jewel_name}`}</span>}
            {picked.display_source && <span className="text-[var(--tx2)]">{[picked.display_name !== entityLabel(picked.entity_key, picked) && picked.display_name, picked.display_role, `held from ${picked.display_source}`].filter(Boolean).join(' · ')}</span>}
            {picked.links.map((l) => (
              <span key={`${l.entity_key}|${l.source}`}>Linked to <span className="font-mono text-[11px]">{l.entity_key}</span>{` · said by ${l.said_by}`}</span>
            ))}
          </div>
        )}
        {entities?.error && <span role="alert" className="text-[12px] text-[var(--poor)] break-words">{entities.error}</span>}
        <span className="text-[12px] text-[var(--tx2)]">Names are what Vigil holds now, not what the hunt saw: held facts expire, so an old run can show fewer names.</span>
      </div>
    </Field>
  )
}
