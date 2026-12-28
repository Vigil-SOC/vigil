import { useEffect, useRef, useState } from 'react'
import {
  detectionRulesApi, type CoverageCell, type CoverageSiemName, type CoverageState, type DetectionCoverage,
} from '../../services/api'
import { Empty, Failure } from '../shared/x1'
import CoverageByLayer from './CoverageByLayer'
import { CoverageLoading } from './DetectionsLoading'
import Emulate from './Emulate'
import { refusalOf } from '../../shared/decisionOffer'

// The heat map is Alex Margaris's from the 1.x line (ProgramTab's HeatMap), here
// with main's meaning of proven (an active SIEM copy passes Runs and Sees) and a
// split by SIEM. It opens on a summary per tactic; the whole grid is "Full map",
// "Emulate next" lists the techniques in the server's emulate-next order, and "By layer"
// reads each detection layer's state (it alone asks for by_layer, when opened).

const STATES: Record<CoverageState, string> = {
  proven: 'Proven',
  unproven: 'Rule, not proven',
  no_rule: 'No active rule',
}
const SIEMS: { id: CoverageSiemName; label: string }[] = [
  { id: 'elastic', label: 'Elastic' },
  { id: 'splunk', label: 'Splunk' },
  { id: 'wazuh', label: 'Wazuh' },
  { id: 'azure_sentinel', label: 'Sentinel' },
  { id: 'microsoft_defender', label: 'Defender' },
  { id: 'falco', label: 'Falco' },
  { id: 'tetragon', label: 'Tetragon' },
]
// Read-only provider inventories and runtime formats: listed in a cell's table only where they hold a copy.
const OPTIONAL_LENSES: CoverageSiemName[] = ['azure_sentinel', 'microsoft_defender', 'falco', 'tetragon']
type Lens = 'all' | CoverageSiemName
type View = 'summary' | 'full' | 'next' | 'layer'

/** A cell's state through the lens: every SIEM, or one SIEM's copies only. */
function stateIn(cell: CoverageCell, lens: Lens): CoverageState {
  if (lens === 'all') return cell.state
  return cell.siems[lens]?.state ?? 'no_rule'
}

/** How many rules (every SIEM) or copies (one SIEM) caught a real attack step. */
function caughtIn(cell: CoverageCell, lens: Lens): number {
  return lens === 'all' ? cell.caught : cell.siems[lens]?.caught ?? 0
}

/** ", stale" and the newest pass's day, beside a stale technique's caught count. */
function StaleNote({ cell }: { cell: CoverageCell }) {
  if (!cell.caught_stale) return null
  const at = cell.caught_at ? new Date(cell.caught_at) : null
  const day = at && !Number.isNaN(at.getTime()) ? at.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : ''
  return <span className="de-cell-stale">, stale{day && <> <span className="de-cell-day">{day}</span></>}</span>
}

function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`
}

const ORDER = Object.keys(STATES) as CoverageState[]

function countStates(cells: CoverageCell[], lens: Lens): Record<CoverageState, number> {
  const out: Record<CoverageState, number> = { proven: 0, unproven: 0, no_rule: 0 }
  for (const c of cells) out[stateIn(c, lens)] += 1
  return out
}

// The tactics a viewer chose to see, kept in this browser only.
const PICKED_KEY = 'vigil.coverageTactics'
function readPicked(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(PICKED_KEY) ?? '[]')
    return Array.isArray(raw) ? raw.filter((t): t is string => typeof t === 'string') : []
  } catch {
    return []
  }
}
function writePicked(picked: string[]) {
  try {
    localStorage.setItem(PICKED_KEY, JSON.stringify(picked))
  } catch {
    // private window or blocked storage: the choice lasts this visit only
  }
}

/** A technique's parent id in its own framework: T1059 for T1059.001, AML.T0051 for AML.T0051.000. */
const parentOf = (technique: string) => technique.replace(/\.\d{3}$/, '')
/** A state's name through the lens: under one SIEM, "no active rule" is in that SIEM. */
const stateName = (state: CoverageState, lens: Lens) =>
  state === 'no_rule' && lens !== 'all' ? `No active rule in ${siemLabel(lens)}` : STATES[state]
const siemLabel = (siem: CoverageSiemName) => SIEMS.find((s) => s.id === siem)?.label ?? siem

const REFUSED = 'Your role can’t read detection rules.'

export default function CoverageMap({ goSettings }: { goSettings: (section: 'data') => void }) {
  const [coverage, setCoverage] = useState<DetectionCoverage | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [lens, setLens] = useState<Lens>('all')
  const [selected, setSelected] = useState<string | null>(null)
  const [view, setView] = useState<View>('summary')
  const toggleView = (next: View) => setView(view === next ? 'summary' : next)
  // Tactics to show; none picked means all of them.
  const [picked, setPicked] = useState<string[]>(readPicked)
  const pick = (next: string[]) => { setPicked(next); writePicked(next) }

  const load = () => {
    setError(null)
    detectionRulesApi.coverage()
      .then((res) => setCoverage(res.data))
      .catch((e) => setError(refusalOf(e) === 'permission' ? REFUSED : 'The coverage map did not load.'))
  }
  useEffect(load, [])

  if (error === REFUSED) return <Empty title="The coverage map is not shown">{REFUSED}</Empty>
  if (error) {
    return (
      <Failure>
        {error} <button type="button" className="x1-link" onClick={load}>Retry</button>
      </Failure>
    )
  }
  if (!coverage) return <CoverageLoading />
  if (coverage.techniques.length === 0) {
    return (
      <Empty title="No technique to show yet">
        The map reads the rules in the inventory and the alerts mapped to a technique, and both are empty. Add a rule source in{' '}
        <button type="button" className="x1-link" onClick={() => goSettings('data')}>Settings</button>.
      </Empty>
    )
  }
  // Every SIEM with a listed rule, even one whose rules declare no technique.
  const present = SIEMS.filter((s) => coverage.siems.includes(s.id))
  const known = picked.filter((t) => coverage.tactics.includes(t))
  const tactics = known.length ? coverage.tactics.filter((t) => known.includes(t)) : coverage.tactics
  // Emulate next and By layer read every SIEM, so the lens is off there.
  const lensOff = view === 'next' || view === 'layer'
  const seen = lensOff ? 'all' : lens
  const inTactics = coverage.techniques.filter((t) => tactics.includes(t.tactic))
  const total = countStates(inTactics, seen)
  const caught = inTactics.filter((t) => caughtIn(t, seen) > 0).length
  const toggleTactic = (tactic: string) => pick(known.includes(tactic) ? known.filter((t) => t !== tactic) : [...known, tactic])
  const select = (technique: string) => setSelected(selected === technique ? null : technique)
  const cell = coverage.techniques.find((t) => t.technique === selected) ?? null
  return (
    <div className="x1-card de-cov" data-testid="coverage-map">
      <div className="de-cov-head">
        <div className="de-cov-lens" role="group" aria-label="Coverage in">
          <button type="button" className={`de-cov-lens-b${seen === 'all' ? ' on' : ''}`} aria-pressed={seen === 'all'} disabled={lensOff} onClick={() => setLens('all')}>Every SIEM</button>
          {present.map((s) => (
            <button key={s.id} type="button" className={`de-cov-lens-b${seen === s.id ? ' on' : ''}`} aria-pressed={seen === s.id} disabled={lensOff} title={lensOff ? `${view === 'next' ? 'Emulate next' : 'By layer'} reads every SIEM` : undefined} onClick={() => setLens(s.id)}>{s.label}</button>
          ))}
          <span className="de-cov-sep" aria-hidden="true" />
          <button type="button" className={`de-cov-lens-b${view === 'full' ? ' on' : ''}`} aria-pressed={view === 'full'} onClick={() => toggleView('full')}>Full map</button>
          <button type="button" className={`de-cov-lens-b${view === 'next' ? ' on' : ''}`} aria-pressed={view === 'next'} onClick={() => toggleView('next')}>Emulate next</button>
          <button type="button" className={`de-cov-lens-b${view === 'layer' ? ' on' : ''}`} aria-pressed={view === 'layer'} onClick={() => toggleView('layer')}>By layer</button>
          <TacticMenu tactics={coverage.tactics} known={known} onAll={() => pick([])} onToggle={toggleTactic} />
        </div>
        {view !== 'layer' && <div className="de-cov-legend">
          {ORDER.map((s) => (
            <span key={s}><span className={`de-swatch ${s}`} />{stateName(s, seen)} · {total[s]}</span>
          ))}
          <span className="de-cov-caught">Caught · {caught}</span>
        </div>}
      </div>
      <div className="de-cov-tactics" role="group" aria-label="Tactics shown">
        <span className="x1-muted">Tactics</span>
        <button type="button" className={`de-cov-tac-b${known.length === 0 ? ' on' : ''}`} aria-pressed={known.length === 0} onClick={() => pick([])}>All</button>
        {coverage.tactics.map((tactic) => (
          <button key={tactic} type="button" className={`de-cov-tac-b${known.includes(tactic) ? ' on' : ''}`} aria-pressed={known.includes(tactic)} onClick={() => toggleTactic(tactic)}>{tactic}</button>
        ))}
      </div>
      {view === 'summary' && <TacticSummary coverage={coverage} tactics={tactics} lens={lens} selected={selected} onSelect={select} />}
      {view === 'next' && <EmulateNext coverage={coverage} tactics={tactics} selected={selected} onSelect={select} />}
      {view === 'full' && <div className="de-matrix-wrap">
        <div className="de-matrix">
          {tactics.map((tactic) => (
            <div key={tactic} className="de-col">
              <h4>{tactic}</h4>
              {coverage.techniques.filter((t) => t.tactic === tactic).map((t) => (
                <Cell key={t.technique} cell={t} lens={lens} on={selected === t.technique} onSelect={select} />
              ))}
            </div>
          ))}
        </div>
      </div>}
      {view === 'full' && cell && <CellDetail cell={cell} />}
      {view === 'layer' && <CoverageByLayer tactics={known.length ? known : null} />}
      {view !== 'layer' && <p className="de-note">
        Proven: an active copy in a SIEM passes Runs and Sees, as the Rules page counts it; a Falco or Tetragon copy, which its sensor runs, is proven only by emulation, a Caught pass. Caught: an active rule's latest version alerted on a real attack step; caught, stale: every such catch is older than {plural(coverage.caught_max_days, 'day')}, still counted as caught. A rule counts once however many SIEM copies it has. {plural(coverage.mapped, 'rule')} declare a technique, as on the Rules page; a disabled rule, one failing lint, one held from coverage (a new repo rule the import check has not passed and no person approved), or one switched off (its overlay copies' stage is off) is no coverage, so a technique only those declare shows as no active rule.
      </p>}
    </div>
  )
}

function Cell({ cell, lens, on, onSelect, extra }: { cell: CoverageCell; lens: Lens; on: boolean; onSelect: (technique: string) => void; extra?: string }) {
  const state = stateIn(cell, lens)
  // Under one SIEM an empty cell says so, not the rules other SIEMs have.
  const rules = state === 'no_rule' && lens !== 'all' ? stateName(state, lens) : cell.rules ? plural(cell.rules, 'rule') : ''
  const caught = caughtIn(cell, lens)
  return (
    <button type="button" className={`de-cell ${state}${on ? ' on' : ''}`} aria-pressed={on} title={stateName(state, lens)} onClick={() => onSelect(cell.technique)}>
      <b>{cell.name}</b>
      <span className="x1-mono">{cell.technique}{rules ? ` · ${rules}` : ''}{caught > 0 && <span className="de-cell-caught"> · {caught} caught</span>}{caught > 0 && <StaleNote cell={cell} />}{extra ? ` · ${extra}` : ''}</span>
    </button>
  )
}

/** Small screens: the tactic chips as one "Tactics" dropdown checklist beside the lens. */
function TacticMenu({ tactics, known, onAll, onToggle }: { tactics: string[]; known: string[]; onAll: () => void; onToggle: (tactic: string) => void }) {
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const away = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false) }
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', away)
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', away); document.removeEventListener('keydown', esc) }
  }, [open])
  const label = known.length ? `${known.length} of ${tactics.length}` : 'All'
  return (
    <div className="de-cov-tacmenu" ref={box}>
      <button type="button" className={`de-cov-lens-b${known.length ? ' on' : ''}`} aria-expanded={open} aria-haspopup="true" onClick={() => setOpen(!open)}>
        Tactics: {label} <span aria-hidden="true">▾</span>
      </button>
      {open && (
        <div className="de-cov-tacmenu-list" role="group" aria-label="Tactics shown">
          <button type="button" className="x1-link" onClick={onAll}>All tactics</button>
          {tactics.map((tactic) => (
            <label key={tactic}>
              <input type="checkbox" checked={known.includes(tactic)} onChange={() => onToggle(tactic)} />
              {tactic}
            </label>
          ))}
        </div>
      )}
    </div>
  )
}

/** One row per tactic: a bar and counts of its techniques' states; open one for its techniques. */
function TacticSummary({ coverage, tactics, lens, selected, onSelect }: { coverage: DetectionCoverage; tactics: string[]; lens: Lens; selected: string | null; onSelect: (technique: string) => void }) {
  const [open, setOpen] = useState<string | null>(null)
  return (
    <div className="de-tac" data-testid="coverage-tactics">
      {tactics.map((tactic) => {
        const cells = coverage.techniques.filter((t) => t.tactic === tactic)
        const n = countStates(cells, lens)
        const isOpen = open === tactic
        return (
          <div key={tactic} className={`de-tac-row${isOpen ? ' open' : ''}`}>
            <button type="button" className="de-tac-head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : tactic)}>
              <span className="de-tac-name"><span aria-hidden="true">{isOpen ? '▾' : '▸'}</span> {tactic}</span>
              <span className="de-tac-bar" aria-hidden="true">
                {ORDER.map((s) => n[s] > 0 && <span key={s} className={`de-tac-seg ${s}`} style={{ flexGrow: n[s] }} />)}
              </span>
              <span className="de-tac-counts">
                <span className="proven">{n.proven} proven</span> · <span className="caught">{cells.filter((c) => caughtIn(c, lens) > 0).length} caught</span> · <span className="unproven">{n.unproven} rule, not proven</span> · <span className="no_rule">{n.no_rule} no active rule{lens === 'all' ? '' : ` in ${siemLabel(lens)}`}</span>
              </span>
            </button>
            {isOpen && <TacticTechniques cells={cells} lens={lens} selected={selected} onSelect={onSelect} />}
          </div>
        )
      })}
    </div>
  )
}

/** A tactic's techniques, each parent with its sub-techniques folded under it. */
function TacticTechniques({ cells, lens, selected, onSelect }: { cells: CoverageCell[]; lens: Lens; selected: string | null; onSelect: (technique: string) => void }) {
  const [unfolded, setUnfolded] = useState<Set<string>>(() => new Set())
  const groups = new Map<string, { parent: CoverageCell | null; subs: CoverageCell[] }>()
  for (const c of cells) {
    const key = parentOf(c.technique)
    const group = groups.get(key) ?? { parent: null, subs: [] }
    if (c.technique === key) group.parent = c
    else group.subs.push(c)
    groups.set(key, group)
  }
  const toggle = (key: string) => setUnfolded((u) => {
    const next = new Set(u)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    return next
  })
  const cell = cells.find((t) => t.technique === selected) ?? null
  return (
    <div className="de-tac-body">
      <div className="de-tac-groups">
        {[...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, { parent, subs }]) => {
          const isOpen = unfolded.has(key)
          const subsLabel = subs.length ? plural(subs.length, 'sub-technique') : undefined
          return (
            <div key={key} className="de-tac-group">
              {parent
                ? <Cell cell={parent} lens={lens} on={selected === key} onSelect={onSelect} extra={subsLabel} />
                : <span className="de-tac-orphan x1-mono">{key} · {subsLabel}</span>}
              {subs.length > 0 && (
                <button type="button" className="x1-link de-tac-fold" aria-expanded={isOpen} onClick={() => toggle(key)}>
                  {isOpen ? 'Fold' : `Show ${subsLabel}`}
                </button>
              )}
              {isOpen && <div className="de-tac-subs">{subs.map((t) => <Cell key={t.technique} cell={t} lens={lens} on={selected === t.technique} onSelect={onSelect} />)}</div>}
            </div>
          )
        })}
      </div>
      {cell && <CellDetail cell={cell} />}
    </div>
  )
}

function CellDetail({ cell }: { cell: CoverageCell }) {
  return (
    <div className="de-cov-detail" data-testid="coverage-cell">
      <div className="de-cov-detail-head">
        <b>{cell.name} <span className="x1-mono x1-muted">{cell.technique}</span> · {STATES[cell.state]}{cell.caught > 0 && <span className="de-cell-caught"> · {plural(cell.caught, 'rule')} caught</span>}{cell.caught > 0 && <StaleNote cell={cell} />}</b>
        <Emulate key={cell.technique} className="btn ghost" goal={`Emulate ${cell.technique} (${cell.name}) on a listed host and report whether any rule caught it. On the coverage map it is ${STATES[cell.state].toLowerCase()}, ${plural(cell.rules, 'active rule')}, ${cell.caught} caught${cell.caught_stale ? ', every catch stale' : ''}.`} />
      </div>
      <span className="x1-muted">
        {plural(cell.rules, 'active rule')} declare it{[cell.disabled > 0 && plural(cell.disabled, 'disabled rule'), cell.held > 0 && `${plural(cell.held, 'rule')} held from coverage`, cell.off > 0 && `${plural(cell.off, 'rule')} switched off`].filter(Boolean).map((part) => `, and ${part}`).join('')}. Seen on {plural(cell.seen, 'stored alert')}.
        {cell.replayed > 0 && ` ${plural(cell.replayed, 'rule')} passed a replay on stored events.`}
      </span>
      <table className="de-cov-siems">
        <thead><tr><th>SIEM</th><th>Copies</th><th>Proven</th><th>Caught</th><th>Failing Runs or Sees</th></tr></thead>
        <tbody>
          {SIEMS.filter((s) => !OPTIONAL_LENSES.includes(s.id) || cell.siems[s.id]).map((s) => {
            const split = cell.siems[s.id]
            return (
              <tr key={s.id}>
                <td>{s.label}</td>
                <td>{split?.copies ?? 0}</td>
                <td className={split?.proven ? 'proven' : undefined}>{split?.proven ?? 0}</td>
                <td className={split?.caught ? 'proven' : undefined}>{split?.caught ?? 0}</td>
                <td className={split?.failing ? 'failing' : undefined}>{split?.failing ?? 0}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// The groups of the server's emulate-next order, in that order.
const NEXT_GROUPS = [
  { id: 'no_rule', label: 'No active rule' },
  { id: 'unproven', label: 'Rule, not proven' },
  { id: 'uncaught', label: 'Proven, nothing caught' },
  { id: 'stale', label: 'Proven, caught, stale' },
  { id: 'caught', label: 'Proven and caught' },
] as const
const nextGroup = (c: CoverageCell) => c.state !== 'proven' ? c.state : !c.caught ? 'uncaught' : c.caught_stale ? 'stale' : 'caught'

/** The techniques in the order to emulate next, as the server orders them; nothing about which tests a runner holds. */
function EmulateNext({ coverage, tactics, selected, onSelect }: { coverage: DetectionCoverage; tactics: string[]; selected: string | null; onSelect: (technique: string) => void }) {
  const byId = new Map(coverage.techniques.map((t) => [t.technique, t]))
  const ordered = coverage.emulate_next.map((id) => byId.get(id)).filter((t): t is CoverageCell => !!t && tactics.includes(t.tactic))
  return (
    <div className="de-next" data-testid="coverage-next">
      <p className="de-note">Across every SIEM: no active rule first, then a rule not proven, then proven with nothing caught, then caught with every catch older than {plural(coverage.caught_max_days, 'day')}; most alerts seen first within each. It says nothing about which tests an emulation runner holds.</p>
      {NEXT_GROUPS.map((g) => {
        const cells = ordered.filter((c) => nextGroup(c) === g.id)
        if (!cells.length) return null
        const cell = cells.find((c) => c.technique === selected)
        return (
          <section key={g.id} className="de-next-group">
            <h4>{g.label} <span className="x1-muted">· {cells.length}</span></h4>
            <div className="de-tac-groups">
              {cells.map((t) => (
                <Cell key={t.technique} cell={t} lens="all" on={selected === t.technique} onSelect={onSelect} extra={t.seen ? plural(t.seen, 'alert') : undefined} />
              ))}
            </div>
            {cell && <CellDetail cell={cell} />}
          </section>
        )
      })}
    </div>
  )
}
