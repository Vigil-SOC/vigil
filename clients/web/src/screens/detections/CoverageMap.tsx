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
  unproven: 'Not proven',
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
  { id: 'seclang', label: 'SecLang' },
]
// Read-only provider inventories and runtime formats: listed in a cell's table only where they hold a copy.
const OPTIONAL_LENSES: CoverageSiemName[] = ['azure_sentinel', 'microsoft_defender', 'falco', 'tetragon', 'seclang']
type Lens = 'all' | CoverageSiemName
const VIEWS = [
  { id: 'summary', label: 'Summary' },
  { id: 'full', label: 'Full map' },
  { id: 'next', label: 'Emulate next' },
  { id: 'layer', label: 'By layer' },
] as const
type View = typeof VIEWS[number]['id']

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
  const cell = inTactics.find((t) => t.technique === selected) ?? null
  return (
    <div className="x1-card de-cov" data-testid="coverage-map">
      <div className="de-cov-head">
        <div className="de-seg" role="group" aria-label="Coverage view">
          {VIEWS.map(({ id, label }) => (
            <button key={id} type="button" className={view === id ? 'on' : ''} aria-pressed={view === id} onClick={() => setView(id)}>{label}</button>
          ))}
        </div>
        <TacticMenu tactics={coverage.tactics} known={known} onAll={() => pick([])} onToggle={toggleTactic} />
      </div>
      <div className="de-cov-head">
        <div className="de-cov-lens" role="group" aria-label="Coverage in">
          <button type="button" className={`de-cov-lens-b${seen === 'all' ? ' on' : ''}`} aria-pressed={seen === 'all'} disabled={lensOff} onClick={() => setLens('all')}>Every SIEM</button>
          {present.map((s) => (
            <button key={s.id} type="button" className={`de-cov-lens-b${seen === s.id ? ' on' : ''}`} aria-pressed={seen === s.id} disabled={lensOff} title={lensOff ? `${view === 'next' ? 'Emulate next' : 'By layer'} reads every SIEM` : undefined} onClick={() => setLens(s.id)}>{s.label}</button>
          ))}
        </div>
        {view !== 'layer' && <div className="de-cov-legend">
          <strong>{total.proven + total.unproven} of {plural(inTactics.length, 'technique')} with an active rule</strong>
          {ORDER.map((s) => (
            <span key={s}><span className={`de-swatch ${s}`} />{stateName(s, seen)} · {total[s]}</span>
          ))}
          <span className="de-cov-caught">Caught · {caught}</span>
        </div>}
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
      {view === 'full' && cell && <CellDetail cell={cell} lens={lens} />}
      {view === 'layer' && <CoverageByLayer tactics={known.length ? known : null} />}
      {view !== 'layer' && <details className="de-note de-cov-key">
        <summary>How coverage is counted</summary>
        Proven: an active copy in a SIEM passes Runs and Sees, as the Rules page counts it; a Falco, Tetragon or SecLang copy, which its sensor or web edge runs, is proven only by emulation, a Caught pass. Caught: an active rule's latest version alerted on a real attack step; caught, stale: every such catch is older than {plural(coverage.caught_max_days, 'day')}, still counted as caught. A rule counts once however many SIEM copies it has. {plural(coverage.mapped, 'rule')} declare a technique, as on the Rules page; a disabled rule, one failing lint, one held from coverage (a new repo rule the import check has not passed and no person approved), or one switched off (its overlay copies' stage is off) is no coverage, so a technique only those declare shows as no active rule.
      </details>}
    </div>
  )
}

function ruleCount(cell: CoverageCell, lens: Lens) {
  if (lens === 'all') return plural(cell.rules, 'rule')
  return plural(cell.siems[lens]?.copies ?? 0, 'copy', 'copies')
}

function Cell({ cell, lens, on, onSelect, extra }: { cell: CoverageCell; lens: Lens; on: boolean; onSelect: (technique: string) => void; extra?: string }) {
  const state = stateIn(cell, lens)
  const caught = caughtIn(cell, lens)
  return (
    <button type="button" className={`de-cell ${state}${on ? ' on' : ''}`} aria-pressed={on} title={stateName(state, lens)} onClick={() => onSelect(cell.technique)}>
      <b>{cell.name}</b>
      <span className="x1-mono">{cell.technique} · {state === 'no_rule' ? stateName(state, lens) : ruleCount(cell, lens)}{caught > 0 && <span className="de-cell-caught"> · {caught} caught</span>}{caught > 0 && <StaleNote cell={cell} />}{extra ? ` · ${extra}` : ''}</span>
    </button>
  )
}

/** Filter all four views by the same set of tactics. */
function TacticMenu({ tactics, known, onAll, onToggle }: { tactics: string[]; known: string[]; onAll: () => void; onToggle: (tactic: string) => void }) {
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!open) return
    const away = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false) }
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      setOpen(false)
      trigger.current?.focus()
    }
    document.addEventListener('mousedown', away)
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', away); document.removeEventListener('keydown', esc) }
  }, [open])
  const label = known.length ? `${known.length} of ${tactics.length}` : 'All'
  return (
    <div className="de-cov-tacmenu" ref={box} onBlur={(e) => { if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setOpen(false) }}>
      <button type="button" className={`de-cov-lens-b${known.length ? ' on' : ''}`} aria-expanded={open} ref={trigger} onClick={() => setOpen(!open)}>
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
      <div className="de-tac-head de-tac-labels" aria-hidden="true">
        <span>Tactic</span><span>Techniques with an active rule</span>
        <span>Proven</span><span>Not proven</span><span>No active rule</span><span>Caught</span>
      </div>
      {tactics.map((tactic) => {
        const cells = coverage.techniques.filter((t) => t.tactic === tactic)
        const n = countStates(cells, lens)
        const active = n.proven + n.unproven
        const caught = cells.filter((c) => caughtIn(c, lens) > 0).length
        const isOpen = open === tactic
        return (
          <div key={tactic} className={`de-tac-row${isOpen ? ' open' : ''}`}>
            <button type="button" className="de-tac-head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : tactic)}>
              <span className="de-tac-name"><span aria-hidden="true">{isOpen ? '▾' : '▸'}</span> {tactic}</span>
              <span className="de-tac-progress">
                <span className="de-tac-bar" aria-hidden="true"><span style={{ width: `${100 * active / Math.max(cells.length, 1)}%` }} /></span>
                {active} of {cells.length}<span className="de-tac-label"> with an active rule</span>
              </span>
              <span>{n.proven}<span className="de-tac-label"> proven</span></span>
              <span>{n.unproven}<span className="de-tac-label"> not proven</span></span>
              <span>{n.no_rule}<span className="de-tac-label"> no active rule</span></span>
              <span>{caught}<span className="de-tac-label"> caught</span></span>
            </button>
            {isOpen && <TacticTechniques cells={cells} lens={lens} selected={selected} onSelect={onSelect} />}
          </div>
        )
      })}
    </div>
  )
}

/** Keep sub-techniques beside their parents without inventing rows for absent parents. */
function TacticTechniques({ cells, lens, selected, onSelect }: { cells: CoverageCell[]; lens: Lens; selected: string | null; onSelect: (technique: string) => void }) {
  const ids = new Set(cells.map((c) => c.technique))
  return (
    <div className="de-tac-body">
      {[...cells].sort((a, b) => a.technique.localeCompare(b.technique)).map((cell) => {
        const parent = parentOf(cell.technique)
        const child = parent !== cell.technique && ids.has(parent)
        const state = stateIn(cell, lens)
        const caught = caughtIn(cell, lens)
        const open = selected === cell.technique
        return (
          <div key={cell.technique}>
            <button type="button" className={`de-technique${child ? ' child' : ''}`} aria-expanded={open} onClick={() => onSelect(cell.technique)}>
              <span><b>{cell.name}</b> <span className="x1-mono">{cell.technique}</span></span>
              <span><i className={`de-swatch ${state}`} />{stateName(state, lens)}</span>
              <span>{ruleCount(cell, lens)}{caught > 0 && <> · {caught} caught<StaleNote cell={cell} /></>}</span>
              <span>{plural(cell.seen, 'alert')}{lens !== 'all' && ' overall'}</span>
            </button>
            {open && <CellDetail cell={cell} lens={lens} />}
          </div>
        )
      })}
    </div>
  )
}

function CellDetail({ cell, lens = 'all' }: { cell: CoverageCell; lens?: Lens }) {
  return (
    <div className="de-cov-detail" data-testid="coverage-cell">
      {lens !== 'all' && <strong>Across all SIEMs</strong>}
      <div className="de-cov-detail-head">
        <b>{cell.name} <span className="x1-mono x1-muted">{cell.technique}</span> · {STATES[cell.state]}{cell.caught > 0 && <span className="de-cell-caught"> · {plural(cell.caught, 'rule')} caught</span>}{cell.caught > 0 && <StaleNote cell={cell} />}</b>
        <Emulate key={cell.technique} className="btn ghost" goal={`Emulate ${cell.technique} (${cell.name}) on a listed host and report whether any rule caught it. On the coverage map it is ${STATES[cell.state].toLowerCase()}, ${plural(cell.rules, 'active rule')}, ${cell.caught} caught${cell.caught_stale ? ', every catch stale' : ''}.`} />
      </div>
      <span className="x1-muted">
        {plural(cell.rules, 'active rule')} · {plural(cell.seen, 'stored alert')}
        {cell.disabled > 0 && ` · ${plural(cell.disabled, 'disabled rule')}`}
        {cell.held > 0 && ` · ${plural(cell.held, 'rule')} held from coverage`}
        {cell.off > 0 && ` · ${plural(cell.off, 'rule')} switched off`}
        {cell.replayed > 0 && ` · ${plural(cell.replayed, 'rule')} passed a replay on stored events`}
      </span>
      <div className="de-matrix-wrap">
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
