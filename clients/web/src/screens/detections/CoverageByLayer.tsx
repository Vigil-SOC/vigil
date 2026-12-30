import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import {
  configApi, detectionRulesApi, type BlockCounts, type BlocksRead, type LayerBlock, type LayerBlocks, type CoverageByLayer as ByLayer, type CoverageLayer, type CoverageScope, type LayerJudged,
  type LayerCell, type LayerComparison, type LayerHistory, type LayerMark, type LayerMoveKind, type LayerPath, type LayerRecord,
  type LayerRun, type LayerRunId, type LayerSetAside, type LayerState, type LayerTechnique,
  type RealAttemptLine, type RealAttempts, type RealAttemptsSection, type RealResult,
} from '../../services/api'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { UtcTime } from '../../shared/UtcTime'
import { utcWhen } from '../../shared/utc'
import CrownJewelPaths from './CrownJewelPaths'
import Emulate from './Emulate'
import RunCampaign from './RunCampaign'
import { ruleHref } from './proposalLinks'
import { closureLabel } from '../cases/useCases'

// "By layer": each technique's state per detection layer and for the layers together, as
// GET /detection-rules/coverage?by_layer answers it. Nothing here recomputes a state.

const STATE: Record<LayerState, { label: string; glyph: string }> = {
  validated: { label: 'Validated', glyph: '✓' },
  partial: { label: 'Partial', glyph: '◐' },
  present: { label: 'Present, not validated', glyph: '○' },
  no_detection: { label: 'No detection', glyph: '✕' },
  not_checked: { label: 'Not checked', glyph: '?' },
  // Combined cell only (#6451): a tool blocked the step; neither validated nor missed.
  prevented: { label: 'Prevented', glyph: '⊗' },
}
const MARK: Record<LayerMark, { label: string; glyph: string }> = {
  tested_missed: { label: 'Tested, missed', glyph: '!' },
  shadow: { label: 'Caught in shadow', glyph: 's' },
  not_observable: { label: 'Not observable', glyph: '⊘' },
  tactic_level: { label: 'On a tactic label', glyph: 't' },
}
const NAMES: Record<string, string> = { elastic: 'Elastic', splunk: 'Splunk', wazuh: 'Wazuh', loglm: 'LogLM', combined: 'Combined' }
export const layerName = (layer: string) => NAMES[layer] ?? layer
export const formatDateTime = (iso: string) => new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
const MOVES: { kind: LayerMoveKind; label: string }[] = [
  { kind: 'improved', label: 'Improved' },
  { kind: 'regressed', label: 'Regressed' },
  { kind: 'newly_scored', label: 'Newly scored' },
  { kind: 'no_longer_scored', label: 'No longer scored' },
  { kind: 'changed', label: 'Changed' },
]
const MOVES_SHOWN = 8
const stateWord = (s: LayerState | null) => (s ? STATE[s].label : 'no cell')
/** "1 caught, 1 prevented of 2 checked steps": the server's counts behind a prevented or partial state. */
export const countsText = (c: BlockCounts) => `${c.caught} caught, ${c.prevented} prevented of ${plural(c.checked, 'checked step')}`

/** A WMI step's read status (#6452) in words, each time written by `t`; every reason is the server's. */
function readWords<T>(r: BlocksRead, t: (at?: string) => T): (string | T)[] {
  const out: (string | T)[] = []
  if (r.state === 'read') {
    out.push('read at ', t(r.at))
    if (r.in_part?.length) out.push(` · in part: ${r.in_part.join('; ')}`)
  } else if (r.state === 'not_yet_read') out.push(r.why ?? 'not read yet')
  else {
    out.push(`not read: ${r.why ?? 'no reason given'}`)
    if (r.read_on?.length) out.push(` · read on ${r.read_on.join(' and ')}`)
  }
  if (r.retry) out.push(' · the pass at ', t(r.retry.at), ` failed: ${r.retry.why}`)
  return out
}
const READ_LABEL = 'Defender’s blocks without an alert'
/** The read status for a chip's title. */
const readTitle = (r: BlocksRead) => `${READ_LABEL}: ${readWords(r, (at) => `${utcWhen(at) ?? 'no time'} UTC`).join('')} · ${r.unverified}`

/** A step's block lines (#6451): each tied block's evidence, the event-data blocks its unknown line rests on (#6452),
 * each untied one with its note and why, then whether a WMI step's blocks without an alert were read. */
export function BlockLines({ b }: { b: LayerBlocks }) {
  if (!b.blocked?.length && !b.blocks_beside?.length && !b.blocks_earlier?.length && !b.blocks_read && !b.target_alerts?.length) return null
  const line = (x: LayerBlock) => (
    <>
      {x.kind ? `${x.kind} ` : ''}<span className="x1-mono">{x.program ?? 'no program named'}</span>
      {' on '}<span className="x1-mono">{x.device ?? 'no device'}</span>
      {' · '}<UtcTime at={x.at} utc fallback="no time of its own" />
      {' · '}{layerName(x.source ?? 'unknown source')}’s word: <b>{x.word ?? '—'}</b>
      {(x.record_techniques?.length ?? 0) > 0 && <> · its alert names <span className="x1-mono">{x.record_techniques!.join(', ')}</span></>}
      {x.matched && <> · {x.matched}</>}
      {x.unverified && <span className="x1-muted"> · Unverified: this reading has {x.unverified}</span>}
    </>
  )
  const r = b.blocks_read
  return (
    <ul className="de-lay-runs de-lay-blocks">
      {(b.blocked ?? []).map((x, i) => <li key={`b${i}`} className="de-lay-block"><span className="de-lay-mark">Blocked:</span> {line(x)}</li>)}
      {(b.blocks_earlier ?? []).map((x, i) => (
        <li key={`e${i}`} className="de-lay-block"><span className="de-lay-mark">Its unknown line rests on:</span> {line(x)}</li>
      ))}
      {b.blocks_earlier_means && <li className="x1-muted">Blocked earlier in this hour: {b.blocks_earlier_means}</li>}
      {(b.blocks_beside ?? []).map((x, i) => (
        <li key={`s${i}`} className="x1-muted">Beside it, {x.note}: {line(x)} · {x.why}</li>
      ))}
      {(b.target_alerts?.length ?? 0) > 0 && <li className="x1-muted">Alerts on the target: <span className="x1-mono">{b.target_alerts!.join(', ')}</span></li>}
      {r && (
        <li data-testid="blocks-read">
          <span className="de-lay-mark">{READ_LABEL}:</span>{' '}
          {readWords(r, (at) => <UtcTime at={at} utc fallback="no time" />).map((w, i) => <Fragment key={i}>{w}</Fragment>)}
          <span className="x1-muted"> · {r.unverified}</span>
        </li>
      )}
    </ul>
  )
}
// The Evaluate goal names the scope by its word, or the pasted ids, never every id of a scope.
const SCOPE_GOAL: Record<CoverageScope, string> = {
  all: 'all techniques (scope all)',
  emulated: 'the techniques emulated in the window (scope emulated)',
  intel: 'the techniques threat intelligence names (scope intel)',
}

type Scope = CoverageScope | 'techniques'
export type Pick = { technique: string; layer: string } | { layer: string; technique?: undefined }

/** Ids from a pasted list: split on commas, spaces or new lines; the server checks each. */
const parseIds = (text: string) => [...new Set(text.split(/[\s,;]+/).map((t) => t.trim().toUpperCase()).filter(Boolean))]

// Refusals in words: the server's own 403 text names the permission.
const JEWEL_REFUSED = 'Crown jewel paths are not shown: your role can’t read the declared site.'
const LAYER_REFUSED = 'The map by layer is not shown: your role can’t read detection rules.'

export default function CoverageByLayer({ tactics: picked }: { tactics: string[] | null }) {
  const [scope, setScope] = useState<Scope>('all')
  const [pasted, setPasted] = useState('')
  const [asked, setAsked] = useState<string[]>([])
  const [data, setData] = useState<ByLayer | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // Learned from the last intel answer; the scope control says so.
  const [intelOff, setIntelOff] = useState(false)
  const [sel, setSel] = useState<Pick | null>(null)
  const [tries, setTries] = useState(0)
  // The kept record to compare the live read with, and the records to pick from (kept across a failed read).
  const [compareTo, setCompareTo] = useState('')
  const [records, setRecords] = useState<LayerRecord[]>([])
  const [onlyBy, setOnlyBy] = useState<string | null>(null)
  // The crown jewel whose administrator paths to read (#6438): names come from the declared site, so the
  // picker is offered only where that read is allowed. jewels is null until the site is read, a string when it was not.
  const canSite = useAuth().can('get /api/config/site')
  const [jewel, setJewel] = useState('')
  const [jewels, setJewels] = useState<string[] | string | null>(null)
  const [denied, setDenied] = useState<string | null>(null)

  useEffect(() => {
    if (!canSite) return
    let live = true
    configApi.getSite()
      .then((res) => { if (live) setJewels((res.data.crown_jewels ?? []).map((j) => j.name)) })
      .catch((e) => {
        if (!live) return
        if (refusalOf(e) === 'permission') setDenied(JEWEL_REFUSED)
        else setJewels(errorText(e, 'The declared site did not load.'))
      })
    return () => { live = false }
  }, [canSite])

  // Asked again on each scope or pasted list; an answer to an earlier ask is dropped.
  useEffect(() => {
    let live = true
    setBusy(true)
    setError(null)
    const call = scope === 'techniques'
      ? detectionRulesApi.coverageByLayer('all', asked, compareTo || undefined, jewel || undefined)
      : detectionRulesApi.coverageByLayer(scope, undefined, compareTo || undefined, jewel || undefined)
    call
      .then((res) => {
        if (!live) return
        const by = res.data.by_layer ?? null
        setData(by)
        if (by?.history) setRecords(by.history.records)
        if (by?.scope === 'intel') setIntelOff(by.intel?.connected === false)
      })
      .catch((e) => {
        if (!live) return
        // The paths' own 403 names a permission rather than "Permission denied", so any refusal counts here.
        if (jewel && refusalOf(e)) {
          // Refused the paths, not the map: drop the picker and read the map alone.
          setDenied(JEWEL_REFUSED)
          setJewel('')
          return
        }
        setData(null)
        setError(refusalOf(e) === 'permission' ? LAYER_REFUSED : errorText(e, 'The map by layer did not load.'))
      })
      .finally(() => { if (live) setBusy(false) })
    return () => { live = false }
  }, [scope, asked, compareTo, jewel, tries])
  // A new scope closes what was open; a new compare record keeps it.
  useEffect(() => { setSel(null); setOnlyBy(null) }, [scope, asked])

  const applyList = () => {
    const ids = parseIds(pasted)
    if (!ids.length) return
    setAsked(ids)
    setScope('techniques')
  }
  const scopes: { id: CoverageScope; label: string }[] = [
    { id: 'all', label: 'All techniques' },
    { id: 'emulated', label: 'Emulated in the window' },
    { id: 'intel', label: intelOff ? 'Threat intelligence · not connected' : 'Threat intelligence' },
  ]
  const asides = (data?.emulation?.set_aside ?? []).filter((r) => r.set_aside.length || r.unfinished.length)
  const paths = (data?.emulation?.paths ?? []).filter((p) => p.steps.length)
  const goal = `Evaluate how well this estate's detections work over ${scope === 'techniques' ? `the pasted techniques ${asked.join(', ')}` : SCOPE_GOAL[scope]}, layer by layer, and what each layer adds.`

  return (
    <div className="de-lay" data-testid="coverage-by-layer">
      <div className="de-lay-scope">
        <div className="de-cov-lens" role="group" aria-label="Techniques to answer for">
          {scopes.map((s) => (
            <button key={s.id} type="button" className={`de-cov-lens-b${scope === s.id ? ' on' : ''}`} aria-pressed={scope === s.id} onClick={() => setScope(s.id)}>{s.label}</button>
          ))}
        </div>
        <form className="de-lay-paste" onSubmit={(e) => { e.preventDefault(); applyList() }}>
          <input className="de-x-in" aria-label="Technique ids" placeholder="Paste ids: T1059, T1003.001" value={pasted} onChange={(e) => setPasted(e.target.value)} />
          <button type="submit" className={`de-cov-lens-b${scope === 'techniques' ? ' on' : ''}`} aria-pressed={scope === 'techniques'} disabled={!parseIds(pasted).length}>
            {scope === 'techniques' ? `Pasted list · ${asked.length}` : 'Answer for these'}
          </button>
        </form>
        {records.length > 0 && (
          <label className="de-lay-compare">
            <span className="x1-muted">Compare with</span>
            <select className="de-x-in" value={compareTo} onChange={(e) => setCompareTo(e.target.value)}>
              <option value="">No kept result</option>
              {records.map((r) => <option key={r.record_id} value={r.record_id}>Day 1 · {formatDateTime(r.recorded_at)}</option>)}
            </select>
          </label>
        )}
        {canSite && !denied && (
          <label className="de-lay-compare">
            <span className="x1-muted">Crown jewel</span>
            <select
              className="de-x-in" value={jewel} disabled={!Array.isArray(jewels) || !jewels.length}
              onChange={(e) => setJewel(e.target.value)}
            >
              <option value="">{jewels === null ? 'Reading the site…' : typeof jewels === 'string' ? 'Site not read' : jewels.length ? 'No crown jewel' : 'None declared'}</option>
              {Array.isArray(jewels) && jewels.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        )}
        <Emulate
          key={goal} className="btn ghost" goal={goal} skill="detection-evaluation" label="Evaluate this scope" queued="Evaluation queued"
          title="Run the MITRE analyst to evaluate this scope's detections layer by layer; any execute call waits for an approval"
        />
        <RunCampaign />
        <span className="de-note" role="status">{busy ? 'Reading every layer…' : ''}</span>
      </div>

      {error === LAYER_REFUSED ? <p className="de-lay-msg" role="status">{error}</p> : error && <p className="de-lay-err" role="alert">{error} <button type="button" className="x1-link" onClick={() => setTries(tries + 1)}>Retry</button></p>}

      {denied && <p className="de-lay-msg">{denied}</p>}
      {typeof jewels === 'string' && <p className="de-lay-msg">The crown jewels could not be listed: {jewels}</p>}

      {data && data.intel?.connected === false && <p className="de-lay-msg">{data.note}</p>}

      {/* Only the picked jewel's body: the last one stays in data while the next loads. */}
      {jewel && data?.crown_jewel?.name.toLowerCase() === jewel.toLowerCase() && <CrownJewelPaths body={data.crown_jewel} />}

      {data && data.techniques && (
        <LayerMap
          data={data} picked={picked} sel={sel} onSelect={setSel} onlyBy={onlyBy} onOnlyBy={setOnlyBy}
          footer={<p className="de-note">States are the server’s, from the newest compose emulation run in the last {data.window_days ?? 30} days that scored the technique; older runs are evidence. Measures count the whole scope, whichever tactics are shown; counts only, no percentage.</p>}
        >
          {data.emulation?.error && <p className="de-lay-err">{data.emulation.error}</p>}
          {data.emulation?.note && <p className="de-lay-msg">{data.emulation.note}</p>}
          {data.emulation?.blocks_not_read && <p className="de-lay-err">{data.emulation.blocks_not_read}</p>}
          {paths.length > 0 && <Paths paths={paths} />}
          {asides.length > 0 && <SetAside runs={asides} />}
          {data.comparison && <Comparison title={<>Now against Day 1 · {formatDateTime(data.comparison.older.recorded_at)}</>} counts={data.comparison.counts} moves={data.comparison.moves} />}
        </LayerMap>
      )}
    </div>
  )
}

/** The map by layer for one by-layer body: its measures, legend, grid and the picked cell or row. The
 * coverage view and an engagement's result both render through it; children sit above the legend. */
export function LayerMap({ data, picked, sel, onSelect, onlyBy, onOnlyBy, children, footer }: {
  data: ByLayer; picked: string[] | null; sel: Pick | null; onSelect: (p: Pick | null) => void
  onlyBy: string | null; onOnlyBy: (layer: string | null) => void; children?: ReactNode; footer?: ReactNode
}) {
  const layers = data.layers ?? []
  const shownTactics = (data.tactics ?? []).filter((t) => !picked || picked.includes(t))
  const rows = (data.techniques ?? []).filter((t) => shownTactics.includes(t.tactic))
  const pickedRow = sel ? layers.find((l) => l.layer === sel.layer) ?? null : null
  const pickedTech = sel?.technique ? rows.find((t) => t.technique === sel.technique) ?? null : null
  const m = data.measures
  return (
    <>
      {m && (
        <div className="de-lay-measures" role="group" aria-label="Measures">
          <span><b>{m.techniques}</b> techniques</span>
          <span><b>{m.validated.combined ?? 0}</b> validated by the layers together</span>
          {layers.filter((l) => l.kind !== 'combined').map((l) => (
            <span key={l.layer}><b>{m.validated[l.layer] ?? 0}</b> by {layerName(l.layer)}</span>
          ))}
          <span><b>{m.validated_by_one_layer}</b> by one layer only</span>
          <span><b>{m.present_never_validated}</b> present, never validated</span>
          <span><b>{m.not_observable}</b> not observable by any layer</span>
          {m.validated_on_tactic_labels && Object.values(m.validated_on_tactic_labels).some(Boolean) && (
            <span title="Validated with some step resting only on a finding that names the technique's tactic">
              On tactic labels alone:{layers.filter((l) => m.validated_on_tactic_labels![l.layer]).map((l, i) => (
                <Fragment key={l.layer}>{i ? ' ·' : ''} {layerName(l.layer)} <b>{m.validated_on_tactic_labels![l.layer]}</b></Fragment>
              ))}
            </span>
          )}
          {/* lift.loglm is loglm_lift: shown once, here. */}
          {m.lift && Object.keys(m.lift).length > 0 && (
            <span className="de-lay-lift">
              <span className="x1-muted">Lift, validated only with</span>
              {Object.entries(m.lift).map(([layer, n]) => (
                <button
                  key={layer} type="button" className={`de-cov-lens-b${onlyBy === layer ? ' on' : ''}`} aria-pressed={onlyBy === layer} disabled={!n}
                  title={(m.validated_only_by?.[layer] ?? []).join(', ') || undefined} onClick={() => onOnlyBy(onlyBy === layer ? null : layer)}
                >{layerName(layer)} <b>{n}</b>{layer === 'loglm' && m.loglm_lift_on_tactic_labels ? ` · ${m.loglm_lift_on_tactic_labels} on tactic labels` : ''}</button>
              ))}
            </span>
          )}
        </div>
      )}
      {m && onlyBy && (m.validated_only_by?.[onlyBy]?.length ?? 0) > 0 && (
        <p className="de-lay-msg">Validated only with {layerName(onlyBy)}: <span className="x1-mono">{m.validated_only_by![onlyBy].join(', ')}</span></p>
      )}
      {layers.some((l) => l.judged_real) && (
        <div className="de-lay-measures" role="group" aria-label="Judged real in the window">
          <span className="x1-muted">Judged real</span>
          {layers.filter((l) => l.judged_real).map((l) => (
            <span key={l.layer} title={l.judged_real!.reason}>{layerName(l.layer)}: <Judged j={l.judged_real!} /></span>
          ))}
        </div>
      )}
      {data.real_attempts && <RealSection s={data.real_attempts} />}
      {children}
      <div className="de-cov-legend">
        {(Object.keys(STATE) as LayerState[]).map((s) => (
          <span key={s}><span className={`de-lay-g ${s}`} aria-hidden="true">{STATE[s].glyph}</span>{STATE[s].label}</span>
        ))}
        {(Object.keys(MARK) as LayerMark[]).map((k) => (
          <span key={k}><span className="de-lay-mk" aria-hidden="true">{MARK[k].glyph}</span>{MARK[k].label}</span>
        ))}
      </div>
      {rows.length === 0
        ? <p className="de-note">No technique in this scope{picked ? ' under the tactics shown' : ''}.</p>
        : <Grid layers={layers} tactics={shownTactics} rows={rows} sel={sel} onSelect={onSelect} />}
      {pickedTech && sel && <CellPanel tech={pickedTech} layer={sel.layer} history={data.history} order={layers.map((l) => l.layer)} real={data.real_attempts} />}
      {!sel?.technique && pickedRow && <RowPanel row={pickedRow} />}
      {(data.unlabelled?.length ?? 0) > 0 && (
        <p className="de-note">Sources with findings in the window but no technique label, so no row: {data.unlabelled!.join(', ')}.</p>
      )}
      {(data.unresolved_findings ?? 0) > 0 && (
        <p className="de-note">{plural(data.unresolved_findings!, 'Elastic or Splunk finding')} in the window resolved to no SIEM rule, so they count on no row’s judged figure.</p>
      )}
      {footer}
    </>
  )
}

/** Layers down, techniques across under their tactics; the combined row last, as the server orders them. */
function Grid({ layers, tactics, rows, sel, onSelect }: { layers: CoverageLayer[]; tactics: string[]; rows: LayerTechnique[]; sel: Pick | null; onSelect: (p: Pick | null) => void }) {
  const byTactic = tactics.map((t) => ({ tactic: t, techs: rows.filter((r) => r.tactic === t) }))
  return (
    <div className="de-matrix-wrap de-lay-wrap">
      <table className="de-lay-grid">
        <thead>
          <tr>
            <th className="de-lay-corner" rowSpan={2}>Layer</th>
            {byTactic.map(({ tactic, techs }) => <th key={tactic} colSpan={techs.length} className="de-lay-tac" scope="colgroup">{tactic}</th>)}
          </tr>
          <tr>
            {byTactic.map(({ tactic, techs }) => (
              <Fragment key={tactic}>
                {techs.map((t, i) => {
                  const u = t.unknown?.steps ?? 0
                  const r = realTotal(t.real_attempts)
                  const title = [t.name, u ? unknownTitle(t) : '', r ? realTitle(t.real_attempts!) : ''].filter(Boolean).join(' · ')
                  return (
                    <th key={t.technique} scope="col" className={`de-lay-tech${i === 0 ? ' first' : ''}`} title={title}>
                      {t.technique}{u > 0 && <span className="de-lay-unk" aria-label={`(${plural(u, 'step')} not scored)`}>?{u}</span>}
                      {r > 0 && <span className="de-lay-real-n" aria-label={`(${plural(r, 'real attempt')})`}>r{r}</span>}
                    </th>
                  )
                })}
              </Fragment>
            ))}
          </tr>
        </thead>
        <tbody>
          {layers.map((l) => {
            const rowOn = sel?.layer === l.layer && !sel.technique
            return (
              <tr key={l.layer} className={l.kind === 'combined' ? 'combined' : undefined}>
                <th scope="row" className="de-lay-row">
                  <button type="button" className={`de-lay-rowb${rowOn ? ' on' : ''}`} aria-pressed={rowOn} onClick={() => onSelect(rowOn ? null : { layer: l.layer })}>
                    {layerName(l.layer)}{l.state === 'not_checked' && <span className="x1-muted"> · not checked</span>}
                  </button>
                </th>
                {byTactic.map(({ tactic, techs }) => (
                  <Fragment key={tactic}>
                    {techs.map((t, i) => {
                      const c = t.layers[l.layer]
                      const on = sel?.layer === l.layer && sel.technique === t.technique
                      return (
                        <td key={t.technique} className={i === 0 ? 'first' : undefined}>
                          {c && <LayerCellButton cell={c} on={on} label={`${t.technique} ${t.name}, ${layerName(l.layer)}`} onClick={() => onSelect(on ? null : { layer: l.layer, technique: t.technique })} />}
                        </td>
                      )
                    })}
                  </Fragment>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function LayerCellButton({ cell, on, label, onClick }: { cell: LayerCell; on: boolean; label: string; onClick: () => void }) {
  const words = [STATE[cell.state].label, ...(cell.marks ?? []).map((k) => MARK[k].label.toLowerCase()), ...(cell.counts ? [countsText(cell.counts)] : [])].join(', ')
  return (
    <button type="button" className={`de-cell de-lay-cell ${cell.state}${on ? ' on' : ''}`} aria-pressed={on} aria-label={`${label}: ${words}`} title={cell.reason ? `${words}: ${cell.reason}` : words} onClick={onClick}>
      <span aria-hidden="true">{STATE[cell.state].glyph}{(cell.marks ?? []).map((k) => <span key={k} className="de-lay-mk">{MARK[k].glyph}</span>)}</span>
    </button>
  )
}

const unknownTitle = (t: LayerTechnique) =>
  `${plural(t.unknown!.steps, 'step')} not scored: ${(t.unknown!.reasons ?? []).map((r) => `${r.technique}${r.host ? ` on ${r.host}` : ''}: ${r.reason}`).join('; ')}`

/** A run's link, or "restricted" when it ran on a Case the reader can't read. */
function RunLink({ run }: { run: LayerRunId & { engagement_id?: string } }) {
  if (run.engagement_id) return <Link className="de-link" to={`/detections?tab=engagements&engagement=${encodeURIComponent(run.engagement_id)}`}>Open engagement</Link>
  return run.run_id
    ? <Link className="de-link" to={`/workflows?run=${encodeURIComponent(run.run_id)}`}>Open run</Link>
    : <span className="x1-muted" title="It ran on a Case you can’t read: counted, not linked">restricted</span>
}

/** Each run's emulator reports that were never scored, with why, and its unfinished handles. */
function SetAside({ runs }: { runs: LayerSetAside[] }) {
  return (
    <div className="de-lay-msg" data-testid="coverage-layer-set-aside">
      Set aside by emulation runs, never scored:
      <ul className="de-lay-runs">
        {runs.map((r, i) => (
          <li key={r.run_id ?? r.engagement_id ?? `r${i}`}>
            {r.engagement_id
              ? <>Engagement · ended {formatDateTime(r.ended_at!)} · <RunLink run={{ run_id: null, engagement_id: r.engagement_id }} /></>
              : <>{formatDateTime(r.finished_at!)}{r.in_progress && ' (in progress)'} · <RunLink run={{ run_id: r.run_id ?? null, restricted: r.restricted }} /></>}
            {r.set_aside.map((a, j) => (
              <div key={j} className="x1-muted">
                <span className="x1-mono">{String(a.technique_id ?? 'no technique')}</span>{a.hostname ? ` on ${a.hostname}` : ''}: {a.reason}
              </div>
            ))}
            {r.unfinished.length > 0 && <div className="x1-muted">Unfinished: <span className="x1-mono">{r.unfinished.join(', ')}</span></div>}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** 4m 12s, 1h 3m, 45s: the time from a path's first step to its first credit. */
// An engagement path's steps and uncredited techniques shown before "show all".
const PATH_STEPS_SHOWN = 40
const UNCREDITED_SHOWN = 12

export const duration = (s: number) => {
  const sign = s < 0 ? '−' : ''
  const a = Math.abs(s)
  const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60), r = a % 60
  return sign + (h ? `${h}h ${m}m` : m ? `${m}m ${r}s` : `${r}s`)
}

/** A path's head: a run's finish and link, or an engagement's campaign (and its end, off its own result). */
function PathHead({ p, own }: { p: LayerPath; own: boolean }) {
  if (!p.engagement_id) return <div>{formatDateTime(p.finished_at!)}{p.in_progress && ' (in progress)'} · <RunLink run={{ run_id: p.run_id ?? null, restricted: p.restricted }} /></div>
  const campaign = p.campaign ? <>Campaign <span className="x1-mono">{p.campaign}</span></> : 'Steps naming no campaign'
  return <div>{!own && <>Engagement · ended {formatDateTime(p.ended_at!)} · <RunLink run={{ run_id: null, engagement_id: p.engagement_id }} /> · </>}{campaign}</div>
}

/** Each run's path: its steps in order of start, then how far it ran before a layer credited a step, which layer, and when.
 * An engagement's are one per campaign (own: on that engagement's result); a step with no technique is cited, never credited. */
export function Paths({ paths, own = false }: { paths: LayerPath[]; own?: boolean }) {
  // An engagement's path can hold thousands of steps: the first ones (through the first credit), then all on asking.
  // A run's path is listed whole, as before.
  const [open, setOpen] = useState<string[]>([])
  return (
    <div className="de-lay-msg" data-testid="coverage-layer-paths">
      {own ? 'Each campaign’s path, steps in order of start:' : 'Each emulation run’s path, steps in order of start:'}
      <ul className="de-lay-runs">
        {paths.map((p, i) => {
          const id = `${p.engagement_id}|${p.campaign ?? ''}`
          const all = !p.engagement_id || open.includes(id) || p.steps.length <= PATH_STEPS_SHOWN
          const shown = all ? p.steps : p.steps.slice(0, Math.max(PATH_STEPS_SHOWN, (p.first_step ?? 0) + 1))
          const uncredited = p.uncredited.map((u) => u.technique ?? 'no technique')
          return (
          <li key={p.run_id ?? `${p.engagement_id ?? ''}${p.campaign ?? ''}p${i}`} className="de-lay-path">
            <PathHead p={p} own={own} />
            <ol className="de-lay-steps">
              {shown.map((s, j) => {
                const kind = s.prevented ? 'prevented' : s.unknown !== undefined ? 'unknown' : s.layers?.length ? 'credited' : s.credit ? 'cited' : 'missed'
                const blocked = s.blocked?.length ? `, blocked (${s.blocked.map((b) => `${b.program ?? 'no program'} on ${b.device ?? 'no device'}: ${b.word ?? '—'}${b.matched ? `, ${b.matched}` : ''}`).join('; ')})` : ''
                const what = (kind === 'prevented' ? `prevented${s.unknown ? ` (${s.unknown})` : ''}` : kind === 'unknown' ? `unknown: ${s.unknown}` : kind === 'credited' ? s.layers!.map(layerName).join(', ')
                  : kind === 'cited' ? (s.cited?.length ? `${plural(s.cited.length, 'finding')} cited, not credited` : 'nothing cited') : 'no layer') + blocked
                const beside = (s.blocks_beside?.length ? ` · ${plural(s.blocks_beside.length, 'block')} beside it, not tied to this test` : '')
                  + (s.blocks_earlier?.length ? ` · its unknown line rests on ${plural(s.blocks_earlier.length, 'block')}${s.blocks_earlier.some((b) => b.matched) ? `: ${s.blocks_earlier.find((b) => b.matched)!.matched}` : ''}` : '')
                  + (s.blocks_read ? ` · ${readTitle(s.blocks_read)}` : '')
                const tech = s.technique ?? 'no technique'
                return (
                  <li
                    key={j} className={`de-lay-step ${kind}${j === p.first_step ? ' first' : ''}`}
                    title={`${tech}${s.host ? ` on ${s.host}` : ''}${s.started_at ? `, started ${formatDateTime(s.started_at)}` : ', no start time'}: ${what}${s.cited?.length ? ` (${s.cited.join(', ')})` : ''}${beside}`}
                  >
                    <span className="x1-mono">{tech}</span>
                    <span className="de-lay-step-w">{kind === 'prevented' ? `${STATE.prevented.glyph} prevented` : kind === 'unknown' ? '? unknown' : kind === 'credited' && s.blocked?.length ? `${s.layers!.map(layerName).join(', ')}, blocked` : what}</span>
                  </li>
                )
              })}
              {shown.length < p.steps.length && (
                <li><button type="button" className="x1-link" onClick={() => setOpen([...open, id])}>+{p.steps.length - shown.length} more · show all {p.steps.length}</button></li>
              )}
            </ol>
            <div className="x1-muted">
              {p.seen
                ? <>First seen after {plural(p.depth!, 'unseen step')} by <b className="de-lay-mark">{p.first_layers.map(layerName).join(', ')}</b>
                  {' · '}{p.seconds_to_first !== null ? `${duration(p.seconds_to_first)} from the first step` : `time not read: ${p.time_not_read}`}</>
                : <>Unseen: no layer credited any of its {plural(p.scored, 'scored step')}.</>}
              {p.seen && uncredited.length > 0 && <> · Uncredited: <span className="x1-mono">{(all ? uncredited : uncredited.slice(0, UNCREDITED_SHOWN)).join(', ')}</span>{!all && uncredited.length > UNCREDITED_SHOWN && ` +${uncredited.length - UNCREDITED_SHOWN}`}</>}
            </div>
            {p.not_checked && (
              <div className="x1-muted">Not checked, so credit nothing here: {Object.entries(p.not_checked).map(([l, r]) => `${layerName(l)} (${r})`).join('; ')}</div>
            )}
          </li>
          )
        })}
      </ul>
    </div>
  )
}

/** One by-layer read against another (the live read against an older kept record, or two engagements):
 * the counts, and each moved cell by kind. */
export function Comparison({ title, counts, moves: allMoves, children, after }: {
  title: ReactNode; counts: LayerComparison['counts']; moves: LayerComparison['moves']; children?: ReactNode; after?: ReactNode
}) {
  // A record kept before any run can differ in hundreds of cells: the first few per kind, then all on asking.
  const [open, setOpen] = useState<LayerMoveKind[]>([])
  return (
    <div className="de-cov-detail" data-testid="coverage-layer-comparison">
      <b>{title}</b>
      {children}
      <div className="de-lay-measures">
        {MOVES.map((k) => <span key={k.kind}><b>{counts[k.kind] ?? 0}</b> {k.label.toLowerCase()}</span>)}
        <span><b>{counts.unchanged}</b> unchanged</span>
        <span><b>{counts.not_compared}</b> scored on neither side</span>
      </div>
      {allMoves.length === 0 && <span className="x1-muted">No cell moved.</span>}
      {MOVES.map((k) => {
        const moves = allMoves.filter((mv) => mv.kind === k.kind)
        const all = open.includes(k.kind)
        return moves.length > 0 && (
          <div key={k.kind}>
            <span className="x1-muted">{k.label} · {moves.length}</span>
            <ul className="de-lay-runs">
              {(all ? moves : moves.slice(0, MOVES_SHOWN)).map((mv) => (
                <li key={`${mv.technique}-${mv.layer}`}>
                  <span className="x1-mono">{mv.technique}</span> {mv.name ?? ''} · {layerName(mv.layer)}: {stateWord(mv.before)} → {stateWord(mv.after)}
                </li>
              ))}
            </ul>
            {moves.length > MOVES_SHOWN && (
              <button type="button" className="x1-link" onClick={() => setOpen(all ? open.filter((x) => x !== k.kind) : [...open, k.kind])}>
                {all ? 'Show fewer' : `Show all ${moves.length}`}
              </button>
            )}
          </div>
        )
      })}
      {after}
    </div>
  )
}

function RunLine({ run }: { run: LayerRun }) {
  return (
    <li>
      {formatDateTime(run.finished_at ?? run.ended_at!)} · {run.hosts.length ? run.hosts.join(', ') : 'no host named'} · {run.steps_caught} of {plural(run.steps_run, 'step')} caught ·{' '}
      <RunLink run={run} />
    </li>
  )
}

function CellPanel({ tech, layer, history, order, real }: { tech: LayerTechnique; layer: string; history?: LayerHistory; order: string[]; real?: RealAttemptsSection }) {
  const cell = tech.layers[layer]
  if (!cell) return null
  const ev = cell.evidence ?? {}
  const older = ev.older_runs ?? []
  const restricted = [ev.newest_run, ...older].filter((r) => r?.restricted).length
  return (
    <div className="de-cov-detail" data-testid="coverage-layer-cell">
      <div className="de-cov-detail-head">
        <b>
          {tech.name} <span className="x1-mono x1-muted">{tech.technique}</span> · {layerName(layer)} ·{' '}
          <span className={`de-lay-g ${cell.state}`} aria-hidden="true">{STATE[cell.state].glyph}</span> {STATE[cell.state].label}
          {(cell.marks ?? []).map((k) => <span key={k} className="de-lay-mark"> · {MARK[k].glyph} {MARK[k].label}</span>)}
        </b>
        <Emulate key={`${tech.technique}-${layer}`} className="btn ghost" goal={`Emulate ${tech.technique} (${tech.name}) on a listed host and report which detection layers caught it. By layer, ${layerName(layer)} reads ${STATE[cell.state].label.toLowerCase()}.`} />
      </div>
      {cell.reason && <span className="x1-muted">Not checked: {cell.reason}</span>}
      {cell.counts && <span>{countsText(cell.counts)} in the newest run.</span>}
      {ev.rules && (ev.rules.length
        ? (
          <table className="de-cov-siems">
            <thead><tr><th>Rule</th><th>Runs</th><th>Sees</th><th>Caught</th></tr></thead>
            <tbody>
              {ev.rules.map((r) => (
                <tr key={r.rule_id}>
                  <td><Link className="de-link" to={ruleHref(r.rule_id)}>{r.name}</Link></td>
                  <td className={r.runs === 'fail' ? 'failing' : r.runs === 'pass' ? 'proven' : undefined}>{r.runs ?? '—'}</td>
                  <td className={r.sees === 'fail' ? 'failing' : r.sees === 'pass' ? 'proven' : undefined}>{r.sees ?? '—'}</td>
                  <td className={r.stale ? 'stale' : undefined}>{r.caught ? `${r.stale ? 'caught, stale' : r.caught}${r.shadow ? ' (shadow)' : ''}${r.caught_at ? ` · ${formatDateTime(r.caught_at)}` : ''}` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )
        : <span className="x1-muted">No active rule in {layerName(layer)} declares it.</span>)}
      {ev.blind_spot && <span>Blind spot: <span className="x1-mono">{ev.blind_spot.join(', ')}</span></span>}
      {ev.labelled !== undefined && <span>{plural(ev.labelled, 'finding')} labelled with it in the window.</span>}
      {ev.loglm_flags !== undefined && <span>{plural(ev.loglm_flags, 'LogLM flag')} on it in the window.</span>}
      {ev.newest_run
        ? <div><span className="x1-muted">Newest run</span><ul className="de-lay-runs"><RunLine run={ev.newest_run} /></ul></div>
        : cell.state !== 'not_checked' && <span className="x1-muted">No emulation run in the window scored it.</span>}
      {older.length > 0 && <div><span className="x1-muted">Older runs · {older.length}</span><ul className="de-lay-runs">{older.map((r, i) => <RunLine key={r.run_id ?? `r${i}`} run={r} />)}</ul></div>}
      {restricted > 0 && <span className="x1-muted">{plural(restricted, 'run')} on a Case you can’t read: counted, not linked.</span>}
      {(tech.unknown?.steps ?? 0) > 0 && (
        <div>
          <span className="x1-muted">
            Not scored · {plural(tech.unknown!.steps, 'step')} scored unknown in the newest run that tried it{tech.unknown!.in_progress && ' (in progress)'}{(tech.unknown!.reasons ?? []).some((r) => r.combined || r.combined_only) ? '' : ', counted toward nothing'} ·{' '}
            <RunLink run={{ run_id: tech.unknown!.run_id ?? null, restricted: tech.unknown!.restricted, engagement_id: tech.unknown!.engagement_id }} />
          </span>
          <ul className="de-lay-runs">
            {(tech.unknown!.reasons ?? []).map((r, i) => (
              <li key={i}>
                <span className="x1-mono">{r.technique}</span>{r.host ? ` on ${r.host}` : ''}: {r.reason}
                {r.combined === 'prevented' && <> · <span className="de-lay-g prevented" aria-hidden="true">{STATE.prevented.glyph}</span> <b>prevented</b> on the layers together{r.means ? `: ${r.means}` : ''}</>}
                {r.combined_only && <span className="x1-muted"> · not checked on the layers together only; its layers still score it</span>}
                <BlockLines b={r} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {tech.real_attempts && <RealDetail key={tech.technique} technique={tech.technique} r={tech.real_attempts} section={real} />}
      {history && <TechHistory tech={tech} history={history} order={order} />}
    </div>
  )
}

/** The technique's state per layer in each kept record, newest first; — where a record had no such cell. */
function TechHistory({ tech, history, order }: { tech: LayerTechnique; history: LayerHistory; order: string[] }) {
  const row = history.techniques.find((t) => t.technique === tech.technique)
  if (!history.records.length) return <span className="x1-muted">History: no kept Day 1 record has a map by layer.</span>
  // The view's row order, then any layer only a kept record had.
  const kept = Object.keys(row?.states ?? {})
  const layers = [...order.filter((l) => kept.includes(l)), ...kept.filter((l) => !order.includes(l))]
  return (
    <div data-testid="coverage-layer-history">
      <span className="x1-muted">History · {plural(history.records.length, 'kept Day 1 record')}, newest first</span>
      <ul className="de-lay-runs">
        {history.records.map((rec, i) => (
          <li key={rec.record_id} className="de-lay-hist">
            <span className="x1-mono">{formatDateTime(rec.recorded_at)}</span>
            {layers.length === 0 && <span className="x1-muted">—</span>}
            {layers.map((l) => {
              const st = row!.states[l][i]
              return (
                <span key={l} title={stateWord(st)}>
                  {layerName(l)} {st ? <span className={`de-lay-g ${st}`} aria-label={STATE[st].label}>{STATE[st].glyph}</span> : <span className="x1-muted" aria-label="no cell">—</span>}
                </span>
              )
            })}
          </li>
        ))}
      </ul>
    </div>
  )
}

function RowPanel({ row }: { row: CoverageLayer }) {
  return (
    <div className="de-cov-detail" data-testid="coverage-layer-row">
      <b>{layerName(row.layer)}{row.state === 'not_checked' && ' · Not checked'}</b>
      <span>{row.reads}</span>
      {row.rules !== undefined && <span>{plural(row.rules, 'active rule')}.</span>}
      {row.observable && <span>{row.observable}</span>}
      {row.reason && <span className="x1-muted">Not checked: {row.reason}</span>}
      {row.judged_real && <JudgedDetail j={row.judged_real} />}
    </div>
  )
}

/** "N of M judged real", with unknown (under the judged minimum) and not checked shown. */
function Judged({ j }: { j: LayerJudged }) {
  if (j.result === 'not_checked') return <span className="x1-muted">not checked</span>
  return (
    <>
      <b>{j.real}</b> of <b>{j.judged}</b> judged real
      {j.result === 'unknown' && <span className="x1-muted"> · unknown</span>}
    </>
  )
}

function JudgedDetail({ j }: { j: LayerJudged }) {
  if (j.result === 'not_checked') return <span className="x1-muted">Judged real not checked: {j.reason}</span>
  return (
    <span>
      <Judged j={j} /> · {j.not_real} not real · by a person {j.person}, by an agent {j.agent} · {plural(j.findings ?? 0, 'finding')} in the window
      {(j.emulation ?? 0) > 0 && <>, {j.emulation} raised by emulation counted apart</>}
      {j.result === 'unknown' && <span className="x1-muted"> · fewer than 20 judged</span>}
    </span>
  )
}

// Real attempts (#7654): what happened when somebody really tried, from closed cases that concluded real.
// Beside the cells, never in a state, validated or prevented; every count and note is the server's.
const REAL: { key: RealResult; label: string }[] = [
  { key: 'blocked', label: 'Blocked' },
  { key: 'reached', label: 'Reached' },
  { key: 'no_result', label: 'No result recorded' },
]
type RealCounts = Exclude<RealAttempts, { result: 'not_checked' }>
const realCounts = (r?: RealAttempts): RealCounts | null => (r && !('result' in r) ? r : null)
/** Any real attempt on a row; not checked counts as none here (the detail says why). */
const realTotal = (r?: RealAttempts) => { const c = realCounts(r); return c ? c.blocked + c.reached + c.no_result : 0 }
const realTitle = (r: RealAttempts) => { const c = realCounts(r)!; return `real attempts: ${REAL.map((k) => `${c[k.key]} ${k.label.toLowerCase()}`).join(', ')}` }
const parentOf = (t: string) => t.split('.')[0]

/** The section's window, what no row in scope places, and the server's notes, beside the judged-real summary. */
function RealSection({ s }: { s: RealAttemptsSection }) {
  return (
    <div className="de-lay-msg" data-testid="coverage-real-attempts">
      <div className="de-lay-measures" role="group" aria-label="Real attempts">
        <span className="x1-muted">Real attempts · closed cases that concluded real, last {s.window_days} days</span>
        {'result' in s
          ? <span className="x1-muted">Not checked: {s.reason ?? 'no reason given'}</span>
          : <span>Placed on no technique in scope: {REAL.map((k, i) => <Fragment key={k.key}>{i ? ', ' : ''}<b>{s.unplaced[k.key]}</b> {k.label.toLowerCase()}</Fragment>)}</span>}
      </div>
      {!('result' in s) && <ul className="de-lay-runs x1-muted">{s.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
    </div>
  )
}

/** A technique's real attempts, apart from its emulated steps: three counts, each opening its alert lines. */
function RealDetail({ technique, r, section }: { technique: string; r: RealAttempts; section?: RealAttemptsSection }) {
  const [open, setOpen] = useState<RealResult | null>(null)
  const c = realCounts(r)
  const days = section?.window_days
  return (
    <div className="de-lay-real" data-testid="coverage-layer-real">
      <span className="de-lay-mark">Real attempts{days ? `, last ${days} days` : ''} · not emulation: alerts on closed cases that concluded real</span>
      {!c
        ? <span className="x1-muted">Not checked: {(r as { reason: string | null }).reason ?? 'no reason given'}</span>
        : (
          <>
            <div className="de-lay-lift" role="group" aria-label="Real attempts by result">
              {REAL.map((k) => (
                <button
                  key={k.key} type="button" className={`de-cov-lens-b${open === k.key ? ' on' : ''}`} aria-pressed={open === k.key} aria-expanded={open === k.key}
                  disabled={!c[k.key]} onClick={() => setOpen(open === k.key ? null : k.key)}
                >{k.label} <b>{c[k.key]}</b></button>
              ))}
              {c.shared > 0 && <span className="x1-muted">{c.shared} shared with another technique</span>}
            </div>
            {open && (
              <ul className="de-lay-runs">
                {c.alerts.filter((a) => a.result === open).map((a, i) => <RealLine key={a.finding_id ?? `r${i}`} a={a} technique={technique} />)}
              </ul>
            )}
            {section && !('result' in section) && <ul className="de-lay-runs x1-muted">{section.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
          </>
        )}
    </div>
  )
}

/** One alert: its id (to the alert), its case (to the case), the outcome word and time; restricted ones unlinked. */
function RealLine({ a, technique }: { a: RealAttemptLine; technique: string }) {
  const others = a.techniques.filter((t) => parentOf(t) !== parentOf(technique))
  return (
    <li className="de-lay-block">
      {a.restricted || !a.finding_id || !a.case_id
        ? <span className="x1-muted">On a case you cannot read</span>
        : <>
          <Link className="de-link x1-mono" to={`/overview?alert=${encodeURIComponent(a.finding_id)}`}>{a.finding_id}</Link>
          {' · case '}<Link className="de-link x1-mono" to={`/cases?case=${encodeURIComponent(a.case_id)}`}>{a.case_id}</Link>
        </>}
      {' · '}{closureLabel(a.outcome)}{' · '}<UtcTime at={a.at} utc fallback="no time" />
      {a.shared && <> · <b>shared</b>{others.length > 0 && <>, also <span className="x1-mono">{others.join(', ')}</span></>}</>}
      {a.blocked?.length ? <BlockLines b={{ blocked: a.blocked.map((x) => ({ ...x, kind: null })) }} /> : null}
    </li>
  )
}
