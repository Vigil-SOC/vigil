import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { spanText } from '../../shared/duration'
import { InfoTip } from '../../shared/InfoTip'
import api from '../../services/api'
import { refusalOf } from '../../shared/decisionOffer'
import type { PhaseStanding, ToolRecord, WorkflowTools } from './supervisoryTypes'

const KIND_WORD: Record<string, string> = {
  investigate: 'Investigation',
  hunt: 'Threat hunt',
  root_cause: 'Root-cause trace',
  compose: 'Workflow',
}

/** GET /supervisory/tool-record, under its own gate rather than the page's. */
function useToolRecord(allowed: boolean) {
  const { refreshUser } = useAuth()
  const [data, setData] = useState<ToolRecord | null>(null)
  const [failed, setFailed] = useState(false)
  const [refused, setRefused] = useState(false)
  const gen = useRef(0)
  const load = useCallback(() => {
    if (!allowed) return
    const mine = ++gen.current
    setFailed(false)
    api.get<ToolRecord>('/supervisory/tool-record').then(
      (r) => {
        if (mine !== gen.current) return
        setRefused(false)
        if (Array.isArray(r.data?.workflows)) setData(r.data)
        else setFailed(true)
      },
      (e) => {
        if (mine !== gen.current) return
        // refused: never "No answered runs"; the re-read takes the section's read away
        if (refusalOf(e) === 'permission') { void refreshUser(); setRefused(true); setData(null) } else setFailed(true)
      },
    )
  }, [allowed, refreshUser])
  useEffect(load, [load])
  return { data, failed, refused, reload: load }
}

const num = (n: number | null) => (n === null ? '—' : String(n))
const median = (ms: number | null) => (ms === null ? '—' : ms < 50 ? '<0.1 s' : spanText(ms / 1000))

const DAY = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric' })
const STATE_WORD: Record<PhaseStanding['state'], [string, string]> = {
  promoted: ['Promoted', 'good'],
  suggested: ['Suggested', 'muted'],
  demoted: ['Demoted', 'poor'],
  not_judged: ['Not judged', 'muted'],
  none: ['No repeated reads', 'muted'],
}
const perRun = (n: number | null | undefined) => (n == null ? '—' : String(n))

/** A Phase's procedure standing: state, who and when, and a promotion's counts. */
function Standing({ s }: { s: PhaseStanding | undefined }) {
  if (!s) return <span className="spv-quiet">—</span>
  const [word, tone] = STATE_WORD[s.state] ?? [s.state, 'muted']
  const at = s.at ? new Date(s.at) : null
  const when = at && !Number.isNaN(at.getTime()) ? ` · ${DAY.format(at)}` : ''
  return (
    <div className="spv-standing">
      <span>
        <span className={`spv-outcome ${tone}`}>{word}</span>
        {s.state === 'not_judged' && s.reason && <span className="spv-quiet"> · {s.reason}</span>}
        {s.by && <span className="spv-quiet"> · by {s.by}{when}</span>}
      </span>
      {(s.state === 'promoted' || s.state === 'demoted') && (
        s.promoted_runs == null ? (
          <span className="spv-quiet">Runs not counted</span>
        ) : (
          <>
            {/* U+2011: "hand-backs" does not break at its hyphen. */}
            <span className="spv-note">
              <span className="spv-nw">{s.promoted_runs} promoted run{s.promoted_runs === 1 ? '' : 's'}</span> ·{' '}
              <span className="spv-nw">{s.hand_backs} hand‑back{s.hand_backs === 1 ? '' : 's'}</span>
            </span>
            <span className="spv-note">
              Agent calls per run <span className="spv-nw">{perRun(s.calls_before)} → {perRun(s.calls_after)}</span>
            </span>
            <span className="spv-note">{s.no_other_call} with no other call</span>
          </>
        )
      )}
    </div>
  )
}

function Workflow({ w, earlyTurns }: { w: WorkflowTools; earlyTurns: number }) {
  const phased = w.kind === 'compose'
  const standing = (phase: string | null) => (phase == null ? undefined : w.standings?.[phase] ?? w.standings?.['*'])
  // The standing cell spans each Phase's rows: rows come sorted by Phase.
  const span = (i: number) => {
    const phase = w.tools[i].phase
    if (i > 0 && w.tools[i - 1].phase === phase) return 0
    let n = 1
    while (i + n < w.tools.length && w.tools[i + n].phase === phase) n++
    return n
  }
  return (
    <div className="spv-tool-wf">
      <div className="spv-row">
        <span className="spv-strong">{w.name || w.workflow_id}</span>
        <span className="spv-quiet">{KIND_WORD[w.kind] ?? w.kind} · {w.runs} run{w.runs === 1 ? '' : 's'}</span>
      </div>
      {w.tools.length === 0 ? (
        <span className="spv-note">No tool offered or called.</span>
      ) : (
        <div className="spv-tbl-wrap">
          <table className="spv-tbl">
            <thead>
              <tr>
                {phased && <th>Phase</th>}
                {phased && <th>Standing</th>}
                <th>Tool</th><th>Need</th><th>Held</th><th>Calls</th><th>Failed</th><th>Cited</th><th>Median time</th>
              </tr>
            </thead>
            <tbody>
              {w.tools.map((t, i) => (
                <tr key={`${t.phase ?? ''}/${t.tool}`}>
                  {phased && <td className="spv-mono">{t.phase ?? '—'}</td>}
                  {phased && span(i) > 0 && (
                    <td rowSpan={span(i)} className="spv-standing-cell"><Standing s={standing(t.phase)} /></td>
                  )}
                  <td className="spv-mono">{t.tool}</td>
                  <td className="spv-mono">{t.need === t.tool ? '—' : t.need}</td>
                  <td className="spv-mono">{t.held}</td>
                  <td className="spv-mono">{t.calls}</td>
                  <td className="spv-mono">{t.failed}</td>
                  <td className="spv-mono">{num(t.cited)}</td>
                  <td className="spv-mono">{median(t.median_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <span className="spv-sub">Early lookups · turns 1–{earlyTurns}</span>
      {w.early.length === 0 ? (
        <span className="spv-note">No calls in turns 1–{earlyTurns}.</span>
      ) : (
        <div className="spv-tbl-wrap">
          <table className="spv-tbl">
            <thead><tr><th>Tool</th><th>Entity kind</th><th>Calls</th><th>Runs</th></tr></thead>
            <tbody>
              {w.early.map((e) => (
                <tr key={`${e.tool}/${e.entity_kind ?? ''}`}>
                  <td className="spv-mono">{e.tool}</td>
                  <td>{e.entity_kind ?? <span className="spv-quiet">no kind</span>}</td>
                  <td className="spv-mono">{e.calls}</td>
                  <td className="spv-mono">{e.runs}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** Each workflow's tools: held, called, failed, cited and time. Independent of the supervisory model's state. */
export function ToolRecordSection() {
  const { can } = useAuth()
  const allowed = can('get /api/supervisory/tool-record')
  const { data, failed, refused, reload } = useToolRecord(allowed)
  const shown = allowed && !refused
  return (
    <section className="spv-card spv-side" aria-label="Tool record">
      <div className="spv-row">
        <h3>Tool record {data && <span className="spv-quiet">· {data.days} days</span>}</h3>
        <InfoTip
          label="How the tool record is counted"
          source="The agent ledger of each investigation, hunt, root-cause trace and workflow run that answered, as the run judge reads them: not removed, and not on sample or probe data."
          calculation="Held: runs whose own frames offered the tool. Calls and failed: the model's own calls (failed is any call not served); calls a Phase's procedure made are not the model's and are left out. Standing (workflows): whether the Phase's repeated reads are suggested, promoted or demoted, by whom and when, or why the procedures check did not judge it; for a promotion, its runs and hand-backs, the agent's own calls per run before it and during it, and its runs in which the agent made no call. Cited: served calls the run's review cited; only investigations write one, so it is — for the rest. Median time: the calls' median duration. Early lookups: calls in the first turns, by the kind of the opening entity key whose value is one of the call's arguments."
          limit="Vigil's own bookkeeping tools (the hypothesis record, the playbook loader, answer tools) are left out. Need is the capability the tool's binding answers now."
          align="end"
        />
      </div>
      {refused && <p className="spv-quiet" role="status">The tool record is not shown: your role can’t read it.</p>}
      {!allowed && !refused && <p className="spv-quiet">Reading the tool record needs access to read platform settings.</p>}
      {shown && !data && !failed && <p className="spv-quiet">Loading…</p>}
      {shown && failed && (
        <p className="spv-status-warn" role="alert">
          Couldn't read the tool record ·{' '}
          <button type="button" className="spv-link" onClick={reload}>Retry</button>
        </p>
      )}
      {data && data.workflows.length === 0 && <p className="spv-quiet">No answered runs in the last {data.days} days.</p>}
      {data?.workflows.map((w) => <Workflow key={`${w.kind}/${w.workflow_id}`} w={w} earlyTurns={data.early_turns} />)}
    </section>
  )
}
