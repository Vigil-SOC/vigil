import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { spanText } from '../../shared/duration'
import { InfoTip } from '../../shared/InfoTip'
import api from '../../services/api'
import type { ToolRecord, WorkflowTools } from './supervisoryTypes'

const KIND_WORD: Record<string, string> = {
  investigate: 'Investigation',
  hunt: 'Threat hunt',
  root_cause: 'Root-cause trace',
  compose: 'Workflow',
}

/** GET /supervisory/tool-record, under platform.read rather than the page's ai_autonomy.read. */
function useToolRecord(allowed: boolean) {
  const [data, setData] = useState<ToolRecord | null>(null)
  const [failed, setFailed] = useState(false)
  const gen = useRef(0)
  const load = useCallback(() => {
    if (!allowed) return
    const mine = ++gen.current
    setFailed(false)
    api.get<ToolRecord>('/supervisory/tool-record').then(
      (r) => {
        if (mine !== gen.current) return
        if (Array.isArray(r.data?.workflows)) setData(r.data)
        else setFailed(true)
      },
      () => { if (mine === gen.current) setFailed(true) },
    )
  }, [allowed])
  useEffect(load, [load])
  return { data, failed, reload: load }
}

const num = (n: number | null) => (n === null ? '—' : String(n))
const median = (ms: number | null) => (ms === null ? '—' : ms < 50 ? '<0.1 s' : spanText(ms / 1000))

function Workflow({ w, earlyTurns }: { w: WorkflowTools; earlyTurns: number }) {
  const phased = w.kind === 'compose'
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
                <th>Tool</th><th>Need</th><th>Held</th><th>Calls</th><th>Failed</th><th>Cited</th><th>Median time</th>
              </tr>
            </thead>
            <tbody>
              {w.tools.map((t) => (
                <tr key={`${t.phase ?? ''}/${t.tool}`}>
                  {phased && <td className="spv-mono">{t.phase ?? '—'}</td>}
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
  const { hasPermission } = useAuth()
  const allowed = hasPermission('platform.read')
  const { data, failed, reload } = useToolRecord(allowed)
  return (
    <section className="spv-card spv-side" aria-label="Tool record">
      <div className="spv-row">
        <h3>Tool record {data && <span className="spv-quiet">· {data.days} days</span>}</h3>
        <InfoTip
          label="How the tool record is counted"
          source="The agent ledger of each investigation, hunt, root-cause trace and workflow run that answered, as the run judge reads them: not removed, and not on sample or probe data."
          calculation="Held: runs whose own frames offered the tool. Calls and failed: the model's own calls (failed is any call not served). Cited: served calls the run's review cited; only investigations write one, so it is — for the rest. Median time: the calls' median duration. Early lookups: calls in the first turns, by the kind of the opening entity key whose value is one of the call's arguments."
          limit="Vigil's own bookkeeping tools (the hypothesis record, the playbook loader, answer tools) are left out. Need is the capability the tool's binding answers now."
          align="end"
        />
      </div>
      {!allowed && <p className="spv-quiet">Reading the tool record needs platform.read.</p>}
      {allowed && !data && !failed && <p className="spv-quiet">Loading…</p>}
      {allowed && failed && (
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
