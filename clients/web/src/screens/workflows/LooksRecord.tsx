import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { workflowApi, type HuntShape, type LooksRecord as Record_, type LooksStakes } from '../../services/api'
import { UtcTime } from '../../shared/UtcTime'
import { errMsg } from './runRead'

const STAKES_WORDS: Record<LooksStakes, string> = {
  crown_jewel: 'Crown jewel',
  path_to_crown_jewel: 'Path to a crown jewel',
  critical_case: 'Critical Case',
  none: 'Nothing at stake',
}
const SHAPE_WORDS: Record<HuntShape, string> = { queue: 'Queue of hunts', one_agent: 'One agent', wide_hunt: 'Wide hunt' }
const SHOWN = 10

const stakesWords = (reason: LooksStakes | null) => (reason ? STAKES_WORDS[reason] : 'Not worked out')
const ofText = (n: number, of: number) => (of ? `${n} of ${of}` : '—')
type Hunt = Record_['groups'][number]
const looksWords = (n: number | null) => `${n ?? '?'} look${n === 1 ? '' : 's'}`
// What was suggested and started, by shape (#7635): looks for one agent, parts for a wide hunt.
const suggestedWords = (g: Hunt) =>
  !g.shape ? (g.suggested ? looksWords(g.suggested) : '—') : g.shape === 'one_agent' ? `One agent, ${looksWords(g.suggested)}` : SHAPE_WORDS[g.shape]
const startedWords = (g: Hunt) =>
  g.started == null ? '—' : g.started_shape === 'wide_hunt' ? `Wide hunt, ${g.started} part${g.started === 1 ? '' : 's'}` : `One agent, ${looksWords(g.started)}`
const titleCase = (s: string) => s.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())

/** The site's record of looks (#7613): per stakes reason, how often extra looks paid; per shape (#7635) and per hunt, suggested vs started. */
export function LooksRecordPanel() {
  const [record, setRecord] = useState<Record_ | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [all, setAll] = useState(false)
  useEffect(() => {
    let live = true
    workflowApi.looksRecord().then((r) => { if (live) setRecord(r.data) }, (e) => { if (live) setError(errMsg(e)) })
    return () => { live = false }
  }, [])
  if (error) return <p className="muted text-[12.5px] mb-3">Couldn’t read the record of looks: {error}</p>
  if (!record) return null
  const reasons = record.reasons.filter((r) => r.hunts > 0)
  const shapes = (record.shapes ?? []).filter((r) => r.suggested > 0 || r.started > 0)
  const hunts = all ? record.groups : record.groups.slice(0, SHOWN)
  return (
    <section className="flex flex-col gap-2 mb-4" aria-label="Record of looks">
      <h3 className="m-0 text-[13px] leading-[1.35] text-tx" style={{ fontWeight: 650 }}>Record of looks</h3>
      <p className="m-0 text-[12px] leading-[1.45] text-tx-3">
        How often a later look added a finding no earlier look had, by what was at stake, across every hunt at this site. Followed: started the suggested number of looks, or the suggested shape. A wide hunt’s parts count with it, not as hunts; Not covered counts what its run page lists as not covered. A suggestion quotes this site’s own rate once {record.floor} hunts of a kind ran two or more looks.
      </p>
      {reasons.length === 0 ? (
        <p className="m-0 text-[12.5px] text-tx-3">No hunt has started since looks were suggested.</p>
      ) : (
        <div className="table-wrap">
          <table className="tbl">
            <thead><tr><th>Stakes</th><th>Hunts</th><th>Followed</th><th>2+ looks</th><th>Look 2 added</th><th>Look 3 added</th><th>Per added finding</th></tr></thead>
            <tbody>
              {reasons.map((r) => (
                <tr key={r.reason}>
                  <td>{STAKES_WORDS[r.reason]}</td>
                  <td className="mono">{r.hunts}</td>
                  <td className="mono">{ofText(r.followed, r.hunts)}</td>
                  <td className="mono">{r.groups}</td>
                  <td className="mono">{ofText(r.look2_added, r.groups)}</td>
                  <td className="mono">{ofText(r.look3_added, r.look3_groups)}</td>
                  <td className="mono">{r.cost_per_added_usd === null ? '—' : `$${r.cost_per_added_usd.toFixed(2)}`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {shapes.length > 0 && (
        <div className="table-wrap">
          <table className="tbl" aria-label="Record by shape">
            <thead><tr><th>Shape</th><th>Suggested</th><th>Followed</th><th>Overridden</th><th>Started</th><th>Cost</th><th>Wall time</th><th>Not covered</th></tr></thead>
            <tbody>
              {shapes.map((r) => (
                <tr key={r.shape}>
                  <td>{SHAPE_WORDS[r.shape]}</td>
                  <td className="mono">{r.suggested}</td>
                  <td className="mono">{ofText(r.followed, r.suggested)}</td>
                  <td className="mono">{r.overridden}</td>
                  <td className="mono">{r.started}</td>
                  <td className="mono">{r.started ? `$${r.cost_usd.toFixed(2)}` : '—'}</td>
                  <td className="mono">{r.started ? `${Math.round(r.wall_minutes)} min` : '—'}</td>
                  <td className="mono">{r.not_covered ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {record.groups.length > 0 && (
        <div className="table-wrap">
          <table className="tbl">
            <thead><tr><th>Started (UTC)</th><th>Case</th><th>Stakes</th><th>Suggested</th><th>Started</th><th>What each look added</th><th>Not covered</th><th>Person’s close</th></tr></thead>
            <tbody>
              {hunts.map((g) => (
                <tr key={g.run_id}>
                  <td className="mono"><Link to={`/workflows?run=${encodeURIComponent(g.run_id)}`}><UtcTime at={g.started_at} /></Link></td>
                  <td className="mono">{g.case_id ?? '—'}</td>
                  <td>{stakesWords(g.reason)}</td>
                  <td>{suggestedWords(g)}</td>
                  <td>{startedWords(g)}</td>
                  <td className="whitespace-normal" style={{ minWidth: '16ch' }}>
                    {g.started_shape === 'wide_hunt'
                      ? '—'
                      : g.looks.length < 2
                      ? 'One look'
                      : g.looks.map((l) => `Look ${l.look ?? '?'}: ${l.added ? `added ${l.added}` : l.status === 'completed' ? 'nothing new' : titleCase(l.status)}`).join(' · ')}
                  </td>
                  <td className="mono">{g.not_covered ?? '—'}</td>
                  <td>{g.person_close ? titleCase(g.person_close.category) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {record.groups.length > SHOWN && (
        <div><button type="button" className="btn" onClick={() => setAll((v) => !v)}>{all ? 'Show fewer' : `Show all ${record.groups.length}`}</button></div>
      )}
    </section>
  )
}
