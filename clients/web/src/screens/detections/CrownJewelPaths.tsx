import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { autonomyApi } from '../../services/api'
import type { CrownJewelPaths as Body, PathResult, PathStep, PathTechnique, WeakLinkSource, WeakNext, WeakPoint, WeakPoints, WeakRoute } from '../../services/api'
import { UtcTime } from '../../shared/UtcTime'
import { relativeTime } from '../settings/integrationHealth'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { ConfirmDialog } from '../../shared/ui'
import { RunModal } from '../workflows/WorkflowsScreen'
import { BlockLines, countsText, layerName, plural } from './CoverageByLayer'

// One crown jewel's declared administrator paths, as by_layer.crown_jewel answers (#6437, #6438).
// Nothing here judges a step or sums a score; every state, reason and caveat is the server's.

// The map's state styling: caught, partly caught, prevented and missed reuse validated, partial, prevented and no_detection.
const RESULT: Record<PathResult, { label: string; glyph: string; cls: string }> = {
  caught: { label: 'Caught', glyph: '✓', cls: 'validated' },
  partly_caught: { label: 'Partly caught', glyph: '◐', cls: 'partial' },
  prevented: { label: 'Prevented', glyph: '⊗', cls: 'prevented' },
  alert_seen_technique_not_matched: { label: 'Alert seen, technique not matched', glyph: '≈', cls: 'present' },
  seen_at_tactic_level: { label: 'Seen at tactic level only', glyph: 't', cls: 'present' },
  missed: { label: 'Missed', glyph: '✕', cls: 'no_detection' },
  not_checked: { label: 'Not checked', glyph: '?', cls: 'not_checked' },
}
const CREDIT: Record<string, string> = {
  exact: 'names this technique',
  parent_or_sibling: 'names its parent or a sibling only',
  tactic: 'names its tactic only',
  unresolved_label: 'labelled near it, resolves to no active rule',
}

const Glyph = ({ r }: { r: PathResult }) => <span className={`de-lay-g ${RESULT[r].cls}`} aria-hidden="true">{RESULT[r].glyph}</span>

/** A step's run: its link, its engagement, or "restricted" (counted, not named). */
function StepRun({ s }: { s: PathStep }) {
  if (s.engagement_id) return <Link state={{ backTo: 'Coverage' }} className="de-link" to={`/detections?tab=engagements&engagement=${encodeURIComponent(s.engagement_id)}`}>engagement</Link>
  if (s.run_id) return <Link state={{ backTo: 'Detection engineering' }} className="de-link" to={`/workflows?run=${encodeURIComponent(s.run_id)}`}>run</Link>
  return <span className="x1-muted" title="It ran on a Case you can’t read: counted, not linked">restricted run</span>
}

function StepLine({ s }: { s: PathStep }) {
  return (
    <li className="de-cj-step">
      <div>
        <Glyph r={s.result} /> {RESULT[s.result].label}{s.result === 'caught' && s.blocked?.length ? ', blocked' : ''}
        {s.layers?.length ? <> by {s.layers.map(layerName).join(', ')}</> : null}
        {' · '}<span className="x1-mono">{s.technique}</span> from <span className="x1-mono">{s.source ?? 'no host'}</span> to <span className="x1-mono">{s.target ?? 'no target'}</span>
        {' · '}<UtcTime at={s.started_at} utc fallback="no start time" />
        {' · '}<StepRun s={s} />{s.in_progress && ' (in progress)'}
        {s.exit !== undefined && s.exit !== null && <> · exit {s.exit}</>}
        <span className="x1-muted"> · {s.test}</span>
      </div>
      {/* The block lines come straight after the result, as the server orders them. */}
      <BlockLines b={{ blocked: s.blocked }} />
      {s.means && <div className="x1-muted">Prevented: {s.means}</div>}
      {s.reason && <div className="x1-muted">Not checked: {s.reason}</div>}
      {/* A WMI step's event-data lines (#6452): on any result that carries them. */}
      <BlockLines b={{ blocks_earlier: s.blocks_earlier, blocks_earlier_means: s.blocks_earlier_means, blocks_read: s.blocks_read }} />
      {(s.tactic_level_layers?.length ?? 0) > 0 && <div className="x1-muted">At tactic level only by {s.tactic_level_layers!.map(layerName).join(', ')}</div>}
      {(s.fix?.length ?? 0) > 0 && <div className="x1-muted">To match it: {s.fix!.join('; ')}</div>}
      {s.alerts.length > 0
        ? (
          <ul className="de-lay-runs">
            {s.alerts.map((a, i) => (
              <li key={`${a.finding_id}-${i}`}>
                Alert <span className="x1-mono">{a.finding_id}</span> from {layerName(a.data_source)}, seen on the {a.seen_on} side{a.credit ? `: ${CREDIT[a.credit] ?? a.credit}` : ''}
              </li>
            ))}
          </ul>
        )
        : <div className="x1-muted">No alert joined it on the source or the target side.</div>}
      <BlockLines b={{ blocks_beside: s.blocks_beside }} />
    </li>
  )
}

function TechniqueRow({ t }: { t: PathTechnique }) {
  const steps = t.steps ?? []
  const newer = t.newer_unchecked
  return (
    <li className="de-cj-tech">
      <div className="de-cj-tech-head">
        <Glyph r={t.state} />
        <span className="x1-mono">{t.technique}</span>
        <b>{RESULT[t.state].label}</b>
        {t.counts && <span className="de-lay-mark">· {countsText(t.counts)}</span>}
        {t.unchecked > 0 && <span className="de-lay-mark">· {plural(t.unchecked, 'step')} not checked</span>}
        {t.stale && <span className="de-lay-mark">· stale: caught <UtcTime at={t.stale.caught_at} utc />, older than {plural(t.stale.caught_max_days, 'day')}</span>}
        {t.in_progress && <span className="de-lay-mark">· in progress</span>}
        {newer && <span className="de-lay-mark">· a newer attempt was not checked</span>}
      </div>
      {t.reason && <div className="x1-muted">{t.state === 'not_checked' ? 'Not checked: ' : ''}{t.reason}</div>}
      {(t.tactic_level_layers?.length ?? 0) > 0 && <div className="x1-muted">Beside it, at tactic level only: {t.tactic_level_layers!.map(layerName).join(', ')}</div>}
      {(steps.length > 0 || newer) && (
        <details className="de-eng-details">
          <summary>Evidence · {plural(steps.length + (newer?.steps.length ?? 0), 'step')}</summary>
          {steps.length > 0 && <ul className="de-cj-steps">{steps.map((s, i) => <StepLine key={i} s={s} />)}</ul>}
          {newer && (
            <div>
              <span className="x1-muted">Newer attempt, not checked: {newer.reasons.join('; ')}</span>
              <ul className="de-cj-steps">{newer.steps.map((s, i) => <StepLine key={i} s={s} />)}</ul>
            </div>
          )}
        </details>
      )}
    </li>
  )
}

/** The restricted steps in the body, once each: a host matching two entries repeats its steps under each. */
const restrictedSteps = (b: Body) => new Set(
  (b.paths ?? []).flatMap((p) => p.techniques.flatMap((t) => [...(t.steps ?? []), ...(t.newer_unchecked?.steps ?? [])]))
    .filter((s) => s.restricted).map((s) => `${s.technique}|${s.source}|${s.target}|${s.started_at}`),
).size

const ROUTE: Record<WeakRoute, string> = { crown_jewel: 'crown jewel', administrator: 'administrator', dependency: 'dependency', zone: 'zone' }
const HUNT_WF = { id: 'threat-hunt', name: 'Threat hunt', huntLike: true, runKind: 'hunt' }
const SOURCE_NAME: Record<string, string> = { weaknesses: 'Proven weaknesses', day1_site: 'Day 1 site module', kev: 'Known-exploited list', paths: 'Administrator paths', traffic: 'Site traffic' }
const owned = (o: string[] | string) => (Array.isArray(o) ? `owner ${o.join(', ')}` : o)
const TITLE: Record<string, string> = {
  new_undeclared_admin: 'New undeclared admin access',
  standing_undeclared_admin: 'Standing undeclared admin access',
  second_hop_blind_spot: 'Declared blind spot in a second-hop zone',
}
const TRAFFIC_KIND = new Set(['new_undeclared_admin', 'standing_undeclared_admin'])

// listed_by is set only while a catalog beside CISA's is held; otherwise the line reads as before.
function flawLine(e: NonNullable<WeakPoint['entries']>[number]): string {
  if (e.listed_by) return `${e.cve} (listed by ${e.listed_by}; ransomware use: ${e.ransomware_use})`
  return `${e.cve}${e.ransomware ? ' (ransomware: Known)' : ''}`
}

function weakTitle(w: Partial<WeakPoint>): string {
  if (w.kind === 'combined') {
    const own = (w.combines ?? []).filter((c) => c.kind === 'sensor' || c.kind === 'flaw')
    return `${own.some((c) => c.kind === 'sensor') ? 'Silent sensor' : 'Known-exploited flaw'} with undeclared admin access`
  }
  if (w.kind === 'sensor') return w.blind_spot ? 'Declared blind spot' : 'Silent sensor'
  if (w.kind === 'flaw') return `Known-exploited flaw${w.ransomware ? ', used by ransomware' : ''}`
  if (w.kind === 'failing_cloud_control') return `Failing cloud control${w.severity ? `, ${w.severity.toLowerCase()}` : ''}`
  if (w.kind === 'proven_weakness') return `Proven weakness: ${w.title || w.weakness_id}`
  return TITLE[w.kind ?? ''] ?? (w.state ? RESULT[w.state as PathResult].label : w.kind ?? '')
}

/** One source's days and first and last seen; each source said apart, never added. */
const sourceFacts = (s: WeakLinkSource) => [
  `${s.source}: ${plural(s.days, 'day')}`,
  s.first_kept && `seen since ${s.first_kept}`,
  s.first_seen && <>first <UtcTime key="f" at={s.first_seen} utc /></>,
  s.last_seen && <>last <UtcTime key="l" at={s.last_seen} utc /></>,
].filter(Boolean).map((p, i) => <span key={i}>{i > 0 && ', '}{p}</span>)

/** A Day 1 traffic line's facts, as the record keeps them (#6536). */
function TrafficFacts({ w }: { w: Partial<WeakPoint> }) {
  return (
    <>
      {w.change_words && <div className="x1-muted">{w.change_words.charAt(0).toUpperCase() + w.change_words.slice(1)}</div>}
      {w.why && <div className="x1-muted">Not checked: {w.why.replace(/^not checked: /, '')}</div>}
      {(w.sources ?? []).map((s) => <div key={s.source} className="x1-muted">{sourceFacts(s)}</div>)}
      {w.may_overlap && <div className="x1-muted">The sources may overlap: their counts are not added.</div>}
    </>
  )
}

/** The one next step, offered: a hunt opens the hunt start prefilled; a test reads as the view gives it. */
function NextStep({ next, onHunt, own }: { next?: WeakNext | null; onHunt?: (h: NonNullable<WeakNext['hunt']>) => void; own?: boolean }) {
  if (next?.case) {
    const c = next.case
    // A proven weakness's own Case; a cloud control's is its alert's.
    const what = own ? 'its case' : "its alert's case"
    return c.case_id
      ? <div className="x1-muted">Next: {what} <Link state={{ backTo: 'Detection engineering' }} className="de-link" to={`/cases?case=${encodeURIComponent(c.case_id)}`}>{c.title || c.case_id}</Link></div>
      : <div className="x1-muted" title={`${own ? 'It' : 'Its alert'} is on a Case you can’t read: not linked`}>Next: {what}, restricted</div>
  }
  if (next?.test) {
    const t = next.test
    return (
      <div className="x1-muted">
        Next: test <span className="x1-mono">{t.technique}</span> from <span className="x1-mono">{t.source}</span> to <span className="x1-mono">{t.target}</span>
        {t.needs_person && <> · needs a person to start it: {t.needs_person}</>}
      </div>
    )
  }
  if (next?.hunt) {
    const h = next.hunt
    const d = next.declare
    return (
      <>
        {d && (
          <div className="x1-muted">
            Next: {d.what}{d.file && <> at <span className="x1-mono">{d.file}{d.line ? `:${d.line}` : ''}</span></>}; or
          </div>
        )}
        <div className="x1-muted de-cj-next">
          {d ? 'A' : 'Next: a'} hunt {h.zone ? <>in zone <span className="x1-mono">{h.zone}</span> on </> : 'on '}
          {h.subjects.length ? <span className="x1-mono">{h.subjects.join(', ')}</span> : 'the entry'}
          {onHunt && <button type="button" className="btn ghost" onClick={() => onHunt(h)}>Start a hunt…</button>}
        </div>
      </>
    )
  }
  return null
}

/** A proven weakness's retest the ceiling holds back (#7432): why, and a person's Test again. The
 * API's refusal shows as it gives it; what came of the click replaces the link. */
function RetestDue({ w }: { w: WeakPoint }) {
  const { can, refreshUser } = useAuth()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ text: string; bad?: boolean } | null>(null)
  const go = () => {
    setBusy(true)
    autonomyApi
      .testTarget({ target: w.target ?? '', tool: w.tool, weakness: w.id })
      .then(() => setSaid({ text: 'Test queued: its call waits in Approvals' }))
      .catch((e) => {
        if (refusalOf(e) === 'permission') void refreshUser()
        setSaid({ text: errorText(e, 'The test did not start.'), bad: true })
      })
      .finally(() => {
        setBusy(false)
        setOpen(false)
      })
  }
  return (
    <div className="x1-muted de-cj-next">
      <span>Retest due: {w.retest_due}</span>
      {said
        ? <span role="status" className={said.bad ? 'de-x-err' : undefined}>{said.text}</span>
        : w.id && can('post /api/autonomy/emulation/test') && <button type="button" className="de-link" disabled={busy} onClick={() => setOpen(true)}>Test again</button>}
      <ConfirmDialog
        open={open}
        title={`Test ${w.weakness_id ?? 'this weakness'} again?`}
        danger={false}
        body={`A threat hunt started as you asks ${w.tool ?? 'the bound tool'} to test ${w.target ?? 'its target'} once more and proposes nothing. Its call waits in Approvals unless the autonomy ceiling lets it through; the answer sets this weakness's state.`}
        confirmLabel="Test again"
        busy={busy}
        onConfirm={go}
        onClose={() => !busy && setOpen(false)}
      />
    </div>
  )
}

function WeakLine({ w, onHunt }: { w: WeakPoint; onHunt?: (h: NonNullable<WeakNext['hunt']>) => void }) {
  const tested = w.kind === 'tested_not_caught' || w.kind === 'not_tested'
  return (
    <li className="de-cj-weak">
      <div>
        {tested && w.state && <><Glyph r={w.state as PathResult} /> </>}
        <b>{weakTitle(w)}</b>
        {TRAFFIC_KIND.has(w.kind)
          ? <>{' from '}<span className="x1-mono">{w.entry}</span>{' over '}<span className="x1-mono">{w.service}</span></>
          : <>{' on '}<span className="x1-mono">{w.entry}</span> <span className="x1-muted">({ROUTE[w.route]})</span></>}
        {w.technique && <> · <span className="x1-mono">{w.technique}</span></>}
        {w.unverified && <span className="de-lay-mark"> · {w.unverified}</span>}
      </div>
      {w.kind === 'combined'
        ? (
          <ul className="de-lay-runs">
            {(w.combines ?? []).map((c, i) => (
              <li key={i}>
                <b>{weakTitle(c)}</b>
                {TRAFFIC_KIND.has(c.kind ?? '') ? <> from <span className="x1-mono">{c.entry}</span> over <span className="x1-mono">{c.service}</span></> : <> on <span className="x1-mono">{c.entry}</span></>}
                {c.evidence && !TRAFFIC_KIND.has(c.kind ?? '') && <>: {c.evidence}</>}
                {c.entries && <div className="x1-mono">{c.entries.map(flawLine).join(', ')}</div>}
                <TrafficFacts w={c} />
              </li>
            ))}
          </ul>
        )
        : w.evidence && !TRAFFIC_KIND.has(w.kind) && <div>{w.evidence}</div>}
      {w.cannot_tell && <div className="x1-muted">{w.cannot_tell}.</div>}
      {w.kind !== 'combined' && <TrafficFacts w={w} />}
      {w.entries && <div className="x1-mono">{w.entries.map(flawLine).join(', ')}</div>}
      {w.hosts && <div className="x1-muted">From <span className="x1-mono">{w.hosts.from.join(', ') || 'no listed host'}</span> to <span className="x1-mono">{w.hosts.to.join(', ') || 'no listed host'}</span></div>}
      {w.reason && <div className="x1-muted">{w.kind === 'not_tested' ? 'Not checked: ' : ''}{w.reason}</div>}
      {w.must_change && <div className="x1-muted">First: {Array.isArray(w.must_change) ? w.must_change.join('; ') : w.must_change}</div>}
      {w.kind === 'failing_cloud_control' && (
        <>
          {w.selector && w.selector !== w.entry && <div className="x1-muted">Read for <span className="x1-mono">{w.selector}</span></div>}
          {w.named_by_open_finding && <div className="x1-muted">An open finding from another source names this resource.</div>}
          {/* The reporting tool's data: link https only, named after that tool. */}
          {w.remediation_url?.startsWith('https://') && <div className="x1-muted"><a className="de-link" href={w.remediation_url} target="_blank" rel="noreferrer">{w.source ? `Remediation from ${w.source}` : 'Remediation'}</a></div>}
          {w.not_alerted && <div className="x1-muted">{w.not_alerted.charAt(0).toUpperCase() + w.not_alerted.slice(1)}.</div>}
        </>
      )}
      {w.kind === 'proven_weakness' && (
        <>
          <div>
            State: <b>{w.state}</b>{w.state_at && <> since <UtcTime at={w.state_at} utc /></>}
            {w.state_source && <span className="x1-muted"> · from <span className="x1-mono">{w.state_source}</span></span>}
          </div>
          {w.first_proven_at && <div className="x1-muted">First proven {relativeTime(w.first_proven_at)}</div>}
          {w.change && <div className="x1-muted">Change: {w.change}</div>}
          {w.retest_due && <RetestDue w={w} />}
        </>
      )}
      <div className="x1-muted">
        {w.source && <>{w.kind === 'proven_weakness' ? 'Tool ' : ''}{w.source} · </>}
        {/* A traffic line's first day is a day, not a time; a proven weakness's state line carries its date. */}
        {w.at && w.kind !== 'proven_weakness' && <>{w.at_means ?? 'on'} {w.at.length === 10 ? w.at : <UtcTime at={w.at} utc />} · </>}
        {owned(w.owners)}
        {w.unverified_source && <> · {w.unverified_source}</>}
      </div>
      <NextStep next={w.next} onHunt={onHunt} own={w.kind === 'proven_weakness'} />
    </li>
  )
}

/** The weak points above the paths (#6525): the server's fixed order, each item as it answers it. */
function WeakPointsList({ wp }: { wp: WeakPoints }) {
  const { can } = useAuth()
  const navigate = useNavigate()
  const [hunt, setHunt] = useState<NonNullable<WeakNext['hunt']> | null>(null)
  // Start a hunt… opens the hunt start, which posts to the workflow's execute route.
  const onHunt = can('post /api/workflows/{workflow_id}/execute') ? setHunt : undefined
  return (
    <div className="de-cj-wp" data-testid="crown-jewel-weak-points">
      <span className="de-cj-h">Weak points</span>
      <span className="x1-muted">In a fixed order: {wp.order.map((o) => o.label).join('; ')}.</span>
      {wp.items.length > 0
        ? <ol className="de-cj-weaks">{wp.items.map((w, i) => <WeakLine key={i} w={w} onHunt={onHunt} />)}</ol>
        : wp.none_found && <p className="de-lay-msg">{wp.none_found}{wp.not_checked.length > 0 ? ', and these were not checked:' : '.'}</p>}
      {wp.second_hop.count > 0 && (
        <details className="de-eng-details">
          <summary>{plural(wp.second_hop.count, 'declared blind spot')} in second-hop zones: {[...new Set(wp.second_hop.items.map((w) => w.entry))].join(', ')}</summary>
          <ol className="de-cj-weaks">{wp.second_hop.items.map((w, i) => <WeakLine key={i} w={w} onHunt={onHunt} />)}</ol>
        </details>
      )}
      {wp.not_tested.count > 0 && (
        <details className="de-eng-details">
          <summary>{plural(wp.not_tested.count, 'technique')} not tested in the last 30 days, or not checked: {[...new Set(wp.not_tested.items.map((w) => w.technique))].join(', ')}</summary>
          <ol className="de-cj-weaks">{wp.not_tested.items.map((w, i) => <WeakLine key={i} w={w} />)}</ol>
        </details>
      )}
      {wp.not_checked.length > 0 && (
        <div>
          <span className="de-cj-h">Not checked</span>
          <ul className="de-lay-runs">
            {wp.not_checked.map((n, i) => (
              <li key={i}>
                {n.entry ? <><span className="x1-mono">{n.entry}</span> ({n.route && ROUTE[n.route]})</> : n.what}: {n.reason}
                {n.since ? <span className="x1-muted"> · not checked since <UtcTime at={n.since} utc /></span> : null}
              </li>
            ))}
          </ul>
        </div>
      )}
      {wp.strengths.length > 0 && (
        <div>
          <span className="de-cj-h">Strengths</span>
          <ul className="de-lay-runs">
            {wp.strengths.map((s, i) => (
              <li key={i}>
                {s.kind === 'heard_from'
                  ? <>Heard from: <span className="x1-mono">{s.entry}</span> ({ROUTE[s.route]}) at <UtcTime at={s.at ?? null} utc fallback="no time" />, in the Day 1 record of <UtcTime at={s.record_at ?? null} utc /></>
                  : <>Tested and {s.state === 'prevented' ? 'prevented' : 'caught'}: <span className="x1-mono">{s.technique}</span> from <span className="x1-mono">{s.entry}</span> on <span className="x1-mono">{(s.hosts ?? []).join(', ') || 'no host'}</span>, <UtcTime at={s.at ?? null} utc fallback="no time" /></>}
                {s.stale && <span className="de-lay-mark"> · {s.stale}</span>}
                {s.unverified && <span className="de-lay-mark"> · {s.unverified}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="x1-muted">
        Sources:
        <ul className="de-lay-runs">
          {wp.sources.map((s) => (
            <li key={s.source}>
              {SOURCE_NAME[s.source] ?? s.label ?? s.source}: {s.state}
              {s.read_at && s.read_at !== 'live' && <>, last read <UtcTime at={s.read_at} utc /></>}
            </li>
          ))}
        </ul>
      </div>
      <span className="x1-muted">Not read by this list: {wp.not_read.replace(/ are not read by this list$/, '')}.</span>
      {hunt && (
        <RunModal
          wf={HUNT_WF}
          seed={{ hypothesis: hunt.hypothesis, subjects: hunt.subjects.length ? { [hunt.hypothesis]: hunt.subjects } : undefined, zone: hunt.zone }}
          onStarted={() => setHunt(null)}
          onWatch={(id) => navigate(`/workflows?run=${encodeURIComponent(id)}`, { state: { backTo: 'Detection engineering' } })}
          onClose={() => setHunt(null)}
        />
      )}
    </div>
  )
}

export default function CrownJewelPaths({ body }: { body: Body }) {
  const restricted = restrictedSteps(body)
  const paths = body.paths ?? []
  return (
    <section className="de-cov-detail de-cj" data-testid="coverage-crown-jewel" aria-label={`Crown jewel ${body.name}: administrator paths`}>
      <b>{body.name}{paths.length > 0 && ' · paths from its declared administrators'}</b>
      {(body.could_not_read?.length ?? 0) > 0 && (
        <div className="de-lay-err" role="alert">
          Could not read everything:
          <ul className="de-lay-runs">{body.could_not_read!.map((c, i) => <li key={i}>{c}</li>)}</ul>
        </div>
      )}
      {body.note && <p className="de-lay-msg">{body.note}</p>}
      {body.declared && <span>Declared: {body.declared.length ? <span className="x1-mono">{body.declared.join(', ')}</span> : 'none'}</span>}
      {body.weak_points && <WeakPointsList wp={body.weak_points} />}
      {body.weak_points_not_read && <div className="de-lay-err" role="alert">{body.weak_points_not_read}</div>}
      {body.summary && <p className="de-cj-summary">{body.summary}</p>}
      {paths.map((p) => (
        <div key={p.entry} className="de-cj-path">
          <div className="de-cj-path-head">
            <span className="x1-mono">{p.entry}</span>
            <span className="x1-muted">
              {p.kind === 'user' ? 'an account' : <>from {p.sources.length ? <span className="x1-mono">{p.sources.join(', ')}</span> : 'no listed host'}</>}
              {' '}to {p.targets.length ? <span className="x1-mono">{p.targets.join(', ')}</span> : 'no listed host'}
            </span>
          </div>
          <ul className="de-cj-techs">{p.techniques.map((t) => <TechniqueRow key={t.technique} t={t} />)}</ul>
        </div>
      ))}
      {restricted > 0 && <span className="x1-muted">{plural(restricted, 'step')} from runs on a Case you can’t read: counted, not linked.</span>}
      {(body.test_next?.length ?? 0) > 0 && (
        <div>
          <span className="de-cj-h">What to test next</span>
          <ol className="de-lay-runs">
            {body.test_next!.map((n) => (
              <li key={`${n.entry}-${n.technique}`}>
                <span className="x1-mono">{n.technique}</span> on <span className="x1-mono">{n.entry}</span>: {RESULT[n.state].label.toLowerCase()}{n.reason ? ` (${n.reason})` : ''}
                {' '}· from <span className="x1-mono">{n.source}</span> to <span className="x1-mono">{n.target}</span>
                {n.needs_person && <div className="x1-muted">Needs a person to start it: {n.needs_person}</div>}
              </li>
            ))}
          </ol>
        </div>
      )}
      {(body.cannot_test?.length ?? 0) > 0 && (
        <div>
          <span className="de-cj-h">A test cannot settle these yet</span>
          <ul className="de-lay-runs">
            {body.cannot_test!.map((c) => (
              <li key={`${c.entry}-${c.technique}-${c.reason}`}>
                <span className="x1-mono">{c.technique}</span> on <span className="x1-mono">{c.entry}</span>: {c.reason === 'alert_seen_technique_not_matched' ? 'alert seen, technique not matched' : c.reason}
                <div className="x1-muted">First: {Array.isArray(c.must_change) ? c.must_change.join('; ') : c.must_change}</div>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="de-note de-cj-source">{body.source}</p>
    </section>
  )
}
