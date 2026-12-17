import { Link } from 'react-router-dom'
import type { CrownJewelPaths as Body, PathResult, PathStep, PathTechnique } from '../../services/api'
import { UtcTime } from '../../shared/UtcTime'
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
  if (s.engagement_id) return <Link className="de-link" to={`/detections?tab=engagements&engagement=${encodeURIComponent(s.engagement_id)}`}>engagement</Link>
  if (s.run_id) return <Link className="de-link" to={`/workflows?run=${encodeURIComponent(s.run_id)}`}>run</Link>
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
