import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { deploymentSurveyApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { reportStamp } from './stamp'

type Check = Schema<'Day1Check'>

// evidence.deployment.survey: the facts' source, or {state: 'not_run', command}.
type Header = {
  state?: string
  command?: string
  install_shape?: string | null
  host?: string | null
  cluster?: string | null
  namespace?: string | null
  collected_utc?: string | null
  survey_vigil_version?: string | null
  elevated?: boolean | null
  containers?: number | null
  ports?: number | null
  notice?: string
  // start.sh: the survey's host is not the backend's own ("needs a person: survey from x; this install is y").
  host_mismatch?: string | null
  // Stated from the code, not checked (Helm's secrets in environment variables).
  statements?: string[]
}

const TIP = {
  source:
    "Vigil's own settings, and the Deployment Survey uploaded here: the one file `vigil-support.sh survey` writes on the host or against the cluster. Only the latest survey is kept",
  calculation:
    'Each check reads one fact from the survey or the settings and compares it with its rule. A fact the survey could not read is not checked, never a fail. A survey from another Vigil version is not read: run it again.',
  limit:
    "Vigil cannot see its own host or cluster, so it can't tell whether the survey describes this install. Lab and demo containers are left out of it.",
}

const RANK: Record<Check['outcome'], number> = { fail: 0, needs_a_person: 1, not_checked: 2, no_value: 3, pass: 4 }
const WORD: Record<Check['outcome'], string> = {
  pass: 'Pass',
  fail: 'Fail',
  not_checked: 'Not checked',
  needs_a_person: 'Needs a person',
  no_value: 'No cited value',
}
const TONE: Record<Check['outcome'], string> = {
  pass: 'good',
  fail: 'needs',
  not_checked: 'idle',
  needs_a_person: 'needs',
  no_value: 'idle',
}

const SHAPES: Record<string, string> = { helm: 'Helm', compose: 'Compose', native: 'start.sh' }
const shapeName = (shape?: string | null) => (shape ? SHAPES[shape] ?? shape : shape)

function whereFrom(h: Header): string {
  const place = h.cluster ? `cluster ${h.cluster}${h.namespace ? `, namespace ${h.namespace}` : ''}` : h.host ? `host ${h.host}` : null
  return [shapeName(h.install_shape), place].filter(Boolean).join(' · ')
}

// `quiet`: the header already says the survey was not run. `sameRule`: the row above states this rule (one per workload).
function Row({ check, quiet, sameRule }: { check: Check; quiet: boolean; sameRule: boolean }) {
  const e = check.evidence
  const facts = [
    e?.workload && `Workload ${e.workload}`,
    e?.exception && `Exception: ${e.exception}`,
    typeof e?.count === 'number' && `${e.count} item${e.count === 1 ? '' : 's'}`,
  ].filter(Boolean)
  return (
    <div className="d1-row">
      <span className={`state-pill ${TONE[check.outcome]}`}>
        <span className="state-dot" aria-hidden="true" />
        {WORD[check.outcome]}
      </span>
      {!(quiet && check.reason.startsWith('not checked: survey not run yet')) && <p>{check.reason}</p>}
      {e?.rule && !sameRule && <p className="d1-compare">Rule: {e.rule}</p>}
      {(e?.also_applies ?? []).map((line) => (
        <p className="d1-compare" key={line}>
          Also applies: {line}
        </p>
      ))}
      {e?.fix && <p className="d1-fix">{e.fix}</p>}
      {facts.length > 0 && <p className="d1-facts">{facts.join(' · ')}</p>}
      {e?.screen && <Link to={e.screen}>Open it in Vigil</Link>}
    </div>
  )
}

/** The Deployment Hardening section: the survey's source, then each check. Whoever holds platform.write
 * uploads a survey here; a new report is run on success, since a report keeps what it scored. */
export function DeploymentSection({
  checks,
  header,
  canUpload,
  onUploaded,
  onRefused,
  notify,
}: {
  checks: Check[]
  header: unknown
  canUpload: boolean
  onUploaded: () => Promise<void>
  /** a refusal for a missing permission: re-read who this is, so Upload goes */
  onRefused: () => void
  notify: (kind: 'ok' | 'err', text: string) => void
}) {
  const h = (header && typeof header === 'object' ? header : null) as Header | null
  const kept = h && h.state !== 'not_run' ? h : null
  const [busy, setBusy] = useState(false)
  const [refused, setRefused] = useState<string | null>(null)
  const file = useRef<HTMLInputElement>(null)

  const choose = async (picked?: File) => {
    if (!picked) return
    setBusy(true)
    setRefused(null)
    try {
      await deploymentSurveyApi.upload(picked)
    } catch (e) {
      if (refusalOf(e) === 'permission') {
        onRefused()
        setRefused('Your role can no longer upload a Deployment Survey.')
      } else setRefused(errorText(e, 'The survey was not kept.'))
      setBusy(false)
      if (file.current) file.current.value = ''
      return
    }
    notify('ok', `Kept ${picked.name}.`)
    try {
      await onUploaded()
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }

  const rows = [...checks].sort((a, b) => RANK[a.outcome] - RANK[b.outcome])
  const facts = kept && [
    typeof kept.containers === 'number' && `${kept.containers} containers`,
    typeof kept.ports === 'number' && `${kept.ports} ports`,
  ].filter(Boolean)
  return (
    <section className="d1-card" aria-label="Deployment Hardening">
      <div className="d1-card-head">
        <h2>Deployment Hardening</h2>
        <InfoTip label="How Deployment Hardening is judged" align="start" {...TIP} />
      </div>
      {kept ? (
        <p className="d1-facts">
            Survey of {whereFrom(kept) || 'an unnamed install'}
            {kept.collected_utc ? `, collected ${reportStamp(kept.collected_utc)}` : ''}.
            {kept.survey_vigil_version ? ` Vigil ${kept.survey_vigil_version}.` : ''}
            {kept.elevated === true ? ' Run with elevation.' : kept.elevated === false ? ' Run without elevation.' : ''}
            {facts && facts.length > 0 ? ` ${facts.join(', ')}.` : ''}
            {kept.notice ? ` ${kept.notice}` : ''}
        </p>
      ) : (
        h?.command && (
          <p className="d1-quiet">
            Survey not run yet. <code className="d1-code">{h.command}</code>
          </p>
        )
      )}
      {kept?.host_mismatch && (
        <div className="d1-rows" role="note">
          <div className="d1-row">
            <span className={`state-pill ${TONE.needs_a_person}`}>
              <span className="state-dot" aria-hidden="true" />
              {WORD.needs_a_person}
            </span>
            <p>{kept.host_mismatch.replace(/^needs a person: survey/, 'Survey')}. Check that this survey is of this install.</p>
          </div>
        </div>
      )}
      {(kept?.statements ?? []).map((line) => (
        <p className="d1-compare d1-statement" key={line}>
          Stated: {line}
        </p>
      ))}
      {rows.length > 0 ? (
        <div className="d1-rows">
          {rows.map((check, i) => (
            <Row key={check.id} check={check} quiet={!kept} sameRule={i > 0 && rows[i - 1].evidence?.rule === check.evidence?.rule} />
          ))}
        </div>
      ) : (
        <p className="d1-quiet">Nothing to report in this section.</p>
      )}
      {canUpload && (
        <div className="d1-actions">
          <input
            ref={file}
            type="file"
            hidden
            accept=".json,application/json"
            aria-label="Deployment Survey file"
            onChange={(e) => void choose(e.target.files?.[0])}
          />
          <button type="button" className="btn" disabled={busy} onClick={() => file.current?.click()}>
            <Icon name="upload" size={14} /> {busy ? 'Working…' : kept ? 'Upload a newer survey' : 'Upload a survey'}
          </button>
        </div>
      )}
      {/* outside the actions, so a refusal stays once Upload goes */}
      {refused && (
        <p className="d1-withheld" role="alert">
          {refused}
        </p>
      )}
    </section>
  )
}
