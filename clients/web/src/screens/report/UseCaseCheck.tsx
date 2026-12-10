import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useCaseCheckApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { useToast } from '../../shell/toast'
import { stepUpDetailOf } from '../../services/stepUp'
import { reportStamp } from './stamp'
import './report.css'

type Check = Schema<'UseCaseCheck'>
type Scenario = Schema<'UseCaseScenario'>
type Expectation = Schema<'UseCaseExpectation'>
type Status = Schema<'UseCaseCheckStatus'>
type Outcome = Scenario['outcome']

// While a check runs, the status line is read again this often.
const POLL_MS = 5000

const OUTCOME: Record<Outcome, { word: string; tone: string }> = {
  passed: { word: 'Passed', tone: 'good' },
  failed: { word: 'Failed', tone: 'needs' },
  stopped: { word: 'Stopped', tone: 'fair' },
  not_configured: { word: 'Not configured', tone: 'idle' },
}

function isStatus(err: unknown, code: number): boolean {
  return (err as { response?: { status?: number } })?.response?.status === code
}

// A refusal that names where to fix it (no model assigned): its settings path.
function settingsPath(err: unknown): string | null {
  const detail = (err as { response?: { data?: { detail?: { settings_path?: unknown } } } })?.response?.data?.detail
  return typeof detail?.settings_path === 'string' ? detail.settings_path : null
}

function took(ms: number | null | undefined): string | null {
  if (typeof ms !== 'number') return null
  const seconds = Math.round(ms / 1000)
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`
}

function cost(scenario: Scenario): string | null {
  if (typeof scenario.cost_usd !== 'number') return null
  const dollars = `$${scenario.cost_usd.toFixed(4)}`
  return scenario.unpriced ? `${dollars}, some calls not priced` : dollars
}

function written(expectation: Expectation): string {
  switch (expectation.kind) {
    case 'disposition':
      return `Disposition is one of ${(expectation.in ?? []).join(', ')}`
    case 'called': {
      const terms = expectation.with ?? []
      return terms.length > 0 ? `${expectation.tool} is called with ${terms.join(', ')}` : `${expectation.tool} is called`
    }
    case 'not_called':
      return `${expectation.tool} is not called`
    default:
      return expectation.kind
  }
}

function heldWord(held: boolean): string {
  return held ? 'held' : 'did not hold'
}

function changeLine(scenario: Scenario, comparedAt: string | null): string | null {
  const change = scenario.change
  if (!change || !comparedAt) return null
  const when = reportStamp(comparedAt)
  if (change.kind === 'new') return `New: not in the check of ${when}.`
  if (change.kind === 'unchanged') return `Unchanged since ${when}.`
  const prior = change.prior_outcome ? OUTCOME[change.prior_outcome].word.toLowerCase() : null
  return prior ? `Changed since ${when}: was ${prior}.` : `Changed since ${when}.`
}

function ScenarioRow({ scenario, comparedAt }: { scenario: Scenario; comparedAt: string | null }) {
  const outcome = OUTCOME[scenario.outcome]
  const facts = [took(scenario.elapsed_ms), cost(scenario), `${scenario.calls} model ${scenario.calls === 1 ? 'call' : 'calls'}`]
    .filter(Boolean)
    .join(' · ')
  const change = changeLine(scenario, comparedAt)
  return (
    <div className="d1-row">
      <span className={`state-pill ${outcome.tone}`}>
        <span className="state-dot" aria-hidden="true" />
        {outcome.word}
      </span>
      <p className="d1-uc-name">{scenario.use_case}</p>
      {scenario.reason && <p>{scenario.reason}</p>}
      {(scenario.expectations ?? []).length > 0 && (
        <ul className="d1-gaps">
          {(scenario.expectations ?? []).map((expectation, index) => {
            const moved =
              comparedAt && expectation.was_held != null && expectation.was_held !== expectation.held
            return (
              <li key={index}>
                <span className={expectation.held || expectation.mark !== 'must' ? undefined : 'd1-uc-unheld'}>
                  {expectation.mark === 'must' ? 'Must' : 'Report'}: {written(expectation)}, {heldWord(expectation.held)}.
                </span>{' '}
                <span className="d1-facts">Saw {expectation.saw}.</span>
                {moved && (
                  <span className="d1-compare"> {reportStamp(comparedAt)}: {heldWord(Boolean(expectation.was_held))}.</span>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {facts && <p className="d1-facts">{facts}</p>}
      {change && (
        <div className="d1-versus">
          <p className="d1-versus-kind">{change}</p>
        </div>
      )}
    </div>
  )
}

export function UseCaseCheckPage() {
  const [params] = useSearchParams()
  const record = params.get('record')
  const { hasPermission } = useAuth()
  const canRun = hasPermission('platform.write')
  const { notify } = useToast()
  const [check, setCheck] = useState<Check | null>(null)
  const [status, setStatus] = useState<Status | null>(null)
  const [missing, setMissing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [refusal, setRefusal] = useState<{ text: string; path: string | null } | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const [line, body] = await Promise.all([
        useCaseCheckApi.status().then((res) => res.data),
        useCaseCheckApi.get(record ?? undefined).then(
          (res) => res.data,
          (err: unknown) => (isStatus(err, 404) ? null : Promise.reject(err)),
        ),
      ])
      setStatus(line)
      setCheck(body)
      setMissing(body === null)
      setError(null)
    } catch (err) {
      setError(errorText(err, 'Could not load the use case check'))
    }
  }, [record])

  useEffect(() => {
    void load()
  }, [load])

  const running = status?.running_since ?? null
  useEffect(() => {
    if (!running) return
    const timer = window.setInterval(() => {
      void useCaseCheckApi.status().then(
        // Finished: read again, for the record it wrote or the reason it ended.
        (res) => (res.data.running_since ? setStatus(res.data) : void load()),
        () => undefined,
      )
    }, POLL_MS)
    return () => window.clearInterval(timer)
  }, [running, load])

  const start = async () => {
    setBusy(true)
    setRefusal(null)
    try {
      const { data } = await useCaseCheckApi.start()
      setStatus(data.status)
      notify('ok', `Use case check started on ${data.model}.`)
    } catch (err) {
      if (!stepUpDetailOf(err)) {
        setRefusal({ text: errorText(err, 'Could not start the use case check'), path: settingsPath(err) })
      }
    } finally {
      setBusy(false)
    }
  }

  const comparedAt = check?.compared?.recorded_at ?? null
  const compared = check?.compared
  const otherModel =
    compared && check && (compared.model !== check.model || compared.provider_type !== check.provider_type)

  return (
    <div className="d1-page">
      <div className="d1-screen">
        <p className="d1-preface">
          Use case check. Runs every shipped use case scenario in memory on this install&apos;s investigation
          model. Nothing reaches a real system, and no Case, finding or approval is made.
        </p>
        {check && (
          <p className="d1-meta">
            {reportStamp(check.recorded_at)} · Vigil {check.vigil_version} ·{' '}
            {check.actor_name ? `On demand, by ${check.actor_name}` : 'On demand'} · {check.provider_type}/
            {check.model}
          </p>
        )}
        {compared && (
          <p className="d1-meta">
            Compared with {reportStamp(compared.recorded_at)}
            {otherModel ? `, on ${compared.provider_type}/${compared.model}` : ''}.
          </p>
        )}
        {(running || status?.incomplete_since) && (
          <p className="d1-quiet" role="status">
            {running && <>Running since {reportStamp(running)}. </>}
            {status?.incomplete_since && (
              <>
                The check started {reportStamp(status.incomplete_since)} didn&apos;t complete
                {status.incomplete_reason ? `: ${status.incomplete_reason}` : ''}.
              </>
            )}
          </p>
        )}
        {error && <p role="alert">{error}</p>}
        {refusal && (
          <p className="d1-withheld" role="alert">
            {refusal.text}
            {refusal.path && (
              <>
                {' '}
                <Link to={refusal.path}>Set a model</Link>
              </>
            )}
          </p>
        )}
        {missing && !check && <p className="d1-quiet">No use case check yet.</p>}
        <div className="d1-actions">
          {canRun && (
            <button type="button" className="btn primary" onClick={() => void start()} disabled={busy || !!running}>
              {running ? 'Running…' : busy ? 'Starting…' : 'Run check'}
            </button>
          )}
          <Link className="btn no-underline" to="/report">
            Day 1 Report
          </Link>
        </div>
        {check && (
          <section className="d1-card" aria-label="Use cases">
            <h2>Use cases</h2>
            {check.scenarios.length > 0 ? (
              <div className="d1-rows">
                {check.scenarios.map((scenario) => (
                  <ScenarioRow key={scenario.scenario} scenario={scenario} comparedAt={comparedAt} />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">No scenario ran.</p>
            )}
            {(check.not_run ?? []).length > 0 && comparedAt && (
              <p className="d1-meta">
                In the check of {reportStamp(comparedAt)}, not in this one:{' '}
                {(check.not_run ?? []).map((row) => row.use_case ?? row.scenario).join(', ')}.
              </p>
            )}
          </section>
        )}
      </div>
    </div>
  )
}
