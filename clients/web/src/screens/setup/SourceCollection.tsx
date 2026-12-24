import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { federationApi } from '../../services/api'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { Select, TextInput, Toggle } from '../../shared/ui'
import { useFederation } from '../settings/useSettings'
import CheckTable, { type CheckRow } from './CheckTable'

const SEVERITY_OPTIONS = [
  { value: '', label: 'Any' },
  { value: 'low', label: 'Low+' },
  { value: 'medium', label: 'Medium+' },
  { value: 'high', label: 'High+' },
  { value: 'critical', label: 'Critical only' },
]

// poll-now only sets a flag the collector reads on its next cycle, so Test waits
// for last_poll_at to move, then gives up rather than loop forever
export const TEST_POLL_MS = 3_000
export const TEST_POLL_TRIES = 10

const QUEUED = 'Queued · the collector runs it on its next cycle'

/**
 * Collection settings and a Test button for one federation source. `rows` and `banner` are the
 * connect card's own results; Test adds the first-poll row after them, and the settings follow.
 */
export default function SourceCollection({
  sourceId,
  rows = [],
  banner,
}: {
  sourceId: string
  rows?: CheckRow[]
  banner?: ReactNode
}) {
  const { sources, globalEnabled, phase, error, reload, setGlobal, patchSource, pollNow } =
    useFederation()
  const { can, refreshUser } = useAuth()
  const canRead = can('get /api/federation/sources')
  const canPatch = can('patch /api/federation/sources/{source_id}')
  const canSetGlobal = can('put /api/federation/settings')
  // Test re-reads the source around the poll it queues
  const canPoll = canRead && can('post /api/federation/sources/{source_id}/poll-now')
  // typed text, so the hook's 10s refresh can't overwrite it and a blank field isn't saved as 0
  const [interval, setIntervalDraft] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<{ ok: boolean | null; text: string } | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const alive = useRef(true)
  // reset on mount too: StrictMode runs mount, cleanup, mount
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
      clearTimeout(timer.current)
    }
  }, [])

  const source = sources.find((s) => s.source_id === sourceId)

  const guard = useCallback(async (run: () => Promise<unknown>, message: string) => {
    setFailure(null)
    try {
      await run()
    } catch (e) {
      if (!alive.current) return
      // a missing permission re-reads who this is, so the control goes
      if (refusalOf(e) === 'permission') {
        void refreshUser()
        setFailure('Your role can no longer change alert collection.')
      } else setFailure(message)
    }
  }, [refreshUser])

  const runTest = async () => {
    if (!source) return
    setResult(null)
    setTesting(true)
    let before = source.last_poll_at
    try {
      // the hook's copy can be 10s old, and a regular cycle in that gap would pass for the test
      const fresh = await federationApi.listSources().catch(() => null)
      before = fresh?.data.sources?.find((s) => s.source_id === sourceId)?.last_poll_at ?? before
      const queued = await pollNow(sourceId)
      if (!queued.data.ok) throw new Error('not queued')
    } catch (e) {
      setTesting(false)
      const refused = refusalOf(e) === 'permission'
      if (refused) void refreshUser()
      setResult({ ok: false, text: refused ? 'Your role can no longer test collection.' : 'Could not queue the test' })
      return
    }
    const finish = (r: { ok: boolean | null; text: string }) => {
      if (!alive.current) return
      setTesting(false)
      setResult(r)
    }
    const check = async (left: number) => {
      if (!alive.current) return
      try {
        const res = await federationApi.listSources()
        const now = res.data.sources?.find((s) => s.source_id === sourceId)
        if (now && now.last_poll_at !== before) {
          return finish(
            now.last_error
              ? { ok: false, text: now.last_error }
              : {
                  ok: true,
                  text: now.last_success_at
                    ? `Last success ${new Date(now.last_success_at).toLocaleString()}`
                    : 'Polled',
                },
          )
        }
      } catch {
        /* try again until the wait runs out */
      }
      if (left <= 1) return finish({ ok: null, text: QUEUED })
      timer.current = setTimeout(() => check(left - 1), TEST_POLL_MS)
    }
    timer.current = setTimeout(() => check(TEST_POLL_TRIES), TEST_POLL_MS)
  }

  const pollRow: CheckRow | null = testing
    ? { id: 'poll', label: 'First poll', phase: 'checking', detail: 'Waiting for the collector…' }
    : result
      ? {
          id: 'poll',
          label: 'First poll',
          phase: result.ok === false ? 'needs' : result.ok ? 'passed' : 'waiting',
          detail: result.text,
        }
      : null
  const head = (
    <>
      {(rows.length > 0 || pollRow) && (
        <CheckTable label="Connection checks" rows={pollRow ? [...rows, pollRow] : rows} />
      )}
      {banner}
    </>
  )

  if (phase === 'loading') {
    return (
      <>
        {head}
        <p className="su-note">Loading collection settings…</p>
      </>
    )
  }
  if (phase === 'error' && !canRead) {
    return (
      <>
        {head}
        <p className="su-note">Collection settings not shown: your role can&apos;t read them.</p>
      </>
    )
  }
  if (phase === 'error') {
    return (
      <>
        {head}
        <p className="su-note">
          Couldn&apos;t load collection settings: {error}{' '}
          <button className="text-accent-2 hover:underline" onClick={reload}>
            Retry
          </button>
        </p>
      </>
    )
  }
  if (!source) {
    return (
      <>
        {head}
        <p className="su-note">
          Alert collection isn&apos;t available for this source yet. The collector adds it when it
          next starts.
        </p>
      </>
    )
  }

  const canTest = source.enabled && globalEnabled
  const hint = !source.enabled
    ? 'Turn on Collect alerts to test.'
    : !globalEnabled
      ? 'Turn on alert collection above to test.'
      : null

  return (
    <>
      {head}
      <div className="flex flex-col gap-3 su-collect">
        {!globalEnabled && (
          <div className="flex items-center justify-between gap-3 text-xs text-tx-2">
            <span className="min-w-0">
              Alert collection is off for this install, so no source is collected and each source
              keeps its settings.
            </span>
            {canSetGlobal && (
            <span className="flex items-center gap-2 shrink-0">
              <span className="text-tx-3">Turn on</span>
              <Toggle
                checked={false}
                label="Alert collection"
                onChange={(v) => guard(() => setGlobal(v), 'Could not change alert collection')}
              />
            </span>
            )}
          </div>
        )}
        <div className="flex items-center justify-between gap-3">
          <span className="flex flex-col">
            <span className="text-[13px] font-semibold text-tx">Collect alerts</span>
            <span className="text-xs text-tx-3">
              {source.is_configured ? 'Pull alerts from this source on a schedule.' : 'Not configured yet.'}
            </span>
          </span>
          {canPatch ? (
            <Toggle
              checked={source.enabled}
              label="Collect alerts"
              disabled={!source.is_configured}
              onChange={(v) => guard(() => patchSource(sourceId, { enabled: v }), 'Could not save')}
            />
          ) : (
            <span className="shrink-0 text-xs font-medium text-tx-2">{source.enabled ? 'On' : 'Off'}</span>
          )}
        </div>
        {canPatch ? (
        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1 text-xs font-semibold text-tx-2">
            Interval (s)
            <TextInput
              type="number"
              min={10}
              max={86400}
              value={interval ?? source.interval_seconds}
              onChange={(e) => setIntervalDraft(e.target.value)}
              onBlur={() => {
                const next = Number(interval)
                setIntervalDraft(null)
                if (interval === null || !Number.isInteger(next) || next < 10 || next > 86400) return
                if (next !== source.interval_seconds)
                  guard(() => patchSource(sourceId, { interval_seconds: next }), 'Could not save')
              }}
            />
          </label>
          <div className="flex flex-col gap-1 text-xs font-semibold text-tx-2">
            Minimum severity
            <Select
              value={source.min_severity || ''}
              options={SEVERITY_OPTIONS}
              onSelect={(v) =>
                guard(() => patchSource(sourceId, { min_severity: v }), 'Could not save')
              }
            />
            <span className="text-xs font-normal text-tx-3">
              Only Any keeps informational findings, and only while Alert collection is collecting
              this source.
            </span>
          </div>
        </div>
        ) : (
          <p className="text-xs text-tx-2">
            Every {source.interval_seconds} s · minimum severity{' '}
            {SEVERITY_OPTIONS.find((o) => o.value === (source.min_severity || ''))?.label ?? source.min_severity}
          </p>
        )}
        {canPoll && (
          <div className="flex flex-wrap items-center gap-3">
            <button className="btn ghost" disabled={!canTest || testing} onClick={runTest}>
              {testing ? 'Testing…' : 'Test'}
            </button>
            {hint && !testing && !result && <span className="su-note">{hint}</span>}
          </div>
        )}
        {(!canPatch || !canPoll || (!globalEnabled && !canSetGlobal)) && (
          <p className="su-note">Changing or testing collection needs access to change integrations.</p>
        )}
        {failure && (
          <p className="su-note err" role="alert">
            {failure}
          </p>
        )}
      </div>
    </>
  )
}
