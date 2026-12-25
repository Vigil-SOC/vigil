import { useEffect, useState } from 'react'
import { Popup } from '../../shared/ui'
import {
  ingestionApi,
  type SampleAlertsCleared,
  type SampleAlertsLoaded,
  type SampleAlertsStatus,
  type SampleKind,
} from '../../services/api'
import { DEMO_MODE_CHANGED, EXAMPLE_CHANGED, notifyExampleChanged } from './useSettings'

// The two practice mechanisms (epic #7199, decision 6), one sentence each wherever they are offered.
export const LOOK_AROUND = 'Look around'
export const LOOK_AROUND_TEXT = 'Demo mode fills every screen with generated data, with no setup, and Vigil does no work on it.'
export const WATCH_VIGIL_WORK = 'Watch Vigil work'
export const WATCH_VIGIL_WORK_TEXT =
  'Stores a few sample alerts from an example office or plant at this install, so you can watch Vigil triage them.'

// Epic #7196's rule, as written, wherever samples are offered or stored.
export const PRACTICE_SENTENCE =
  'Practice data that ships with Vigil. Vigil does not learn from it. Vigil learns from your own alerts, uploads, cases and decisions.'
export const PRACTICE_DOC = 'https://github.com/Vigil-SOC/vigil/blob/main/docs/practice-data.md'

export const SAMPLE_TRIAGE_NOTE = 'The daemon triages them within about five minutes.'

// Said to someone whose role loads samples but can't remove them again.
export const SAMPLE_CLEAR_NEEDS = 'Removing sample alerts takes access to delete cases, so someone with it has to clear them.'

export const EXAMPLE_CLEAR_BODY =
  "Deletes the example's alerts, any case that holds only them, and the example site if it is applied. Your real alerts, cases and site are not touched."

const rows = (n: number) => `${n} row${n === 1 ? '' : 's'}`

/** What practice left in memory, which a clear removes. */
export const learnedText = (learned: number) => `${rows(learned)} practice left in Vigil's memory`

/** The clear's confirm body, naming the memory rows it removes too; with no sample stored, only those. */
export function exampleClearBody(learned = 0, loaded = 1): string {
  if (!learned) return EXAMPLE_CLEAR_BODY
  if (!loaded) return `Removes the ${learnedText(learned)}. Your real alerts, cases and site are not touched.`
  return `${EXAMPLE_CLEAR_BODY} It also removes the ${learnedText(learned)}.`
}

const KINDS: { kind: SampleKind; title: string; body: string }[] = [
  { kind: 'office', title: 'An office', body: 'A small office network with laptops, servers and backups.' },
  { kind: 'plant', title: 'A plant', body: 'A small plant with controllers, an HMI and an engineering workstation.' },
]

export function errorDetail(e: unknown, fallback: string): string {
  return (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || fallback
}

const statusOf = (e: unknown) => (e as { response?: { status?: number } })?.response?.status

/** "The plant example is", or "The office and plant examples are". */
export const examplesLoaded = (kinds: SampleKind[]) =>
  `The ${kinds.join(' and ')} example${kinds.length > 1 ? 's are' : ' is'} loaded`

export function loadedText(d: SampleAlertsLoaded): string {
  const head = `${examplesLoaded(d.kinds)}: ${d.loaded} example alerts are stored. ${SAMPLE_TRIAGE_NOTE}`
  if (d.site_applied) return `${head} The ${d.example_site} example site is applied.`
  return `${head} Only the alerts are loaded, not the example site: ${d.site_not_applied_reason ?? 'no reason given.'}`
}

export function clearedText(d: SampleAlertsCleared): string {
  const cases = d.cases_deleted
  const kept = d.restricted_cases_kept ?? 0
  const learned = d.learned_deleted ?? 0
  return (
    // a clear with only memory left says only that
    (d.findings_deleted || cases || !learned
      ? `Removed ${d.findings_deleted} example alerts` +
        (cases ? ` and ${cases} case${cases === 1 ? '' : 's'} made from them.` : '.')
      : '') +
    (kept ? ` ${kept} restricted case${kept === 1 ? '' : 's'} kept.` : '') +
    (d.example_site_cleared ? ' The example site is cleared.' : '') +
    (learned ? ` Removed ${rows(learned)} practice left in Vigil's memory.` : '')
  ).trim()
}

/**
 * The example's status, re-read on load, clear and demo-mode changes and whenever `key` changes.
 * `blocked` is the server's 409 (demo mode on). Any other failure, a refused read included, is null.
 */
export function useExampleStatus(key?: unknown) {
  const [status, setStatus] = useState<SampleAlertsStatus | null>(null)
  const [blocked, setBlocked] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    const read = () =>
      ingestionApi
        .sampleAlerts()
        .then((res) => {
          if (!live) return
          setStatus(res.data)
          setBlocked(null)
        })
        .catch((e) => {
          if (!live) return
          setStatus(null)
          setBlocked(statusOf(e) === 409 ? errorDetail(e, 'Turn demo mode off first.') : null)
        })
    read()
    window.addEventListener(EXAMPLE_CHANGED, read)
    window.addEventListener(DEMO_MODE_CHANGED, read)
    return () => {
      live = false
      window.removeEventListener(EXAMPLE_CHANGED, read)
      window.removeEventListener(DEMO_MODE_CHANGED, read)
    }
  }, [key])
  return { status, blocked }
}

/** Asks office or plant, then loads that example and reports the server's reply. */
export function ExampleLoadDialog({
  open,
  onClose,
  onDone,
}: {
  open: boolean
  onClose: () => void
  onDone: (ok: boolean, text: string, loaded?: number) => void
}) {
  const [busy, setBusy] = useState<SampleKind | null>(null)
  const load = async (kind: SampleKind) => {
    setBusy(kind)
    try {
      const res = await ingestionApi.loadSampleAlerts(kind)
      onDone(true, loadedText(res.data), res.data.loaded)
    } catch (e) {
      onDone(false, errorDetail(e, 'Could not load the example.'))
    } finally {
      notifyExampleChanged()
      setBusy(null)
      onClose()
    }
  }
  return (
    <Popup open={open} onClose={() => !busy && onClose()} title={WATCH_VIGIL_WORK} width={460}>
      <p className="text-sm text-tx-2 leading-relaxed">
        Which example? Each brings its own alerts, and its example site when no site of yours is applied.
      </p>
      <div className="flex flex-col gap-2.5 mt-4">
        {KINDS.map((k) => (
          <button
            key={k.kind}
            type="button"
            className="btn ghost justify-start text-left h-auto py-2.5"
            disabled={busy !== null}
            onClick={() => void load(k.kind)}
          >
            <span className="flex flex-col gap-0.5">
              <span className="font-semibold">{busy === k.kind ? 'Loading…' : k.title}</span>
              <span className="text-xs text-tx-3 font-normal whitespace-normal">{k.body}</span>
            </span>
          </button>
        ))}
      </div>
      <div className="flex justify-end mt-4">
        <button type="button" className="btn ghost" onClick={onClose} disabled={busy !== null}>
          Cancel
        </button>
      </div>
    </Popup>
  )
}
