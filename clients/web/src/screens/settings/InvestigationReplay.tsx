/* The investigation row's replay: start a one-candidate comparison on the row's
   model and show that model's newest kept result. The assignment itself saves
   on select, elsewhere. */
import { useEffect, useRef, useState } from 'react'
import { aiConfigApi, type InvestigationReplayResponse } from '../../services/api'
import { agreementText, falseCloseText } from '../../shared/autonomy'
import { fmtCost } from '../../shared/cost'
import { NotMeasured } from '../../shared/NotMeasured'

const POLL_MS = 2_000
const FALSE_CLOSE_SHOWN = 3

const REPLAY_STATUS = ['pending', 'running', 'failed', 'succeeded', 'stopped', 'not_run'] as const
type ReplayStatus = (typeof REPLAY_STATUS)[number]

const CLOSURE_LABEL: Record<string, string> = {
  resolved: 'Resolved',
  false_positive: 'False positive',
  duplicate: 'Duplicate',
  unable_to_resolve: 'Unable to resolve',
}

function replayStatus(status: string): ReplayStatus | null {
  return (REPLAY_STATUS as readonly string[]).includes(status) ? (status as ReplayStatus) : null
}

function httpStatus(e: unknown): number | undefined {
  return (e as { response?: { status?: number } })?.response?.status
}

function apiDetail(e: unknown, fallback: string): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : fallback
}

function money(usd: number): string {
  const digits = usd !== 0 && Math.abs(usd) < 0.01 ? 4 : 2
  return fmtCost(usd, undefined, digits)
}

function evidenceText(opened: boolean | null | undefined): string {
  if (opened === true) return 'evidence opened'
  if (opened === false) return 'evidence not opened'
  return 'evidence not recorded'
}

/** agreementText's "N reviews · X% agree", plus the replay's Wilson interval. */
function agreementLine(row: InvestigationReplayResponse): string | null {
  const base = agreementText({
    agreed: row.agreed,
    disagreed: row.disagreed,
    agreement_rate: row.agreement_rate ?? null,
  })
  if (!base) return null
  const low = row.agreement_wilson_low
  const high = row.agreement_wilson_high
  if (low == null || high == null) return base.text
  return `${base.text} · ${Math.round(low * 100)}–${Math.round(high * 100)}%`
}

function falseCloseLine(row: InvestigationReplayResponse): string | null {
  // falseCloseText reads answered / wilson_*; the replay names them replayed / false_close_wilson_*.
  return falseCloseText({
    false_close_rate: row.false_close_rate ?? null,
    answered: row.replayed,
    wilson_low: row.false_close_wilson_low ?? null,
    wilson_high: row.false_close_wilson_high ?? null,
  })
}

function RunningCounts({ row }: { row: InvestigationReplayResponse }) {
  return (
    <p className="aim-replay-line">
      {row.replayed} replayed · {row.skipped} skipped · {row.false_closes} {row.false_closes === 1 ? 'false close' : 'false closes'} · {row.total} total · {money(row.cost_usd)}
    </p>
  )
}

function SkippedAndCost({ row }: { row: InvestigationReplayResponse }) {
  return (
    <>
      <p className="aim-replay-line">Skipped {row.skipped}</p>
      <p className="aim-replay-line">{money(row.cost_usd)}</p>
    </>
  )
}

function FalseCloses({ items }: { items: InvestigationReplayResponse['false_close'] }) {
  const [more, setMore] = useState(false)
  if (items.length === 0) return null
  const shown = more ? items : items.slice(0, FALSE_CLOSE_SHOWN)
  const rest = items.length - shown.length
  return (
    <ul className="aim-replay-cases">
      {shown.map((item, i) => (
        <li key={`${item.case_id}-${i}`}>
          <span className="aim-replay-id">{item.case_id}</span>
          {' · '}
          {CLOSURE_LABEL[item.closure_category] ?? item.closure_category}
          {' · '}
          {item.disposition}
          {' · '}
          {evidenceText(item.evidence_opened)}
        </li>
      ))}
      {rest > 0 && (
        <li>
          <button type="button" className="aim-replay-more" onClick={() => setMore(true)}>
            +{rest}
          </button>
        </li>
      )}
    </ul>
  )
}

function Finished({ row }: { row: InvestigationReplayResponse }) {
  if (row.total === 0) {
    return (
      <>
        <p className="aim-replay-line">There were no qualifying cases.</p>
        <SkippedAndCost row={row} />
      </>
    )
  }
  return (
    <>
      <p className="aim-replay-line">{falseCloseLine(row) ?? <NotMeasured label="False close" />}</p>
      <FalseCloses items={row.false_close} />
      <p className="aim-replay-line">{agreementLine(row) ?? <NotMeasured label="Agreement" />}</p>
      <SkippedAndCost row={row} />
    </>
  )
}

function ReplayResult({ row, onStop, stopping }: { row: InvestigationReplayResponse; onStop: () => void; stopping: boolean }) {
  const status = replayStatus(row.status)
  if (status === null) return <p className="aim-replay-line">{row.status}</p>
  switch (status) {
    case 'pending':
      return <p className="aim-replay-line">Waiting for an earlier candidate in this comparison.</p>
    case 'running':
      return (
        <>
          <RunningCounts row={row} />
          {row.reason && <p className="aim-replay-line">{row.reason}</p>}
          <div className="aim-replay-top">
            <button type="button" className="btn ghost" disabled={stopping} onClick={onStop}>
              {stopping ? 'Stopping…' : 'Stop'}
            </button>
          </div>
        </>
      )
    case 'failed':
      return <p className="aim-replay-reason">{row.reason || 'Replay failed.'}</p>
    case 'not_run':
      return <p className="aim-replay-line">Not run: {row.reason || 'the comparison ended first'}.</p>
    case 'stopped':
      return (
        <>
          <p className="aim-replay-line">Stopped after {row.replayed + row.skipped} of {row.total} cases. The finished cases are kept.</p>
          <Finished row={row} />
        </>
      )
    case 'succeeded':
      return <Finished row={row} />
    default: {
      const unreachable: never = status
      return unreachable
    }
  }
}

const live = (row: InvestigationReplayResponse | null) => row?.status === 'running' || row?.status === 'pending'

export function InvestigationReplay({
  providerId,
  modelId,
  effort,
  baseline,
}: {
  providerId: string
  modelId: string
  // The candidate's effort; empty runs with none.
  effort: string
  // The current assignment re-run as the comparison's baseline.
  baseline: boolean
}) {
  const [row, setRow] = useState<InvestigationReplayResponse | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const [stopping, setStopping] = useState(false)
  const readGen = useRef(0)
  const startGen = useRef(0)
  const rowRef = useRef(row)
  rowRef.current = row

  const take = (next: InvestigationReplayResponse) => {
    // A read that started before this replay must not paint over it.
    setRow((cur) => (cur && cur.id > next.id ? cur : next))
    setNote(null)
  }

  const read = () => {
    if (!modelId) return
    const mine = ++readGen.current
    const started = startGen.current
    aiConfigApi
      .listComparisonResults({ model_id: modelId, limit: 1 })
      .then((res) => {
        if (mine !== readGen.current || started !== startGen.current) return
        const newest = res.data.results[0]
        if (newest) take(newest)
        else if (!rowRef.current) setNote(null)
      })
      .catch((e: unknown) => {
        if (mine !== readGen.current || started !== startGen.current) return
        if (!rowRef.current) setNote(apiDetail(e, 'Could not load the replay.'))
      })
  }

  useEffect(() => {
    let on = true
    const tick = () => {
      if (!on || document.visibilityState === 'hidden') return
      read()
    }
    tick()
    const id = window.setInterval(() => {
      if (live(rowRef.current)) tick()
    }, POLL_MS)
    const onVisible = () => {
      if (document.visibilityState !== 'visible') return
      // A hidden first load never read; a running replay keeps moving while the tab is away.
      if (!rowRef.current || live(rowRef.current)) read()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      on = false
      window.clearInterval(id)
      document.removeEventListener('visibilitychange', onVisible)
    }
    // read closes over the latest gens; the effect runs once.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const running = live(row)
  const canStart = !!providerId && !!modelId && !running && !starting

  const start = async () => {
    if (!providerId || !modelId || starting || running) return
    setStarting(true)
    const mine = ++startGen.current
    readGen.current += 1
    try {
      const res = await aiConfigApi.startComparison([
        { provider_id: providerId, model_id: modelId, effort: effort || null, baseline },
      ])
      const mineRow = res.data.candidates[0]
      if (mine === startGen.current && mineRow) take(mineRow)
    } catch (e: unknown) {
      if (mine !== startGen.current) return
      // Another model's comparison holds the run: this panel only reads its own model.
      if (httpStatus(e) === 409) {
        setNote('A comparison is already running. Start this one when it ends.')
        return
      }
      setNote(apiDetail(e, 'Could not start the replay.'))
    } finally {
      if (mine === startGen.current) setStarting(false)
    }
  }

  const stop = async () => {
    if (!row || stopping) return
    setStopping(true)
    try {
      const res = await aiConfigApi.stopComparison(row.comparison_id)
      const mineRow = res.data.candidates.find((c) => c.id === row.id)
      if (mineRow) take(mineRow)
    } catch (e: unknown) {
      setNote(apiDetail(e, 'Could not stop the replay.'))
    } finally {
      setStopping(false)
    }
  }

  return (
    <div className="aim-replay">
      <div className="aim-replay-top">
        <button type="button" className="btn ghost" disabled={!canStart} onClick={() => void start()}>
          {running || starting ? 'Replaying…' : 'Replay cases'}
        </button>
        {!providerId || !modelId ? <span className="aim-note">Assign a model before replaying.</span> : null}
      </div>
      {note && <p className="aim-replay-reason">{note}</p>}
      {row && (
        <ReplayResult key={`${row.id}:${row.status}`} row={row} onStop={() => void stop()} stopping={stopping} />
      )}
    </div>
  )
}
