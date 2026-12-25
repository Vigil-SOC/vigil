import { useEffect, useState } from 'react'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { UtcTime } from '../../shared/UtcTime'
import { useAuth } from '../../contexts/AuthContext'
import { EDIT_ACCESS, SectionCard, useResource } from './CaseSections'
import { refusedText } from './caseFormat'
import { ClosedRefusal, refusedBy, type Refused } from './ClosedRefusal'

type Listing = Schema<'CaseIndicatorConfirmationsResponse'>
type Item = Listing['indicators'][number]

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

/** What Vigil holds for a confirmed indicator: distinct findings and their span. */
function Figures({ item, restricted }: { item: Item; restricted: boolean }) {
  const f = item.figures
  if (!item.confirmed || !f) return null
  return (
    <div className="side-meta feed-ind-figures">
      {f.count > 0 ? (
        <>
          Seen in {plural(f.count, 'finding')} · first <UtcTime at={f.first_seen} /> · last <UtcTime at={f.last_seen} utc />
        </>
      ) : (
        restricted ? 'Not counted: the case is restricted.' : 'No finding counted yet.'
      )}
      {f.no_time > 0 && <> · {plural(f.no_time, 'finding')} left out: no time</>}
    </div>
  )
}

/** Whether Vigil's sighting is in OpenCTI. Sent only while Vigil writes there (Write As set). */
function Sighting({ item }: { item: Item }) {
  const s = item.sighting
  if (!s) return null
  if (s.state === 'not_written') {
    return <div className="side-meta" style={{ color: 'var(--high)' }}>Sighting not written to OpenCTI: {s.reason}</div>
  }
  return (
    <div className="side-meta">
      {s.state === 'written' ? (
        <>Sighting in OpenCTI: count {s.count ?? 0} · written <UtcTime at={s.written_at} utc /></>
      ) : (
        'Sighting not yet written to OpenCTI'
      )}
    </div>
  )
}

/** The OpenCTI indicators a case matched, each with an unticked "really seen" box.
 *  On the case page and in the close dialog; renders nothing when the case matched none.
 *  A tick is its own act, written at once: closing the case confirms nothing. */
export function FeedIndicators({ caseId, variant, onWritten, refresh = 0 }: {
  caseId: string
  variant: 'side' | 'dialog'
  onWritten?: () => void
  /** Bumped when another copy (the close dialog's) wrote, so this one reads again. */
  refresh?: number
}) {
  const { data, reload } = useResource<Listing>(caseId, () =>
    casesApi.getIndicatorConfirmations(caseId).then((r) => r.data),
  )
  useEffect(() => {
    if (refresh) reload()
  }, [refresh, reload])
  const [busy, setBusy] = useState<string | null>(null)
  const [writeError, setWriteError] = useState<string | null>(null)
  const [refused, setRefused] = useState<Refused | null>(null)
  const { can, refreshUser } = useAuth()
  // One rule for both: ticking is the PUT, unticking the DELETE.
  const canTick = can('put /api/cases/{case_id}/indicator-confirmations/{stix_id}') && can('delete /api/cases/{case_id}/indicator-confirmations/{stix_id}')
  const items = data?.indicators || []
  if (!items.length) return null

  const toggle = async (item: Item, seen: boolean) => {
    setBusy(item.stix_id)
    setWriteError(null)
    setRefused(null)
    try {
      await (seen ? casesApi.confirmIndicator : casesApi.withdrawIndicator)(caseId, item.stix_id)
    } catch (e) {
      const shut = refusedBy(e, () => void toggle(item, seen))
      if (shut) setRefused(shut)
      else setWriteError(refusedText(e, 'Couldn’t save the confirmation', refreshUser, reload))
      return
    } finally {
      setBusy(null)
    }
    reload()
    onWritten?.()
  }

  const list = (
    <>
      <p className="muted feed-ind-note">
        {canTick ? 'Tick one only if the evidence shows that indicator was really seen. Closing the case confirms nothing.' : EDIT_ACCESS}
      </p>
      {data?.restricted && <p className="muted feed-ind-note">This case is restricted, so its confirmations are not counted.</p>}
      {refused && <ClosedRefusal refused={refused} onDismiss={() => setRefused(null)} />}
      {writeError && <p role="alert" className="text-crit">{writeError}</p>}
      <ul className="side-rows">
        {items.map((i) => (
          <li key={i.stix_id}>
            {canTick ? (
              <label className="feed-ind-check">
                <input
                  type="checkbox"
                  aria-label={`${i.value}: this indicator was really seen`}
                  checked={i.confirmed}
                  disabled={busy !== null}
                  onChange={(e) => void toggle(i, e.target.checked)}
                />
                <span className="side-row-main mono" title={i.value || undefined}>{i.value}</span>
              </label>
            ) : (
              // Read-only: the value, with "Confirmed by …" below saying whether it was ticked.
              <div className="side-row-main mono" title={i.value || undefined}>{i.value}</div>
            )}
            <div className="side-meta mono feed-ind-pattern" title={i.pattern || undefined}>{i.pattern || i.stix_id}</div>
            <div className="side-meta">
              {[(i.indicator_type || '').toUpperCase(), 'OpenCTI', i.offered ? '' : 'No longer matched on this case', i.confirmed ? `Confirmed by ${i.confirmed_by}${i.confirmed_by_kind === 'agent' ? ' (agent)' : ''}` : ''].filter(Boolean).join(' · ')}
            </div>
            <Figures item={i} restricted={!!data?.restricted} />
            <Sighting item={i} />
          </li>
        ))}
      </ul>
    </>
  )

  if (variant === 'dialog') {
    return (
      <div className="flex min-w-0 flex-col gap-1.5">
        <span className="text-xs font-semibold uppercase tracking-wide text-tx-3">This indicator was really seen</span>
        {list}
      </div>
    )
  }
  return (
    <details className="case-fold">
      <summary>Feed indicators</summary>
      <SectionCard title="This indicator was really seen" count={`${items.filter((i) => i.confirmed).length} of ${items.length}`}>
        {list}
      </SectionCard>
    </details>
  )
}
