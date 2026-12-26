import { useEffect, useState } from 'react'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { Popup, Select } from '../../shared/ui'
import { inputCls } from './CaseSections'
import { errorDetail } from './caseFormat'

type Review = Schema<'OpenCTIReviewResponse'>
type Ioc = Schema<'CaseIOCSchema'>

const labelCls = 'flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3'
const helpCls = 'text-[11.5px] font-normal normal-case tracking-normal text-tx-3 leading-[1.45]'

/** Review and send a closed case to OpenCTI as one report (#6959). The server checks it all again. */
export function OpenCTISendDialog({ open, caseId, defaultTitle, defaultSummary, onClose, onSent }: {
  open: boolean
  caseId: string
  defaultTitle: string
  defaultSummary: string
  onClose: () => void
  onSent: () => void
}) {
  const [title, setTitle] = useState('')
  const [summary, setSummary] = useState('')
  const [marking, setMarking] = useState('TLP:AMBER')
  const [review, setReview] = useState<Review | null>(null)
  const [iocs, setIocs] = useState<Ioc[] | null>(null)
  const [ticked, setTicked] = useState<Set<number>>(new Set())
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [sent, setSent] = useState<Schema<'OpenCTISendResponse'> | null>(null)

  useEffect(() => {
    if (!open) return
    setTitle(defaultTitle)
    setSummary(defaultSummary)
    setMarking('TLP:AMBER')
    setTicked(new Set())
    setErr('')
    setSent(null)
    setReview(null)
    setIocs(null)
    casesApi.getIOCs(caseId)
      .then((res) => setIocs(res.data.iocs))
      .catch((e) => setErr(errorDetail(e, 'Couldn’t read the case’s indicators')))
    // Read when the dialog opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, caseId])

  // The server's review: what may be offered, and any listed value in the text. Re-asked as the text changes.
  useEffect(() => {
    if (!open) return
    let cancelled = false
    const timer = window.setTimeout(() => {
      casesApi.reviewOpenCTI(caseId, { title, summary })
        .then((res) => {
          if (cancelled) return
          setReview(res.data)
          setMarking((m) => (res.data.markings.includes(m) ? m : res.data.default_marking))
        })
        .catch((e) => { if (!cancelled) setErr(errorDetail(e, 'Couldn’t check the report against the do-not-share list')) })
    }, 300)
    return () => { cancelled = true; window.clearTimeout(timer) }
  }, [open, caseId, title, summary])

  const offeredIds = new Set(review?.offered_ioc_ids ?? [])
  const offered = (iocs ?? []).filter((i) => i.ioc_id != null && offeredIds.has(i.ioc_id))
  const listed = review?.listed ?? []
  // The report's name is fixed at the first send; later sends add to it.
  const fixedName = review?.report?.name ?? null
  // "Hide identities in shared channels" is on: the text goes out hidden (#7248).
  const hidden = review?.identities_hidden ? review : null
  const outContexts = (hidden?.outgoing?.contexts ?? []).filter((c) => ticked.has(c.ioc_id))

  const toggle = (id: number, on: boolean) => setTicked((prev) => {
    const next = new Set(prev)
    if (on) next.add(id)
    else next.delete(id)
    return next
  })

  const submit = async () => {
    setBusy(true)
    setErr('')
    try {
      const res = await casesApi.sendOpenCTI(caseId, { title, summary, marking, ioc_ids: [...ticked] })
      setSent(res.data)
      onSent()
    } catch (e) {
      setErr(errorDetail(e, 'Couldn’t send the case to OpenCTI'))
    } finally {
      setBusy(false)
    }
  }

  if (sent) {
    return (
      <Popup open={open} onClose={onClose} title="Sent to OpenCTI" width={520}>
        <div className="flex flex-col gap-3.5">
          <p className="m-0 text-[13px] leading-[1.5] text-tx-2 [overflow-wrap:anywhere]">
            {sent.sent} indicator{sent.sent === 1 ? '' : 's'} sent to the report{' '}
            <a className="text-accent-2 no-underline hover:underline" href={sent.url} target="_blank" rel="noreferrer">{sent.name}</a>
            {sent.referenced > 0 && `. ${sent.referenced} OpenCTI already held ${sent.referenced === 1 ? 'is' : 'are'} referenced, not changed`}.
          </p>
          <div className="flex justify-end">
            <button className="btn primary" onClick={onClose}>Done</button>
          </div>
        </div>
      </Popup>
    )
  }

  const blocked = listed.length > 0 || ticked.size === 0 || !title.trim() || !!review?.refused
  return (
    <Popup open={open} onClose={onClose} title="Send to OpenCTI" width={560}>
      <div className="flex min-w-0 flex-col gap-3.5">
        {review?.refused && <p role="alert" className="m-0 text-[13px] text-crit">This case can’t be sent: {review.refused}.</p>}
        <label className={labelCls}>
          <span>Report title</span>
          {fixedName
            ? <span className="text-[13px] font-normal normal-case tracking-normal text-tx [overflow-wrap:anywhere]">{fixedName}</span>
            : <input className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} />}
          <span className={helpCls}>
            {fixedName
              ? 'Fixed at the first send. This send adds to the same report and replaces its summary.'
              : 'The report is named with this title and the case id, and keeps that name on later sends.'}
          </span>
        </label>
        <label className={labelCls}>
          <span>Summary</span>
          <textarea className={inputCls} rows={4} value={summary} onChange={(e) => setSummary(e.target.value)} style={{ resize: 'vertical' }} />
        </label>
        {listed.length > 0 && (
          <div role="alert" className="text-[13px] leading-[1.45] text-crit [overflow-wrap:anywhere]">
            {listed.map((l) => (
              <div key={`${l.field}:${l.value}`}>The {l.field} holds <span className="mono">{l.value}</span>, which is on the do-not-share list. Remove it to send.</div>
            ))}
          </div>
        )}
        <label className={labelCls}>
          <span>Marking</span>
          <Select value={marking} options={(review?.markings ?? ['TLP:AMBER']).map((m) => ({ value: m, label: m }))} onSelect={setMarking} label="Marking" />
        </label>
        <div className="flex min-w-0 flex-col gap-1.5">
          <span className="text-xs font-semibold uppercase tracking-wide text-tx-3">Indicators to send</span>
          <p className="muted feed-ind-note">
            Only recorded addresses, domains, URLs and hashes are offered; false positives are not. One OpenCTI already holds is referenced, never changed.
          </p>
          {review && review.withheld > 0 && (
            <p className="muted feed-ind-note">{review.withheld} left out by the do-not-share list.</p>
          )}
          {hidden && (
            <p className="muted feed-ind-note">
              Identities are hidden by the “Hide identities in shared channels” setting.
              {hidden.hidden_out > 0 && ` ${hidden.hidden_out} internal address${hidden.hidden_out === 1 ? '' : 'es'} left out.`}
            </p>
          )}
          {iocs === null || review === null ? (
            <p className="muted feed-ind-note">Loading…</p>
          ) : offered.length === 0 ? (
            <p className="muted feed-ind-note">No indicator on this case can be sent.</p>
          ) : (
            <ul className="side-rows">
              {offered.map((i) => (
                <li key={i.ioc_id}>
                  <label className="feed-ind-check">
                    <input type="checkbox" checked={ticked.has(i.ioc_id!)} onChange={(e) => toggle(i.ioc_id!, e.target.checked)} disabled={busy} />
                    <span className="side-row-main mono" title={i.value || undefined}>{i.value}</span>
                  </label>
                  <div className="side-meta">{[(i.ioc_type || '').toUpperCase(), i.threat_level].filter(Boolean).join(' · ')}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
        {hidden?.outgoing && (
          <div className="flex min-w-0 flex-col gap-1.5">
            <span className="text-xs font-semibold uppercase tracking-wide text-tx-3">What OpenCTI receives</span>
            <div className="text-[13px] leading-[1.45] text-tx [overflow-wrap:anywhere]">{hidden.outgoing.name}</div>
            {hidden.outgoing.summary && (
              <div className="whitespace-pre-wrap text-[13px] leading-[1.45] text-tx-2 [overflow-wrap:anywhere]">{hidden.outgoing.summary}</div>
            )}
            {outContexts.length > 0 && (
              <ul className="side-rows">
                {outContexts.map((c) => (
                  <li key={c.ioc_id}>
                    <span className="side-row-main mono">{offered.find((i) => i.ioc_id === c.ioc_id)?.value}</span>
                    <div className="side-meta [overflow-wrap:anywhere]">{c.context || 'No description'}</div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {err && <div role="alert" className="text-[13px] text-crit [overflow-wrap:anywhere]">{err}</div>}
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={() => void submit()} disabled={busy || blocked}>
            {busy ? 'Sending…' : ticked.size ? `Send ${ticked.size} indicator${ticked.size === 1 ? '' : 's'}` : 'Send'}
          </button>
        </div>
      </div>
    </Popup>
  )
}
