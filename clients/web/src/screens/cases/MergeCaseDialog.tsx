import { useEffect, useRef, useState } from 'react'
import { casesApi } from '../../services/api'
import { mapQueueCase } from '../../data/mappers'
import type { CaseRow } from '../../data/data'
import { Popup } from '../../shared/ui'
import { StatePill } from '../../shared/StatePill'
import { ReopenReasonField } from '../../shared/reopenReason'
import { REOPEN_REASON_REQUIRED } from '../../shared/demoMode'
import { useAuth } from '../../contexts/AuthContext'
import { inputCls } from './CaseSections'
import { caseClosed, errorDetail, refusedText } from './caseFormat'
import { ConclusionQuestion, choiceNeeded, type ConclusionChoice } from './MergeConclusions'

const SHOWN = 15 // per read: the open cases and the closed ones are read apart
const DEBOUNCE_MS = 250
const MAX_HOPS = 10

/** A case the merge would go into. */
interface Target {
  id: string
  title: string
  closed: boolean
}

/** What choosing a case came to: the case to merge into, and the case it was merged away from, if any. */
type Chosen =
  | { state: 'checking'; id: string }
  | { state: 'ready'; target: Target; from?: string }
  | { state: 'blocked'; id: string; text: string }

/** Where a merged-away case's work went, followed to a case that is not merged away; null if it is not merged away. */
async function followMerges(start: Target, signal: AbortSignal): Promise<{ target: Target; hops: number } | { text: string } | null> {
  const seen = new Set([start.id])
  let at = start
  let hops = 0
  while (at.closed && hops < MAX_HOPS) {
    const { data } = await casesApi.getRelationships(at.id)
    if (signal.aborted) return null
    // The latest merge: a case reopened and merged again has more than one row.
    const rows = (data.relationships ?? []).filter((r) => r.relationship_type === 'merged_into' && r.related_case_id)
    const row = rows.sort((a, b) => (b.relationship_id ?? 0) - (a.relationship_id ?? 0))[0]
    if (!row) return hops ? { target: at, hops } : null
    const next = row.related_case_id as string
    if (seen.has(next)) return { text: `${start.id} and ${next} were merged into each other.` }
    seen.add(next)
    at = { id: next, title: row.related_title || next, closed: row.related_status === 'closed' }
    hops += 1
  }
  return hops ? { target: at, hops } : null
}

export function MergeCaseDialog({ open, c, acrossTeams, onRefused, onClose, onMerged }: {
  open: boolean
  c: CaseRow | null
  /** The case's answer: whether this person may merge it into another team's case. */
  acrossTeams: boolean
  /** Re-read the case after a refusal, so its answers follow. */
  onRefused: () => void
  onClose: () => void
  onMerged: () => void
}) {
  const { refreshUser } = useAuth()
  const [text, setText] = useState('')
  const [rows, setRows] = useState<CaseRow[]>([])
  const [more, setMore] = useState(false)
  const [searching, setSearching] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [loadKey, setLoadKey] = useState(0)
  const [chosen, setChosen] = useState<Chosen | null>(null)
  const [why, setWhy] = useState('')
  const [whyErr, setWhyErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const checking = useRef<AbortController | null>(null)
  // Which conclusion stands on the target, asked only when the server says so (#7168).
  const [question, setQuestion] = useState<ReturnType<typeof choiceNeeded>>(null)
  const [choice, setChoice] = useState<ConclusionChoice | null>(null)
  const [choiceWhy, setChoiceWhy] = useState('')
  const [choiceErr, setChoiceErr] = useState('')
  const clearQuestion = () => { setQuestion(null); setChoice(null); setChoiceWhy(''); setChoiceErr('') }

  useEffect(() => {
    if (!open) return
    setText('')
    setChosen(null)
    setWhy('')
    setWhyErr('')
    setErr('')
    clearQuestion()
  }, [open])

  // Search by ID or title: open and closed cases are read apart (the list leaves closed ones out unless asked).
  // Each keystroke cancels the read before it.
  useEffect(() => {
    if (!open) return
    const ctl = new AbortController()
    setSearching(true)
    setLoadError('')
    const timer = setTimeout(() => {
      const query = text.trim() || undefined
      Promise.all([false, true].map((closed) => casesApi.getAll({ query, closed, limit: SHOWN }, ctl.signal)))
        .then((pages) => {
          setMore(pages.some((res) => res.data.has_more))
          setRows(pages.flatMap((res) => (res.data.cases ?? []).filter((x) => x.case_id !== c?.id).map((x) => mapQueueCase(x))))
          setSearching(false)
        })
        .catch((e) => {
          if (ctl.signal.aborted) return
          setLoadError(errorDetail(e, 'Failed to load cases'))
          setSearching(false)
        })
    }, text ? DEBOUNCE_MS : 0)
    return () => { clearTimeout(timer); ctl.abort() }
  }, [open, text, loadKey, c?.id])

  // Without the cross-team answer, only this case's own team is offered.
  const candidates = acrossTeams ? rows : rows.filter((r) => r.teamId === c?.teamId)
  const leftOut = candidates.length < rows.length

  const refuse = (id: string, message: string) => setChosen({ state: 'blocked', id, text: message })

  // A case merged away is not merged into: its work is on the case it went into, which is offered instead.
  const choose = async (start: Target, from?: string) => {
    checking.current?.abort()
    const ctl = new AbortController()
    checking.current = ctl
    setErr('')
    clearQuestion()
    setChosen({ state: 'checking', id: start.id })
    try {
      const found = await followMerges(start, ctl.signal)
      if (ctl.signal.aborted) return
      if (found && 'text' in found) return refuse(start.id, found.text)
      const target = found?.target ?? start
      if (target.id === c?.id) return refuse(start.id, `${start.id} was merged into ${c.id}, this case. There is nothing to merge.`)
      setChosen({ state: 'ready', target, from: found ? start.id : from })
    } catch (e) {
      if (ctl.signal.aborted) return
      refuse(start.id, errorDetail(e, 'Couldn’t check that case'))
    }
  }

  const submit = async () => {
    if (!c || chosen?.state !== 'ready') return
    const { target } = chosen
    const reason = why.trim()
    if (target.closed && !reason) { setWhyErr(REOPEN_REASON_REQUIRED); return }
    if (question && !choice) { setChoiceErr('Choose which conclusion stands.'); return }
    if (question && !choiceWhy.trim()) { setChoiceErr('Say why: your choice needs a reason.'); return }
    setBusy(true)
    setErr('')
    setChoiceErr('')
    try {
      await casesApi.merge(
        target.id,
        c.id,
        target.closed ? reason : undefined,
        question && choice ? { conclusion_choice: choice, conclusion_reason: choiceWhy.trim() } : undefined,
      )
      onMerged()
      onClose()
    } catch (e) {
      const shut = caseClosed(e)
      const asked = choiceNeeded(e)
      if (asked) {
        // Asked instead of failing: the refusal carries both conclusions; a second ask keeps what was typed.
        if (question) setChoiceErr(errorDetail(e, 'Choose which conclusion stands.'))
        setQuestion(asked)
      } else if (shut?.merged_into) {
        // Merged away since the search, or its link is one this person can't read: the server names where it went.
        const home = shut.merged_into
        try {
          const { data } = await casesApi.getById(home)
          void choose({ id: home, title: data.title || home, closed: data.status === 'closed' }, target.id)
        } catch {
          refuse(target.id, `${target.id} was merged into ${home}, a case you can’t read, so it can’t be offered.`)
        }
      } else {
        setErr(shut ? errorDetail(e, 'Merge failed') : refusedText(e, 'Merge failed', refreshUser, onRefused))
      }
    } finally {
      setBusy(false)
    }
  }

  const ready = chosen?.state === 'ready' ? chosen : null

  return (
    <Popup open={open} onClose={onClose} title="Merge case" width={520}>
      <div className="flex flex-col gap-3.5">
        <p className="text-[13px] text-tx-2 leading-[1.5] m-0">
          Merge <span className="mono text-tx">{c?.id}</span> into another case. Everything on this case moves to the
          target, and this case is closed. A merge can’t be undone.
        </p>
        <label className="flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3">
          <span>Merge into</span>
          <input
            className={inputCls}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search by case ID or title"
            aria-label="Search cases by ID or title"
            autoFocus
          />
        </label>
        <ul className="m-0 p-0 list-none flex flex-col gap-px max-h-[240px] overflow-y-auto rounded-[10px]" aria-label="Cases to merge into" aria-busy={searching}>
          {candidates.map((r) => {
            const picked = !!chosen && (chosen.state === 'ready' ? chosen.from ?? chosen.target.id : chosen.id) === r.id
            return (
              <li key={r.id}>
                <button
                  type="button"
                  className="w-full flex flex-wrap items-center gap-x-2 gap-y-0.5 px-3 py-2 text-left text-[13px] border-0 cursor-pointer text-tx"
                  style={{ background: picked ? 'var(--bg3)' : 'var(--bg2)' }}
                  aria-pressed={picked}
                  onClick={() => void choose({ id: r.id, title: r.title, closed: r.status === 'closed' })}
                >
                  <span className="mono shrink-0">{r.id}</span>
                  <span className="min-w-0 flex-1 basis-40 truncate" title={r.title}>{r.title}</span>
                  {r.status === 'closed' && <span className="shrink-0"><StatePill state="closed" /></span>}
                </button>
              </li>
            )
          })}
        </ul>
        {!searching && !loadError && candidates.length === 0 && (
          <p className="text-xs text-tx-3 m-0">{text.trim() ? 'No case matches that ID or title.' : 'No other cases to merge into.'}</p>
        )}
        {more && !searching && (
          <p className="text-xs text-tx-3 m-0">There are more matches than shown. Type more of the ID or title to narrow them.</p>
        )}
        {leftOut && (
          <p className="text-xs text-tx-3 m-0">
            Cases in other teams are left out. Merging across teams needs membership of this case’s team, or access to move cases.
          </p>
        )}
        {loadError && (
          <div role="alert" className="text-[13px]" style={{ color: 'var(--crit)' }}>
            Couldn’t load cases: {loadError}{' '}
            <button type="button" className="btn ghost" onClick={() => setLoadKey((k) => k + 1)}>Retry</button>
          </div>
        )}
        {chosen?.state === 'checking' && <p className="text-xs text-tx-3 m-0" role="status">Checking {chosen.id}…</p>}
        {chosen?.state === 'blocked' && (
          <div role="alert" className="text-[13px]" style={{ color: 'var(--crit)' }}>{chosen.text}</div>
        )}
        {ready && (
          <div className="flex flex-col gap-2.5">
            {ready.from && (
              <p className="text-[13px] text-tx-2 leading-[1.5] m-0" role="status">
                <span className="mono text-tx">{ready.from}</span> was merged into{' '}
                <span className="mono text-tx">{ready.target.id}</span>, so this merge goes into{' '}
                <span className="mono text-tx">{ready.target.id}</span> instead.
              </p>
            )}
            <p className="text-[13px] text-tx m-0">
              Into <span className="mono">{ready.target.id}</span> · {ready.target.title}
            </p>
            {ready.target.closed && (
              <>
                <p className="text-[13px] text-tx-2 leading-[1.5] m-0">This case is closed. Merging reopens it.</p>
                <ReopenReasonField value={why} onChange={(v) => { setWhy(v); setWhyErr('') }} error={whyErr} />
              </>
            )}
          </div>
        )}
        {ready && question && c && (
          <ConclusionQuestion
            refusal={question}
            source={c.id}
            target={ready.target.id}
            choice={choice}
            reason={choiceWhy}
            error={choiceErr}
            busy={busy}
            onChoice={(next) => { setChoice(next); setChoiceErr('') }}
            onReason={(next) => { setChoiceWhy(next); setChoiceErr('') }}
          />
        )}
        {err && <div role="alert" className="text-[13px]" style={{ color: 'var(--crit)' }}>{err}</div>}
        <div className="flex justify-end gap-2.5">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <button className="btn primary" onClick={() => void submit()} disabled={busy || !ready}>
            {busy ? 'Merging…' : question ? 'Choose and merge' : ready?.target.closed ? 'Reopen and merge' : 'Merge case'}
          </button>
        </div>
      </div>
    </Popup>
  )
}
