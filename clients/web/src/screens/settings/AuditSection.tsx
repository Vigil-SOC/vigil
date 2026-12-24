import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { initials } from '../../data/mappers'
import { AUDIT_PAGE, auditApi, type AuditEntry, type AuditPrincipal, type AuditFeedHealth, type AuditFilter, type AuditRetention, type AuditTip, type AuditVerify } from '../../services/api'
import { FilterChip } from '../../shared/FilterChip'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { LevelBadge } from '../../shared/LevelBadge'
import { PageHead } from '../../shared/PageHead'
import { EmptyState, FilterButton } from '../../shared/ui'
import { utcDayClock } from '../../shared/utc'
import { inputCls } from '../cases/CaseSections'
import AuditFeedCard from './AuditFeedCard'
import type { SectionProps } from './types'
import { refusalOf } from '../../shared/decisionOffer'
import { readFailText, useFailText } from './refusals'
import './audit.css'

const TRAIL_REFUSED = 'The trail isn’t shown: your role can’t read it.'

export const AUDIT_DESC =
  'Every recorded action on one hash-chained trail: who did it, for whom, and what came of it. Filter it, open an entry, verify a range, or export it.'

const OUTCOMES = ['done', 'denied', 'outcome unknown', 'recorded late'] as const
const ATTRIBUTIONS = [
  { value: 'verified', label: 'Verified' },
  { value: 'matched by name', label: 'Matched by name' },
  { value: 'unverified legacy', label: 'Unverified legacy' },
]
const KINDS = [
  { value: 'person', label: 'People' },
  { value: 'service_account', label: 'Service accounts' },
  { value: 'agent', label: 'Agents' },
  { value: 'system', label: 'System' },
]
const TEXT_FIELDS = [
  { key: 'actor', label: 'Actor', hint: 'Principal id' },
  { key: 'person', label: 'Person', hint: 'Did it, or it was done for them' },
  { key: 'area', label: 'Area', hint: 'e.g. config, agent, case' },
  { key: 'object', label: 'Object', hint: 'e.g. a case id' },
] as const

/** What the controls hold; since and until are datetime-local values in the viewer's zone. */
export interface AuditDraft {
  since: string
  until: string
  actor: string
  person: string
  kind: string
  area: string
  object: string
  outcome: string
  attribution: string
}

export const EMPTY_DRAFT: AuditDraft = {
  since: '', until: '', actor: '', person: '', kind: '', area: '', object: '', outcome: '', attribution: '',
}

function isoOf(local: string): string {
  const t = local ? new Date(local) : null
  return t && !Number.isNaN(t.getTime()) ? t.toISOString() : ''
}

/** The controls as the trail filter: times go out as UTC ISO. */
export function auditFilter(draft: AuditDraft): AuditFilter {
  return { ...draft, since: isoOf(draft.since), until: isoOf(draft.until) }
}

const cap = (s: string) => s[0].toUpperCase() + s.slice(1)

function str(value: unknown): string {
  if (value == null || value === '') return ''
  if (typeof value === 'string') return value
  if (typeof value === 'object' && 'id' in value && typeof (value as { id: unknown }).id === 'string') return (value as { id: string }).id
  return JSON.stringify(value)
}

const attributionWord = (value: unknown) => str(value).replace(/_/g, ' ')

// What the entry acted on: its object, the target an agent tool call names, or its case.
const subjectOf = (e: AuditEntry) => str(e.payload.object) || str(e.payload.target) || str(e.payload.case_id)

const KIND_WORD: Record<string, string> = { person: 'Person', service_account: 'Service account', agent: 'Agent', system: 'System' }

/** A principal as a reader names them: the label, else the id (blank once erased). */
function nameOf(p: AuditPrincipal | null | undefined, fallback = ''): string {
  return p?.label || p?.id || fallback
}

/** The second line under a name: its kind, and whether it is deleted or erased. */
function kindLine(p: AuditPrincipal | null | undefined): string {
  if (!p) return ''
  const kind = (p.kind && KIND_WORD[p.kind]) || 'Unknown principal'
  return [kind, p.erased ? 'erased' : '', p.deleted ? 'deleted' : ''].filter(Boolean).join(' · ')
}

export default function AuditSection({ notify }: SectionProps) {
  const [draft, setDraft] = useState<AuditDraft>(EMPTY_DRAFT)
  const filter = useMemo(() => auditFilter(draft), [draft])
  const [query, setQuery] = useState(filter) // typed fields settle before a read
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [tip, setTip] = useState<AuditTip | null>(null)
  const [feed, setFeed] = useState<AuditFeedHealth | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [more, setMore] = useState(false)
  const [moreError, setMoreError] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  const [reload, setReload] = useState(0)
  const [exporting, setExporting] = useState(false)
  const [refused, setRefused] = useState(false)
  const ticket = useRef(0)
  const { can, refreshUser } = useAuth()
  const failText = useFailText()

  useEffect(() => {
    const t = setTimeout(() => setQuery(filter), 300)
    return () => clearTimeout(t)
  }, [filter])

  const read = useCallback(async (after?: number) => {
    const mine = ++ticket.current
    if (after == null) setPhase('loading')
    setMoreError('')
    try {
      const res = await auditApi.entries(query, after)
      if (mine !== ticket.current) return
      const page = res.data.entries
      setEntries((rows) => (after == null ? page : [...rows, ...page]))
      setTip(res.data.tip)
      if (res.data.feed) setFeed(res.data.feed)
      setMore(page.length >= AUDIT_PAGE)
      setRefused(false)
      setPhase('ready')
    } catch (e) {
      if (mine !== ticket.current) return
      // a refusal means the role changed: re-read who the person is, and say so, with no Retry
      const denied = refusalOf(e) === 'permission'
      if (denied) void refreshUser()
      setRefused(denied)
      // a failed next page keeps the rows already shown
      if (after != null) return setMoreError(readFailText(e, TRAIL_REFUSED, 'The next page could not be read.'))
      setError(readFailText(e, TRAIL_REFUSED, 'The trail could not be read.'))
      setPhase('error')
    }
  }, [query, refreshUser])

  useEffect(() => {
    setOpen(null)
    read()
  }, [read, reload])

  const set = (patch: Partial<AuditDraft>) => setDraft((d) => ({ ...d, ...patch }))
  const typed = TEXT_FIELDS.filter((f) => draft[f.key].trim()).length + (draft.since ? 1 : 0) + (draft.until ? 1 : 0)
  const anyFilter = Object.values(draft).some((v) => v.trim())

  const exportTrail = async () => {
    setExporting(true)
    setQuery(filter) // what the controls say now, not the last settled read
    try {
      await auditApi.download(filter)
    } catch (e) {
      notify('err', failText(e, 'Export failed'))
    } finally {
      setExporting(false)
    }
  }

  return (
    <>
      <PageHead
        title="Audit"
        description={AUDIT_DESC}
        actions={
          <>
            <FilterButton
              activeCount={typed}
              onClearAll={() => set({ since: '', until: '', actor: '', person: '', area: '', object: '' })}
            >
              {TEXT_FIELDS.map((f) => (
                <label key={f.key} className="filter-grp">
                  <span className="filter-grp-label">{f.label}</span>
                  <input aria-label={`${f.key} filter`} placeholder={f.hint} className={inputCls} value={draft[f.key]} onChange={(e) => set({ [f.key]: e.target.value })} />
                </label>
              ))}
              <label className="filter-grp">
                <span className="filter-grp-label">Since</span>
                <input type="datetime-local" aria-label="Since" className={inputCls} value={draft.since} onChange={(e) => set({ since: e.target.value })} />
              </label>
              <label className="filter-grp">
                <span className="filter-grp-label">Until</span>
                <input type="datetime-local" aria-label="Until" className={inputCls} value={draft.until} onChange={(e) => set({ until: e.target.value })} />
              </label>
            </FilterButton>
            <button className="btn ghost icon" title="Refresh" aria-label="Refresh" onClick={() => setReload((k) => k + 1)}><Icon name="refresh" /></button>
            {can('get /api/audit/export') && (
              <button className="btn ghost" onClick={exportTrail} disabled={exporting}><Icon name="download" /> Export</button>
            )}
          </>
        }
      />

      <div className="audit-top">
        {can('get /api/audit/verify') && <VerifyCard tip={tip} />}
        <RetentionCard notify={notify} />
        <FeedHealth feed={feed} />
      </div>
      {/* its own row, so the boxes above keep their height; a save re-reads the trail, which carries Feed health */}
      <AuditFeedCard notify={notify} onSaved={() => setReload((k) => k + 1)} />

      <div className="audit-chips">
        <div className="chip-group" role="group" aria-label="Outcome">
          <FilterChip list label="Any outcome" active={!draft.outcome} onClick={() => set({ outcome: '' })} />
          {OUTCOMES.map((o) => (
            <FilterChip key={o} list label={cap(o)} active={draft.outcome === o} onClick={() => set({ outcome: draft.outcome === o ? '' : o })} />
          ))}
        </div>
        <div className="chip-group" role="group" aria-label="Attribution">
          <FilterChip list label="Any attribution" active={!draft.attribution} onClick={() => set({ attribution: '' })} />
          {ATTRIBUTIONS.map((a) => (
            <FilterChip key={a.value} list label={a.label} active={draft.attribution === a.value} onClick={() => set({ attribution: draft.attribution === a.value ? '' : a.value })} />
          ))}
        </div>
        <div className="chip-group" role="group" aria-label="Actor kind">
          <FilterChip list label="Everyone" active={!draft.kind} onClick={() => set({ kind: '' })} />
          {KINDS.map((k) => (
            <FilterChip key={k.value} list label={k.label} active={draft.kind === k.value} onClick={() => set({ kind: draft.kind === k.value ? '' : k.value })} />
          ))}
        </div>
      </div>

      <div className="audit-card">
        <div className="audit-grid" role="table" aria-label="Audit trail">
          <div className="ag-row ag-head" role="row">
            <span role="columnheader">Seq</span>
            <span role="columnheader">When (UTC)</span>
            <span role="columnheader">Actor</span>
            <span role="columnheader">
              What it was
              <span className="col-low-note">Outcome and marks are hidden while Ask Vigil is open</span>
            </span>
            <span role="columnheader" className="col-low">Outcome</span>
            <span role="columnheader" className="col-low">Marks</span>
          </div>
          <div role="rowgroup">
            {phase === 'loading' && <div className="ag-state"><EmptyState loading table compact icon="clock" title="Reading the trail…" /></div>}
            {phase === 'error' && (
              <div className="ag-state">
                <EmptyState error table icon="alert" title="Couldn’t read the trail" body={error} primary={refused ? undefined : { label: 'Retry', onClick: () => setReload((k) => k + 1), icon: 'refresh' }} />
              </div>
            )}
            {phase === 'ready' && entries.length === 0 && (
              <div className="ag-state">
                <EmptyState
                  table
                  icon={anyFilter ? 'filter' : 'shield'}
                  title={anyFilter ? 'No entries match these filters' : 'The trail has no entries yet'}
                  primary={anyFilter ? { label: 'Clear filters', onClick: () => setDraft(EMPTY_DRAFT), icon: 'close' } : undefined}
                />
              </div>
            )}
            {phase === 'ready' && entries.map((e) => (
              <Fragment key={e.seq}>
                <div
                  role="row"
                  tabIndex={0}
                  aria-expanded={open === e.seq}
                  className={`ag-row ag-entry${open === e.seq ? ' open' : ''}`}
                  onClick={() => setOpen(open === e.seq ? null : e.seq)}
                  onKeyDown={(k) => { if (k.key === 'Enter' || k.key === ' ') { k.preventDefault(); setOpen(open === e.seq ? null : e.seq) } }}
                >
                  <span role="cell" className="ag-seq">{e.seq}</span>
                  <span role="cell" className="ag-when">{utcDayClock(e.occurred_at) ?? '—'}</span>
                  <ActorCell entry={e} />
                  <span role="cell" className="ag-what" title={e.sentence}>
                    <span className="ag-action">{e.sentence || str(e.payload.action) || '—'}</span>
                    <span className="ag-sub">{[str(e.payload.action), subjectOf(e)].filter(Boolean).join(' · ')}</span>
                  </span>
                  <span role="cell" className="ag-clip col-low">{str(e.payload.outcome) || '—'}</span>
                  <span role="cell" className="ag-marks col-low"><Marks entry={e} /></span>
                </div>
                {open === e.seq && <EntryDetail entry={e} />}
              </Fragment>
            ))}
          </div>
        </div>
      </div>
      {phase === 'ready' && entries.length > 0 && (
        <div className="audit-pager">
          <span>{entries.length} shown, oldest first{tip ? ` · trail tip ${tip.seq}` : ''}</span>
          {moreError && <span className="audit-status">{moreError}</span>}
          {more && !refused && <button className="btn ghost" onClick={() => read(entries[entries.length - 1].seq)}>Show more</button>}
        </div>
      )}
    </>
  )
}

/** The Cases board's owner cell: initials, the name, and the kind beneath it. */
function ActorCell({ entry }: { entry: AuditEntry }) {
  const name = nameOf(entry.actor, entry.actor_text || '—')
  const sub = kindLine(entry.actor)
  return (
    <span role="cell" className="ag-who" title={entry.actor?.id ?? undefined}>
      <span className="ag-avatar" aria-hidden="true">{initials(entry.actor?.label || name)}</span>
      <span className="ag-who-text">
        <span className="ag-who-name">{name}</span>
        {sub && <span className="ag-who-sub">{sub}</span>}
      </span>
    </span>
  )
}

function Marks({ entry }: { entry: AuditEntry }) {
  const marks: string[] = []
  if (entry.restricted) marks.push('Restricted case')
  if (entry.late) marks.push('Recorded late')
  if (entry.payload.attribution != null) marks.push('Copied')
  if (entry.payload.awaiting === true) marks.push('Intent')
  return <>{marks.map((m) => <span key={m} className="ag-mark">{m}</span>)}</>
}

const VERIFIED_BY: Record<string, string> = {
  in_person: 'In person',
  video_call: 'On a video call',
  phone_call_back: 'By calling them back on a known number',
  other_verified_channel: 'Another verified channel',
}

const HOST_DETAIL: { key: string; label: string }[] = [
  { key: 'reason', label: 'Reason' },
  { key: 'identity_confirmed_by', label: 'Verified by' },
  { key: 'verification_note', label: 'Note' },
  { key: 'os_user', label: 'OS account' },
  { key: 'invoking_user', label: 'Invoking user' },
  { key: 'host', label: 'Host' },
]

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value) as unknown
    } catch {
      return null
    }
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>
  }
  return null
}

/** Host recovery writes who ran it into personal. Other actions keep an email there. */
function hostDetail(entry: AuditEntry): [string, string][] {
  if (entry.restricted) return []
  const personal = asRecord(entry.personal)
  if (!personal) return []
  if (typeof personal.os_user !== 'string' && typeof personal.identity_confirmed_by !== 'string') {
    return []
  }
  const rows: [string, string][] = []
  for (const field of HOST_DETAIL) {
    const value = personal[field.key]
    if (typeof value !== 'string' || value === '') continue
    const shown = field.key === 'identity_confirmed_by' ? (VERIFIED_BY[value] ?? value) : value
    rows.push([field.label, shown])
  }
  if (entry.payload.suspected_compromise === true) {
    rows.push(['Suspected compromise', 'Yes'])
  }
  return rows
}

/** Entry detail, laid out like the case Record tab's card. */
function EntryDetail({ entry }: { entry: AuditEntry }) {
  const p = entry.payload
  const [unknown, setUnknown] = useState<boolean | null>(null)
  const [unchecked, setUnchecked] = useState('')

  // An intent is "outcome unknown" while no result entry names it.
  useEffect(() => {
    if (p.awaiting !== true) return
    let live = true
    auditApi
      .entries({ outcome: 'outcome unknown' }, entry.seq - 1, 1)
      .then((res) => { if (live) setUnknown(res.data.entries[0]?.seq === entry.seq) })
      .catch((e) => {
        if (live) setUnchecked(readFailText(e, 'Whether its outcome is known isn’t shown: your role can’t read the trail.', 'Whether its outcome is known could not be checked.'))
      })
    return () => { live = false }
  }, [entry.seq, p.awaiting])

  const fields: [string, string][] = [
    ['Seq', String(entry.seq)],
    ['Occurred (UTC)', utcDayClock(entry.occurred_at) ?? entry.occurred_at],
    ['Actor', [nameOf(entry.actor, entry.actor_text ?? ''), kindLine(entry.actor), entry.actor?.label ? entry.actor.id : ''].filter(Boolean).join(' · ')],
    ['On behalf of', [nameOf(entry.on_behalf_of, str(p.on_behalf_of)), entry.on_behalf_of?.erased ? 'erased' : '', entry.on_behalf_of?.deleted ? 'deleted' : ''].filter(Boolean).join(' · ')],
    // A narrowed entry has no operator text to show, not an empty one.
    ...(entry.restricted ? [] : [['Operator text', entry.operator_text ?? ''] as [string, string]]),
    ...hostDetail(entry),
    ['What it was', entry.sentence ?? ''],
    ['Action', str(p.action)],
    ...(entry.restricted ? [['Case', str(p.case_id)] as [string, string]] : [['Object', str(p.object)] as [string, string]]),
    ...(p.target != null ? [['Target', str(p.target)] as [string, string]] : []),
    ['Outcome', str(p.outcome) || (unknown ? 'outcome unknown' : '')],
    ['Hash', entry.entry_hash],
  ]

  return (
    <div className="ag-detail" role="row">
      <div role="cell" className="ag-detail-card">
        {(entry.restricted || entry.late || unknown || unchecked || p.attribution != null) && (
          <div className="ag-notes">
            {entry.restricted && (
              <p>
                <b>Restricted case.</b> You are not on this case’s reader list, so this entry shows who did what and when. Its
                text and details show in the case’s own history, to its readers.
              </p>
            )}
            {entry.late && <p><b>Recorded late.</b> The trail could not take this entry when it happened; it was written afterwards with its original time.</p>}
            {unknown && <p><b>Outcome unknown.</b> This intent was recorded, and no result entry names it.</p>}
            {unchecked && <p>{unchecked}</p>}
            {p.attribution != null && (
              <p>
                <b>Copied history · {attributionWord(p.attribution)}.</b> This entry was copied from an older record. It is
                tamper-evident only from when it was copied, not before.
              </p>
            )}
          </div>
        )}
        <dl className="ag-fields">
          {fields.map(([k, v]) => (
            <Fragment key={k}>
              <dt>{k}</dt>
              <dd className={k === 'Hash' || k === 'Seq' ? 'mono' : undefined}>{v || '—'}</dd>
            </Fragment>
          ))}
        </dl>
        <details className="ag-payload">
          <summary>{entry.restricted ? 'Entry, narrowed' : 'Full entry'}</summary>
          <pre>{JSON.stringify(p, null, 2)}</pre>
        </details>
      </div>
    </div>
  )
}

const EMPTY_POLICY: AuditRetention = {
  effective_days: null, pending_days: null, pending_on: null, unconfirmed: false, erasure_unconfirmed: false, blocked: null, erasures: [],
}

/** Period and erasure, in the same card as verify. Each form shows only where its route is allowed. */
function RetentionCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const canSave = can('put /api/audit/retention')
  const canErase = can('post /api/audit/erasure')
  const failText = useFailText()
  const [policy, setPolicy] = useState<AuditRetention>(EMPTY_POLICY)
  const [loadFailed, setLoadFailed] = useState('')
  const [days, setDays] = useState('365')
  const [principal, setPrincipal] = useState('')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  // A save that returns before the mount load must not be overwritten by it.
  const loadGen = useRef(0)

  useEffect(() => {
    const mine = ++loadGen.current
    auditApi.retention()
      .then((res) => {
        if (loadGen.current !== mine) return
        setPolicy(res.data)
        const shown = res.data.pending_days ?? res.data.effective_days
        if (shown != null) setDays(String(shown))
      })
      .catch((e) => {
        if (loadGen.current === mine) {
          setLoadFailed(readFailText(e, 'The retention period isn’t shown: your role can’t read it.', 'Could not load the retention period.'))
        }
      })
    return () => {
      loadGen.current += 1
    }
  }, [])

  const apply = (next: AuditRetention) => {
    loadGen.current += 1
    setPolicy(next)
    setLoadFailed('')
    setStatus('')
  }

  const save = async (event: FormEvent) => {
    event.preventDefault()
    const parsed = Number(days)
    if (!Number.isInteger(parsed)) {
      setStatus('Retention is a whole number of days')
      return
    }
    setBusy(true)
    try {
      apply((await auditApi.saveRetention(parsed)).data)
    } catch (e) {
      setStatus(failText(e, 'Could not save the period'))
    } finally {
      setBusy(false)
    }
  }

  const erase = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    try {
      apply((await auditApi.erasePrincipal(principal.trim(), reason.trim())).data)
      setPrincipal('')
      setReason('')
      notify('ok', 'Erasure recorded')
    } catch (e) {
      const text = failText(e, 'Could not erase those details')
      setStatus(text)
      notify('err', text)
    } finally {
      setBusy(false)
    }
  }

  const inForce = loadFailed
    ? loadFailed
    : policy.effective_days != null
      ? `The trail is kept for ${policy.effective_days} days.`
      : 'No retention period is in force yet.'
  const waiting = policy.pending_days == null ? '' : (
    `${policy.pending_days} days takes effect ${utcDayClock(policy.pending_on) ?? policy.pending_on} UTC.`
    + (policy.effective_days != null ? ' Until then the period already in force stays.' : '')
  )

  return (
    <section className="audit-box" aria-label="Retention">
      <div className="audit-box-head">
        <h3>Retention</h3>
        <InfoTip
          label="About retention"
          text="At least 365 days, in force 7 days after it is set. Erasing someone who can manage the trail waits the same 7 days and needs a reason. The principal’s label and trail details are blanked, their account is deactivated, and their sign-in and credentials end; the trail itself still verifies."
        />
      </div>
      <div className="audit-retain">
        <p className="audit-note">{inForce}</p>
        {canSave && (
          <form className="audit-verify" onSubmit={save}>
            <label>
              Keep the trail for
              <input type="number" step={1} aria-label="Retention days" className={inputCls} value={days} onChange={(e) => setDays(e.target.value)} />
            </label>
            <span>days</span>
            <button type="submit" className="audit-btn" disabled={busy}>Save</button>
          </form>
        )}
        {waiting && <p className="audit-note">{waiting}</p>}
        {policy.unconfirmed && <p className="audit-unconfirmed" role="status">This announcement has not left the box.</p>}
        {canErase && (
          <form className="audit-verify" onSubmit={erase}>
            <label>
              Principal
              <input type="text" aria-label="Principal to erase" className={inputCls} value={principal} placeholder="id" onChange={(e) => setPrincipal(e.target.value)} />
            </label>
            <label>
              Reason
              <input type="text" aria-label="Erasure reason" className={inputCls} value={reason} placeholder="why" onChange={(e) => setReason(e.target.value)} />
            </label>
            <button type="submit" className="audit-btn" disabled={busy || !principal.trim()}>Erase details</button>
          </form>
        )}
        {policy.erasures.map((item) => (
          <p className="audit-note" key={item.principal_id}>
            Erasure of {item.principal_id} takes effect {utcDayClock(item.on) ?? item.on} UTC.
          </p>
        ))}
        {policy.blocked && (
          <p className="audit-unconfirmed" role="status">Erasure is blocked: {policy.blocked}</p>
        )}
        {policy.erasure_unconfirmed && (
          <p className="audit-unconfirmed" role="status">This erasure announcement has not left the box.</p>
        )}
        {!canSave && !canErase && (
          <p className="audit-note">Changing the period or erasing someone’s details needs access to manage the audit trail.</p>
        )}
        {status && <p className="audit-status" role="status">{status}</p>}
      </div>
    </section>
  )
}

/** Range verify; the result reads like Verify chain on the case Record tab. */
function VerifyCard({ tip }: { tip: AuditTip | null }) {
  const failText = useFailText()
  const [first, setFirst] = useState('')
  const [last, setLast] = useState('')
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<{ level: 'good' | 'poor' | null; text: string } | null>(null)

  const run = async () => {
    const bound = (v: string) => (v ? Number(v) : undefined)
    const [lo, hi] = [bound(first), bound(last)]
    if ([lo, hi].some((n) => n !== undefined && !(Number.isInteger(n) && n >= 0))) {
      setStatus({ level: 'poor', text: 'Seq bounds are whole numbers, 0 or more' })
      return
    }
    setBusy(true)
    setStatus({ level: null, text: 'Verifying…' })
    try {
      const res = await auditApi.verify(lo, hi)
      setStatus(verifyLine(res.data))
    } catch (e) {
      setStatus({ level: 'poor', text: failText(e, 'Verify failed') })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="audit-box" aria-label="Verify a range">
      <div className="audit-box-head">
        <h3>Verify a range</h3>
        <InfoTip label="About verify" text="Recomputes each entry’s hash from the one before it. Leave a bound empty to start at the first entry or stop at the tip." />
      </div>
      <div className="audit-verify">
        <label>From seq <input type="number" min={0} step={1} aria-label="First seq" className={inputCls} value={first} placeholder="first" onChange={(e) => setFirst(e.target.value)} /></label>
        <label>to <input type="number" min={0} step={1} aria-label="Last seq" className={inputCls} value={last} placeholder={tip ? String(tip.seq) : 'tip'} onChange={(e) => setLast(e.target.value)} /></label>
        <button type="button" className="audit-btn" onClick={run} disabled={busy}>Verify</button>
        <span className="audit-status" role="status" aria-live="polite">
          {status && (
            <>
              <LevelBadge level={status.level} variant="pill" />
              {status.text}
            </>
          )}
        </span>
      </div>
    </section>
  )
}

export function verifyLine(v: AuditVerify): { level: 'good' | 'poor'; text: string } {
  const span = `${v.first ?? '—'}–${v.last ?? '—'}`
  return v.ok
    ? { level: 'good', text: `Chain verified · seq ${span}` }
    : { level: 'poor', text: `Chain break at seq ${v.first_bad}${v.reason ? `: ${v.reason}` : ''}` }
}

/** Feed health off the entries read: whether the trail is leaving the box (#3191). */
function FeedHealth({ feed }: { feed: AuditFeedHealth | null }) {
  const behind = feed?.behind ?? 0
  const held = feed?.held ?? 0
  const heldSince = utcDayClock(feed?.held_since) ?? feed?.held_since
  return (
    <section className="audit-box" aria-label="Feed health">
      <div className="audit-box-head">
        <h3>Feed health</h3>
        {feed && (feed.enabled ? <LevelBadge level={feed.last_error ? 'poor' : 'good'} variant="pill" /> : <span className="audit-off">Not on</span>)}
      </div>
      {feed && !feed.enabled && (
        <p className="audit-note">No feed is on. The trail has no outside proof unless it is exported or polled.</p>
      )}
      {held > 0 && (
        <p className="audit-note" role="status">
          {held === 1 ? '1 entry' : `${held} entries`} waiting to be recorded late
          {heldSince ? `, since ${heldSince} UTC` : ''}.
        </p>
      )}
      {feed?.enabled && (
        <>
          <p className="audit-feed-health">
            <span>Last delivered <b title={feed.last_delivered_at ?? 'Not delivered yet'}>{utcDayClock(feed.last_delivered_at) ?? '—'}</b></span>
            {feed.last_delivered_seq != null && <span>through seq <b>{feed.last_delivered_seq}</b></span>}
            <span><b>{behind === 0 ? 'Caught up' : `${behind} ${behind === 1 ? 'entry' : 'entries'} behind`}</b></span>
          </p>
          {feed.last_error && <p className="audit-feed-error" title={feed.last_error}>{feed.last_error}</p>}
        </>
      )}
      {feed?.unconfirmed != null && (
        <p className="audit-note" role="status">
          <b>Restore not yet confirmed.</b> The restore entry (seq {feed.unconfirmed}) has not been confirmed off the box.{' '}
          {feed.paused ? 'New entries wait until the feed sends it, for up to 30 seconds.' : feed.enabled ? 'The feed sends it on its next push.' : 'Export or poll the trail to carry it out.'}
        </p>
      )}
    </section>
  )
}
