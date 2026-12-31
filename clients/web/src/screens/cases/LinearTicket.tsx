import { useEffect, useId, useState } from 'react'
import api from '../../services/api'
import { extractApiError } from '../../shared/formKit'
import { SectionCard, inputCls } from './CaseSections'

type Destination = { workspace_id: string; team_id: string; project_id: string | null }
type Issue = { uuid: string; identifier: string; title: string; url: string }
type Link = { link_id: number; state: 'linked' | 'pending'; actor: string; at: string; identifier?: string; url?: string; release_after?: number }
type View = {
  links: Link[]
  editable: boolean
  exporter?: boolean
  destination?: Destination
  destination_names?: { workspace?: string; team?: string; team_key?: string; project?: string }
  fixed?: { prefix: string; footer: string; case_url: string }
  setup_error?: string
}
type Mode = 'create' | 'link' | 'unlink' | 'release'

function DestinationDetails({ path, target }: { path: string; target: Destination }) {
  const [names, setNames] = useState<View['destination_names'] | null>()
  useEffect(() => {
    const controller = new AbortController()
    api.get<View>(path, { params: { include_names: true }, signal: controller.signal, timeout: 20000 })
      .then(({ data }) => {
        if (controller.signal.aborted) return
        const current = data.destination
        const matches = current?.workspace_id === target.workspace_id &&
          current.team_id === target.team_id && current.project_id === target.project_id
        setNames(matches ? data.destination_names ?? null : null)
      })
      .catch(() => { if (!controller.signal.aborted) setNames(null) })
    return () => controller.abort()
  }, [path, target])

  if (names === undefined) return <span role="status">Loading Linear destination…</span>
  return <dl className="grid grid-cols-[auto_1fr] gap-x-2 gap-y-1">
    <dt className="muted">Workspace</dt><dd>{names?.workspace || target.workspace_id}</dd>
    <dt className="muted">Team</dt><dd>{names?.team || target.team_id}{names?.team_key && ` (${names.team_key})`}</dd>
    <dt className="muted">Project</dt><dd>{target.project_id ? names?.project || target.project_id : 'No project restriction'}</dd>
  </dl>
}

export function LinearTicket({ caseId, onWritten }: { caseId: string; onWritten?: () => void }) {
  const path = '/cases/' + encodeURIComponent(caseId) + '/linear'
  const [view, setView] = useState<View>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [mode, setMode] = useState<Mode>()
  const [subject, setSubject] = useState('Security follow-up')
  const [summary, setSummary] = useState('Please review this case and track follow-up here.')
  const [ref, setRef] = useState('')
  const lookupErrorId = useId()
  const [issue, setIssue] = useState<Issue>()
  const [selected, setSelected] = useState<Link>()
  const [reason, setReason] = useState('')
  const [ack, setAck] = useState(false)
  const [review, setReview] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    api.get<View>(path, { signal: controller.signal }).then(r => {
      if (!controller.signal.aborted) setView(r.data)
    }).catch(() => { if (!controller.signal.aborted) setError('Could not load Linear links.') })
    return () => controller.abort()
  }, [path])

  function open(next?: Mode, link?: Link) {
    setMode(next)
    setSelected(link)
    setReason('')
    setAck(false)
    setReview(false)
    setIssue(undefined)
    setError('')
  }

  async function submit(action: string, body: object) {
    setBusy(true)
    setError('')
    try {
      const { data } = await api.post(path + '/' + action, body, { timeout: 95000 })
      if (action === 'resolve') {
        setIssue(data)
        return
      }
      setView(data)
      open()
      onWritten?.()
    } catch (e) {
      // Lookups are read-only, so keep the form open for correction or retry.
      if (action === 'resolve') {
        setIssue(undefined)
        setError(extractApiError(e, 'Could not look up the issue. Try again.'))
        return
      }
      const draft = (e as { response?: { data?: { draft?: { subject: string; summary: string } } } }).response?.data?.draft
      setError(extractApiError(e, 'Request interrupted. Refresh the case before trying again.'))
      setReview(false)
      setIssue(undefined)
      if (draft) {
        setSubject(draft.subject)
        setSummary(draft.summary)
      } else {
        // A lost response may have left an active reservation. Never replay a POST.
        try {
          setView((await api.get<View>(path)).data)
        } catch { setView(undefined) }
        setMode(undefined)
      }
    } finally { setBusy(false) }
  }

  if (!error && (!view || (!view.links.length && !view.destination))) return null
  const destination = view?.destination
  const fixed = view?.fixed
  return <SectionCard title="Linear">
    <fieldset disabled={busy} className="flex flex-col gap-2 min-w-0 text-[13px] [overflow-wrap:anywhere]">
      {error && mode !== 'link' && <p role="alert">{error}</p>}
      {!view && <button className="btn ghost" onClick={() => window.location.reload()}>Reload case</button>}
      {view?.links.map(link => <div key={link.link_id} className="flex flex-col items-start gap-1">
        {link.state === 'linked' ? <>
          <a className="text-accent-2 font-medium" href={link.url} target="_blank" rel="noopener noreferrer">{link.identifier} ↗</a>
          <span className="muted">Linked by {link.actor} · {new Date(link.at).toLocaleString()}</span>
          {view.editable && !mode && <button className="btn ghost" onClick={() => open('unlink', link)}>Unlink</button>}
        </> : <>
          <strong>Creation pending</strong>
          <p>Linear may already have the issue. Check its status before taking further action.</p>
          {view.exporter && !mode && <>
            <button className="btn" onClick={() => submit('reconcile', { link_id: link.link_id })}>Check Linear again</button>
            <button className="btn ghost" onClick={() => open('release', link)}>Release pending request</button>
          </>}
        </>}
      </div>)}
      {!mode && destination && <>
        {fixed && <button className="btn" onClick={() => open('create')}>Create Linear issue</button>}
        {view?.setup_error && <span>{view.setup_error}</span>}
        <button className="btn ghost" onClick={() => open('link')}>Link existing</button>
      </>}
      {mode && destination && <DestinationDetails key={JSON.stringify(destination)} path={path} target={destination} />}
      {mode === 'create' && fixed && <>
        <p>Linear controls visibility. Exclude sensitive data and raw evidence.</p>
        {review ? <>
          <strong>{fixed.prefix}{subject}</strong>
          <div className="whitespace-pre-wrap">{summary}{'\n\n'}{fixed.footer}</div>
          <button className="btn" onClick={() => submit('create', { destination, subject, summary, case_url: fixed.case_url })}>Confirm and create</button>
          <button className="btn ghost" onClick={() => setReview(false)}>Edit</button>
        </> : <>
          <label>Title · {fixed.prefix}<input className={inputCls} value={subject} maxLength={200 - fixed.prefix.length} onChange={e => setSubject(e.target.value)}/></label>
          <label>Summary<textarea rows={5} className={inputCls} value={summary} maxLength={4000} onChange={e => setSummary(e.target.value)}/></label>
          <button className="btn" disabled={!subject.trim() || !summary.trim()} onClick={() => {setSummary(summary.trim()); setSubject(subject.trim()); setReview(true); setError('')}}>Review issue</button>
        </>}
      </>}
      {mode === 'link' && <>
        <label>Issue ID or Linear URL
          <input className={inputCls} placeholder="SEC-123" value={ref}
            aria-describedby={error ? lookupErrorId : undefined}
            onChange={e => { setRef(e.target.value); setIssue(undefined); setError('') }}/>
        </label>
        {error && <p id={lookupErrorId} role="alert" className="text-red-500">{error}</p>}
        {issue ? <>
          <strong>{issue.identifier} · {issue.title}</strong>
          <p>This only adds a link in Vigil.</p>
          <button className="btn" onClick={() => submit('link', { destination, uuid: issue.uuid })}>Link {issue.identifier}</button>
        </> : <button className="btn" disabled={!ref.trim()} onClick={() => submit('resolve', { destination, ref })}>Look up issue</button>}
      </>}
      {mode === 'unlink' && selected && <>
        <p>Remove {selected.identifier} from this case? The issue stays in Linear.</p>
        <button className="btn" onClick={() => submit('unlink', {link_id: selected.link_id})}>Confirm unlink</button>
      </>}
      {mode === 'release' && selected && <>
        <p>Available after {new Date((selected.release_after || 0) * 1000).toLocaleTimeString()}. Vigil will check again and link a verified match.</p>
        <label>Reason<input className={inputCls} value={reason} maxLength={250} onChange={e => setReason(e.target.value)}/></label>
        <label><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)}/> I understand that creating another issue may cause a duplicate.</label>
        <button className="btn" disabled={!reason.trim() || !ack} onClick={() => submit('release', {link_id: selected.link_id, reason, acknowledge: true})}>Check and release</button>
      </>}
      {mode && <button className="btn ghost" onClick={() => open()}>Cancel</button>}
      {busy && <span role="status">Checking Linear…</span>}
    </fieldset>
  </SectionCard>
}
