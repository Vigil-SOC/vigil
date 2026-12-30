import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { utcDay, utcDayClock } from '../../shared/utc'
import { casesApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import { NOT_CURRENT, OwnerFix, PersonPicker, isOwnerNotCurrent } from '../../shared/people'
import { useAuth } from '../../contexts/AuthContext'
import { useToast } from '../../shell/toast'
import { saveText } from '../../shared/download'
import { ENTITIES_CLEAR } from '../../shell/landing'
import { errorDetail, evidenceFileUrl, refusedText } from './caseFormat'
import { ClosedRefusal, refusedBy, type Refused } from './ClosedRefusal'
import type { Phase } from './useCases'

function fmtDT(s?: string): string {
  return utcDayClock(s) ?? '—'
}
function fmtD(s?: string): string {
  return utcDay(s) ?? '—'
}
function initials(name?: string): string {
  if (!name) return '—'
  const parts = name.trim().split(/[\s._@-]+/).filter(Boolean)
  return ((parts[0]?.[0] || '') + (parts[1]?.[0] || '')).toUpperCase() || name[0].toUpperCase()
}

export function useResource<T>(caseId: string, run: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [key, setKey] = useState(0)
  const reload = useCallback(() => setKey((k) => k + 1), [])
  // run is recreated each render; we intentionally re-fetch only on id/key
  const runRef = useRef(run)
  runRef.current = run
  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    runRef
      .current()
      .then((d) => {
        if (!cancelled) {
          setData(d)
          setPhase('ready')
        }
      })
      .catch((e) => {
        if (!cancelled) {
          setError(errorDetail(e, 'Failed to load'))
          setPhase('error')
        }
      })
    return () => {
      cancelled = true
    }
  }, [caseId, key])
  return { data, phase, error, reload }
}

export type Resource<T> = ReturnType<typeof useResource<T>>

export function SectionCard({
  title,
  count,
  action,
  children,
}: {
  title: string
  count?: ReactNode
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="side-sec">
      <div className="side-sec-head">
        <h3>{title}</h3>
        {count != null && <span>{count}</span>}
        <span className="grow" />
        {action}
      </div>
      {children}
    </section>
  )
}

function MiniEmpty({ title, body, icon = 'info' }: { title: string; body?: string; icon?: Parameters<typeof EmptyState>[0]['icon'] }) {
  return <EmptyState compact icon={icon} title={title} body={body} />
}

function MiniLoading({ title, icon = 'info', table = false }: { title: string; icon?: Parameters<typeof EmptyState>[0]['icon']; table?: boolean }) {
  return <EmptyState loading compact table={table} icon={icon} title={title} />
}

/** The one line a case card shows when the person may read it but not change it. */
export const EDIT_ACCESS = 'Changing this needs access to edit cases.'
const ReadOnly = () => <p className="muted">{EDIT_ACCESS}</p>

function AddBtn({ on, onClick }: { on: boolean; onClick: () => void }) {
  return (
    <button className="btn ghost icon" title={on ? 'Cancel' : 'Add'} onClick={onClick}>
      <Icon name={on ? 'close' : 'plus'} size={14} />
    </button>
  )
}

export const inputCls =
  'bg-bg-2 border border-line rounded-md px-2.5 py-[7px] text-[13px] text-tx outline-hidden focus:border-accent focus:outline-solid focus:outline-2 focus:outline-accent focus:-outline-offset-1 w-full'

export function EvidenceCard({ caseId, title = 'Evidence', onWritten }: { caseId: string; title?: string; onWritten?: () => void }) {
  const { data, phase, error, reload } = useResource<Schema<'CaseEvidenceSchema'>[]>(caseId, () =>
    casesApi.getEvidence(caseId).then((r) => r.data.evidence),
  )
  const [adding, setAdding] = useState(false)
  const [form, setForm] = useState({ name: '', evidence_type: 'file', description: '', file_path: '' })
  const [writeError, setWriteError] = useState<string | null>(null)
  const [refused, setRefused] = useState<Refused | null>(null)
  const { can, refreshUser } = useAuth()
  const canAdd = can('post /api/cases/{case_id}/evidence')
  const canDownload = can('get /api/v1/cases/{case_id}/evidence/{evidence_id}/file')
  const items = data || []

  const submit = async () => {
    if (!form.name.trim()) return
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.addEvidence(caseId, {
        name: form.name,
        description: form.description || null,
        evidence_type: form.evidence_type,
        file_path: form.file_path || null,
      })
    } catch (e) {
      const shut = refusedBy(e)
      if (shut) setRefused(shut)
      else setWriteError(refusedText(e, 'Couldn’t add the evidence', refreshUser))
      return
    }
    setForm({ name: '', evidence_type: 'file', description: '', file_path: '' })
    setAdding(false)
    reload()
    onWritten?.()
  }

  return (
    <SectionCard
      title={title}
      count={phase === 'ready' ? `${items.length} item${items.length === 1 ? '' : 's'}` : undefined}
      action={(canAdd || adding) && <AddBtn on={adding} onClick={() => setAdding((v) => !v)} />}
    >
      {!canAdd && <ReadOnly />}
      {adding && (
        <div className="py-3 grid grid-cols-1 gap-2.5">
          <input className={inputCls} placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <select className={inputCls} value={form.evidence_type} onChange={(e) => setForm({ ...form, evidence_type: e.target.value })}>
            {['file', 'screenshot', 'log', 'url', 'other'].map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <input className={inputCls} placeholder="Description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <input className={inputCls} placeholder={form.evidence_type === 'url' ? 'URL' : 'File path'} value={form.file_path} onChange={(e) => setForm({ ...form, file_path: e.target.value })} />
          <button className="btn primary justify-self-start" onClick={submit}>Add evidence</button>
        </div>
      )}
      {refused && <ClosedRefusal refused={refused} again={() => void submit()} onDismiss={() => setRefused(null)} />}
      {writeError && <p role="alert" className="text-crit">{writeError}</p>}
      {phase === 'loading' && <MiniLoading icon="doc" title="Loading evidence…" />}
      {phase === 'error' && <p className="muted">Couldn’t load evidence: {error}</p>}
      {phase === 'ready' && items.length === 0 && <MiniEmpty icon="doc" title="No evidence attached" body={canAdd ? 'Add screenshots, URLs, logs, or files that support this case.' : undefined} />}
      {items.length > 0 && (
        <ul className="side-rows">
          {items.map((e) => {
            const hash = e.file_hash_sha256 || e.file_hash_md5
            const meta = [e.evidence_type, fmtDT(e.collected_at ?? undefined), e.collected_by || 'Unknown', hash && `${hash.slice(0, 12)}…`].filter(Boolean).join(' · ')
            return (
              <li key={e.evidence_id ?? e.name} title={e.description || undefined}>
                <div className="side-row-main">{e.name}</div>
                <div className="side-meta">
                  {meta}
                  {/* Only a stored file is hashed: a URL or a description has nothing to download. */}
                  {canDownload && e.file_hash_sha256 && e.evidence_id != null && (
                    <>
                      {' · '}
                      <a className="text-accent-2 no-underline hover:underline" href={evidenceFileUrl(caseId, e.evidence_id)} download>
                        Download
                      </a>
                    </>
                  )}
                </div>
              </li>
            )
          })}
        </ul>
      )}
    </SectionCard>
  )
}

const PRIO_ORDER = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 } as const
type TaskPriority = keyof typeof PRIO_ORDER
const isTaskPriority = (v: string | undefined): v is TaskPriority =>
  v !== undefined && Object.prototype.hasOwnProperty.call(PRIO_ORDER, v)
/** Sort rank for a task's priority; the unknown band sorts last. Any other name sorts as medium. */
const prioOrder = (v: string | undefined) => PRIO_ORDER[isTaskPriority(v) ? v : 'medium']
type CaseTask = Schema<'CaseTaskRead'>
export function useTasks(caseId: string) {
  return useResource<CaseTask[]>(caseId, () => casesApi.getTasks(caseId).then((r) => r.data.tasks))
}
// Done is completed or cancelled, as the server's TASK_DONE; any other status is open.
const taskDone = (status?: string | null) => status === 'completed' || status === 'cancelled'

export function TasksView({ caseId, resource: { data, phase, error, reload }, onWritten }: { caseId: string; resource: Resource<CaseTask[]>; onWritten?: () => void }) {
  const { can, refreshUser } = useAuth()
  const canAdd = can('post /api/cases/{case_id}/tasks')
  const canUpdate = can('put /api/cases/{case_id}/tasks/{task_id}')
  const [adding, setAdding] = useState(false)
  const [form, setForm] = useState({ title: '', priority: 'medium', assignee: '', due_date: '' })
  const [writeError, setWriteError] = useState<string | null>(null)
  // A task write the closed case refused; a row's write is kept on it, the add form's is the form.
  const [refused, setRefused] = useState<(Refused & { adding?: boolean }) | null>(null)
  // A done/not-done toggle refused for a stale assignee, fixed in place on that row.
  const [fix, setFix] = useState<{ taskId: number; owner: string; assignee: string } | null>(null)
  const tasks = (data || []).slice().sort((a, b) => {
    const ad = taskDone(a.status) ? 1 : 0
    const bd = taskDone(b.status) ? 1 : 0
    if (ad !== bd) return ad - bd
    return prioOrder(a.priority ?? undefined) - prioOrder(b.priority ?? undefined)
  })
  const done = tasks.filter((t) => taskDone(t.status)).length
  const pct = tasks.length ? Math.round((done / tasks.length) * 100) : 0

  const write = async (t: CaseTask, update: Schema<'TaskUpdate'>, fallback: string) => {
    if (t.task_id == null) return
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.updateTask(caseId, t.task_id, update)
    } catch (e) {
      const shut = refusedBy(e, () => void write(t, update, fallback))
      if (shut) {
        setRefused(shut)
      } else if (isOwnerNotCurrent(e) && update.status) {
        setFix({ taskId: t.task_id, owner: t.assignee || '', assignee: '' })
      } else {
        setWriteError(refusedText(e, fallback, refreshUser))
      }
      return
    }
    setFix((f) => (f?.taskId === t.task_id ? null : f))
    reload()
    onWritten?.()
  }
  // Reopening a done task (or completing a cancelled one) takes it to pending/completed.
  const toggleUpdate = (t: CaseTask): Schema<'TaskUpdate'> =>
    taskDone(t.status) ? { status: 'pending' } : { status: 'completed', completed_at: new Date().toISOString() }
  const toggle = (t: CaseTask) => write(t, toggleUpdate(t), 'Couldn’t update the task')
  const submit = async () => {
    if (!form.title.trim()) return
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.addTask(caseId, {
        title: form.title,
        assignee: form.assignee || null,
        due_date: form.due_date || null,
        priority: form.priority,
      })
    } catch (e) {
      const shut = refusedBy(e)
      if (shut) setRefused({ ...shut, adding: true })
      else setWriteError(refusedText(e, 'Couldn’t add the task', refreshUser))
      return
    }
    setForm({ title: '', priority: 'medium', assignee: '', due_date: '' })
    setAdding(false)
    reload()
    onWritten?.()
  }

  return (
    <SectionCard
      title="Tasks"
      count={phase === 'ready' ? `${done}/${tasks.length} done` : undefined}
      action={(canAdd || adding) && <AddBtn on={adding} onClick={() => setAdding((v) => !v)} />}
    >
      <div className="pt-2">
        <div className="h-1.5 bg-bg-3 rounded-full overflow-hidden">
          <div className="h-full bg-accent transition-all" style={{ width: `${pct}%` }} />
        </div>
      </div>
      {adding && (
        <div className="py-2 grid grid-cols-2 gap-2.5">
          <input className={`${inputCls} col-span-2`} placeholder="Task title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <select className={inputCls} value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
            {['critical', 'high', 'medium', 'low'].map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <PersonPicker label="Assignee" value={form.assignee} onSelect={(assignee) => setForm({ ...form, assignee })} />
          <input className={inputCls} type="date" value={form.due_date} onChange={(e) => setForm({ ...form, due_date: e.target.value })} />
          <button className="btn primary" onClick={submit}>Add task</button>
        </div>
      )}
      <div className="pt-2 flex flex-col gap-2.5">
        {refused && <ClosedRefusal refused={refused} again={refused.adding ? () => void submit() : undefined} onDismiss={() => setRefused(null)} />}
        {!canUpdate && <ReadOnly />}
        {writeError && <p role="alert" className="text-crit">{writeError}</p>}
        {phase === 'loading' && <MiniLoading icon="note" title="Loading tasks…" />}
        {phase === 'error' && <p className="muted">Couldn’t load tasks: {error}</p>}
        {phase === 'ready' && tasks.length === 0 && <MiniEmpty icon="note" title="No tasks yet" body={canAdd ? 'Add tasks to assign containment, validation, or follow-up work.' : undefined} />}
        {tasks.map((t) => {
          const isDone = taskDone(t.status)
          const overdue = t.due_date && !isDone && new Date(t.due_date).getTime() < Date.now()
          const fixing = fix && fix.taskId === t.task_id ? fix : null
          return (
            <div key={t.task_id ?? t.title} className="flex items-start gap-2.5">
              {canUpdate ? (
                <button className={`mt-[1px] text-tx-3 hover:text-accent${isDone ? ' opacity-60' : ''}`} onClick={() => toggle(t)} title={isDone ? 'Mark not done' : 'Mark done'}>
                  <Icon name={isDone ? 'lock' : 'note'} size={15} />
                </button>
              ) : (
                <span className={`mt-[1px] text-tx-3${isDone ? ' opacity-60' : ''}`} title={isDone ? 'Done' : 'Not done'}>
                  <Icon name={isDone ? 'lock' : 'note'} size={15} />
                </span>
              )}
              <div className="min-w-0 flex-1">
                <div className={`flex items-center gap-2${isDone ? ' opacity-60' : ''}`}>
                  <span className={`text-[13px] ${isDone ? 'line-through text-tx-3' : 'text-tx'}`}>{t.title}</span>
                  {t.priority && <span className={`prio ${t.priority}`}>{t.priority[0].toUpperCase()}</span>}
                </div>
                {t.description && <div className="text-xs text-tx-3 mt-[2px]">{t.description}</div>}
                <div className="task-meta">
                  {canUpdate ? (
                    <PersonPicker
                      label={`Assignee of ${t.title}`}
                      value={t.assignee || ''}
                      state={t.owner_state}
                      onSelect={(assignee) => {
                        if (assignee !== (t.assignee || '')) void write(t, { assignee }, 'Couldn’t reassign the task')
                      }}
                      commitTyped
                    />
                  ) : (
                    <span>{t.assignee ? (t.owner_state === 'not_current' ? `${t.assignee} · ${NOT_CURRENT}` : t.assignee) : 'Unassigned'}</span>
                  )}
                  {t.due_date && <span className={overdue ? 'text-crit' : ''}>Due {fmtD(t.due_date)}</span>}
                </div>
                {fixing && (
                  <OwnerFix owner={fixing.owner} canChange={canUpdate}>
                    <div className="owner-fix-row">
                      <PersonPicker label="New assignee" value={fixing.assignee} onSelect={(assignee) => setFix({ ...fixing, assignee })} />
                      <button className="btn" onClick={() => void write(t, { ...toggleUpdate(t), assignee: fixing.assignee }, 'Couldn’t update the task')}>Save</button>
                      <button className="btn ghost" onClick={() => setFix(null)}>Cancel</button>
                    </div>
                  </OwnerFix>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </SectionCard>
  )
}

export interface Comment {
  id: string
  author: string
  content: string
  timestamp?: string
  parent_comment_id?: string
  // Where it came from when not written in Vigil ("jira").
  source?: string
  // Added to a closed case: when that close was made.
  afterClose?: string
  replies?: Comment[]
}
/* Threading is a view model: the wire type uses integer comment_id /
   parent_comment_id and created_at. Normalize to string ids + `timestamp`
   so buildTree and the "most recent" sort keep working. */
function normalizeComment(c: Schema<'CaseCommentSchema'>): Comment | null {
  if (c.comment_id == null) return null
  return {
    id: String(c.comment_id),
    author: c.author || 'unknown',
    content: c.content || '',
    timestamp: c.created_at ?? undefined,
    parent_comment_id: c.parent_comment_id != null ? String(c.parent_comment_id) : undefined,
    source: c.source ?? undefined,
    afterClose: c.after_close ?? undefined,
  }
}
function flatten(list: Comment[]): Comment[] {
  const out: Comment[] = []
  const walk = (c: Comment) => {
    out.push(c)
    ;(c.replies || []).forEach(walk)
  }
  list.forEach(walk)
  return out
}
function buildTree(list: Comment[]): Comment[] {
  const flat = flatten(list)
  const byId = new Map(flat.map((c) => [c.id, { ...c, replies: [] as Comment[] }]))
  const roots: Comment[] = []
  for (const c of byId.values()) {
    const parent = c.parent_comment_id ? byId.get(c.parent_comment_id) : undefined
    if (parent) parent.replies!.push(c)
    else roots.push(c)
  }
  return roots
}
const SOURCE_NAMES: Record<string, string> = { jira: 'Jira', slack: 'Slack' }
function CommentNode({ c, onReply }: { c: Comment; onReply?: (id: string) => void }) {
  return (
    <div>
      <div className="flex gap-2.5">
        <span className="avatar">{initials(c.author)}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2">
            <span className="text-[13px] font-medium text-tx">{c.author}</span>
            {/* The number an investigation's answer refers to the comment by. */}
            <span className="text-xs text-tx-faint whitespace-nowrap" title="Comment number">#{c.id}</span>
            <span className="text-xs text-tx-faint whitespace-nowrap">{fmtDT(c.timestamp)}</span>
            {c.parent_comment_id && <span className="tag">reply</span>}
            {c.source && <span className="tag" title={`Read back from ${SOURCE_NAMES[c.source] ?? c.source}; not written in Vigil`}>from {SOURCE_NAMES[c.source] ?? c.source}</span>}
            {c.afterClose && <span className="after-close" title={`Added after the case closed at ${fmtDT(c.afterClose)}`}>After close</span>}
          </div>
          <div className="text-[13px] text-tx-2 whitespace-pre-wrap mt-[2px]">{c.content}</div>
          {onReply && !c.parent_comment_id && (
            <button className="text-xs bg-transparent text-accent-2 mt-1 hover:underline" onClick={() => onReply(c.id)}>Reply</button>
          )}
        </div>
      </div>
      {(c.replies || []).length > 0 && (
        <div className="ml-[34px] mt-3 flex flex-col gap-3 border-l border-line-soft pl-3">
          {c.replies!.map((r) => <CommentNode key={r.id} c={r} onReply={onReply} />)}
        </div>
      )}
    </div>
  )
}
/** The comments, and whether runs have them withheld (off, a Parallel Run, or Vigil couldn't check). */
export interface CommentsData {
  list: Comment[]
  withheld: NonNullable<Schema<'CaseCommentsResponse'>['withheld_from_runs']>
}
export function useComments(caseId: string) {
  return useResource<CommentsData>(caseId, () =>
    casesApi.getComments(caseId).then((r) => ({
      list: r.data.comments.map(normalizeComment).filter((c): c is Comment => c !== null),
      withheld: r.data.withheld_from_runs ?? 'off',
    })),
  )
}
/** Comments shown for a case, replies included. */
export const commentCount = (data: CommentsData | null) => flatten(data?.list || []).length
const RUN_NOTE = 'A comment doesn’t approve an action or start a run.'
const COMMENT_USE: Record<CommentsData['withheld'], string> = {
  off: `Investigations on this case can read comments as context. ${RUN_NOTE}`,
  parallel_run: `Comments are withheld from runs while a Parallel Run is on. ${RUN_NOTE}`,
  unchecked: `Comments are withheld from runs because Vigil couldn’t check for a Parallel Run. ${RUN_NOTE}`,
}
export function CommentsView({ caseId, resource: { data, phase, error, reload }, onWritten }: { caseId: string; resource: Resource<CommentsData>; onWritten?: () => void }) {
  const [text, setText] = useState('')
  const [replyTo, setReplyTo] = useState<string | null>(null)
  const [showAll, setShowAll] = useState(false)
  const [writeError, setWriteError] = useState<string | null>(null)
  const [refused, setRefused] = useState<Refused | null>(null)
  const { can, refreshUser } = useAuth()
  const canPost = can('post /api/cases/{case_id}/comments')
  // newest thread first; collapsed view shows only the most recent one
  const tree = buildTree(data?.list || []).sort(
    (a, b) => new Date(b.timestamp || 0).getTime() - new Date(a.timestamp || 0).getTime(),
  )
  const total = commentCount(data)
  const visible = showAll ? tree : tree.slice(0, 1)

  const submit = async () => {
    if (!text.trim()) return
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.addComment(caseId, { content: text, ...(replyTo ? { parent_comment_id: Number(replyTo) } : {}) })
    } catch (e) {
      // what was typed, and the thread replied to, stay
      const shut = refusedBy(e)
      if (shut) { setRefused(shut); return }
      setWriteError(refusedText(e, 'Couldn’t post the comment', refreshUser))
      return
    }
    setText('')
    setReplyTo(null)
    reload()
    onWritten?.()
  }

  return (
    <SectionCard title="Comments" count={phase === 'ready' ? `${total}` : undefined}>
      <div className="pt-2 flex flex-col gap-4">
        {phase === 'loading' && <MiniLoading icon="note" title="Loading comments…" />}
        {phase === 'error' && <p className="muted">Couldn’t load comments: {error}</p>}
        {phase === 'ready' && total === 0 && <MiniEmpty icon="note" title="No comments yet" body={canPost ? 'Record what the team knows about this case, such as why activity is expected or who owns the asset.' : undefined} />}
        {visible.map((c) => <CommentNode key={c.id} c={c} onReply={canPost ? setReplyTo : undefined} />)}
        {tree.length > 1 && (
          <button
            className="text-xs bg-transparent text-accent-2 hover:underline self-start"
            onClick={() => setShowAll((v) => !v)}
          >
            {showAll ? 'Show less' : `Show all ${tree.length} comments`}
          </button>
        )}
        {!canPost && <ReadOnly />}
        {canPost && <div className="border-t border-line-soft pt-3">
          {replyTo && (
            <div className="text-xs text-tx-3 mb-1.5 flex items-center gap-2">
              Replying to a comment
              <button className="text-accent-2 hover:underline" onClick={() => setReplyTo(null)}>cancel</button>
            </div>
          )}
          {data && <p className="muted mb-1.5">{COMMENT_USE[data.withheld]}</p>}
          <div className="flex gap-2.5 flex-col items-stretch">
            <textarea
              className={`${inputCls} resize-none`}
              rows={2}
              placeholder={replyTo ? 'Write a reply…' : 'Write a comment…'}
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <button className="btn primary" onClick={submit}><Icon name="send" size={13} /> {replyTo ? 'Reply' : 'Post'}</button>
          </div>
          {refused && <ClosedRefusal refused={refused} again={() => void submit()} onDismiss={() => setRefused(null)} />}
          {writeError && <p role="alert" className="text-crit mt-1.5">{writeError}</p>}
        </div>}
        {!canPost && writeError && <p role="alert" className="text-crit">{writeError}</p>}
        {/* what was typed before access went, to copy elsewhere */}
        {!canPost && text.trim() && <p className="muted whitespace-pre-wrap select-text">Not posted: {text}</p>}
      </div>
    </SectionCard>
  )
}

type CaseIOC = Schema<'CaseIOCSchema'>
function threatLevel(i: CaseIOC) {
  if (i.is_false_positive) return { label: 'False positive', cls: 'status closed' }
  const t = (i.threat_level || '').toLowerCase()
  if (t === 'high' || t === 'critical') return { label: 'High Risk', cls: 'sev critical' }
  if (t === 'medium') return { label: 'Medium Risk', cls: 'sev medium' }
  if (t === 'low') return { label: 'Low Risk', cls: 'sev low' }
  return { label: 'Unknown', cls: 'status open' }
}
// What intake does with an indicator; the backend decides, this only words it.
const INTAKE_LABEL: Record<string, string> = {
  attach: 'Joins alerts',
  same_title: 'Joins alerts of the same feed and title (or GuardDuty type)',
  link: 'Links related Cases',
  none: 'Not used for joining',
}

const EXPORT_FORMATS = { json: 'JSON', csv: 'CSV', stix: 'STIX' } as const
type ExportFormat = keyof typeof EXPORT_FORMATS

/** Download the case's IOCs. Real values by default for a holder of entities.clear, who may tick
 * Hide identities; a hidden-identity person's export is always hidden (#7120). */
function IOCExport({ caseId }: { caseId: string }) {
  const { can, hasPermission } = useAuth()
  const { notify } = useToast()
  const [format, setFormat] = useState<ExportFormat>('json')
  const [hide, setHide] = useState(false)
  const [busy, setBusy] = useState(false)
  if (!can('get /api/cases/{case_id}/iocs/export')) return null
  const holder = hasPermission(ENTITIES_CLEAR)

  const download = async () => {
    setBusy(true)
    try {
      const { data } = await casesApi.exportIOCs(caseId, format, hide)
      const text = typeof data.content === 'string' ? data.content : JSON.stringify(data.content, null, 2)
      const type = format === 'csv' ? 'text/csv' : 'application/json'
      saveText(
        `iocs-${caseId}-identities-${data.identities}.${format === 'csv' ? 'csv' : format === 'stix' ? 'stix.json' : 'json'}`,
        text,
        type,
      )
      notify('ok', `Exported ${EXPORT_FORMATS[format]}: identities ${data.identities}`)
    } catch (e) {
      notify('err', errorDetail(e, 'Couldn’t export the IOCs'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="py-2 grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <select className={`${inputCls} !w-auto`} aria-label="Export format" value={format} onChange={(e) => setFormat(e.target.value as ExportFormat)} disabled={busy}>
          {Object.entries(EXPORT_FORMATS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <button type="button" className="btn ghost" onClick={() => void download()} disabled={busy}>Export</button>
      </div>
      {holder ? (
        <label className="flex items-center gap-2 text-[12px] text-tx2">
          <input type="checkbox" checked={hide} onChange={(e) => setHide(e.target.checked)} disabled={busy} />
          Hide identities
        </label>
      ) : (
        <p className="muted">Identities hidden: names and internal addresses read as pseudonyms made for this export alone.</p>
      )}
    </div>
  )
}

export function IOCsCard({ caseId, onWritten }: { caseId: string; onWritten?: () => void }) {
  const { data, phase, error, reload } = useResource<CaseIOC[]>(caseId, () =>
    casesApi.getIOCs(caseId).then((r) => r.data.iocs),
  )
  const [adding, setAdding] = useState(false)
  const [form, setForm] = useState({ ioc_type: 'ip', value: '', context: '', source: '' })
  const [writeError, setWriteError] = useState<string | null>(null)
  const [refused, setRefused] = useState<(Refused & { adding?: boolean }) | null>(null)
  const { can, refreshUser } = useAuth()
  const canAdd = can('post /api/cases/{case_id}/iocs')
  const canMark = can('put /api/cases/{case_id}/iocs/false-positive')
  const iocs = data || []

  // Named by type and value: an indicator a linked alert names has no id.
  const mark = async (i: CaseIOC) => {
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.markIOCFalsePositive(caseId, {
        ioc_type: i.ioc_type || '',
        value: i.value || '',
        is_false_positive: !i.is_false_positive,
      })
    } catch (e) {
      const shut = refusedBy(e, () => void mark(i))
      if (shut) setRefused(shut)
      else setWriteError(refusedText(e, 'Couldn’t update the IOC', refreshUser))
      return
    }
    reload()
    onWritten?.()
  }

  const submit = async () => {
    if (!form.value.trim()) return
    setWriteError(null)
    setRefused(null)
    try {
      await casesApi.addIOC(caseId, {
        ioc_type: form.ioc_type,
        value: form.value,
        context: form.context || null,
        source: form.source || null,
      })
    } catch (e) {
      const shut = refusedBy(e)
      if (shut) setRefused({ ...shut, adding: true })
      else setWriteError(refusedText(e, 'Couldn’t add the IOC', refreshUser))
      return
    }
    setForm({ ioc_type: 'ip', value: '', context: '', source: '' })
    setAdding(false)
    reload()
    onWritten?.()
  }

  return (
    <SectionCard
      title="Indicators of Compromise"
      count={phase === 'ready' ? `${iocs.length}` : undefined}
      action={(canAdd || adding) && <AddBtn on={adding} onClick={() => setAdding((v) => !v)} />}
    >
      {!canAdd && !canMark && <ReadOnly />}
      <IOCExport caseId={caseId} />
      {adding && (
        <div className="py-3 grid grid-cols-1 gap-2.5">
          <select className={inputCls} value={form.ioc_type} onChange={(e) => setForm({ ...form, ioc_type: e.target.value })}>
            {['ip', 'domain', 'hash', 'url', 'email', 'other'].map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <input className={inputCls} placeholder="Value" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />
          <input className={inputCls} placeholder="Context" value={form.context} onChange={(e) => setForm({ ...form, context: e.target.value })} />
          <input className={inputCls} placeholder="Source" value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} />
          <button className="btn primary justify-self-start" onClick={submit}>Add IOC</button>
        </div>
      )}
      {refused && <ClosedRefusal refused={refused} again={refused.adding ? () => void submit() : undefined} onDismiss={() => setRefused(null)} />}
      {writeError && <p role="alert" className="text-crit">{writeError}</p>}
      {iocs.some((i) => i.linked === false) && <p className="muted">New alerts won’t join this Case on indicators marked “Not linked yet” until the index catches up.</p>}
      {phase === 'loading' && <MiniLoading icon="alert" title="Loading IOCs…" />}
      {phase === 'error' && <p className="muted">Couldn’t load IOCs: {error}</p>}
      {phase === 'ready' && iocs.length === 0 && <MiniEmpty icon="alert" title="No IOCs recorded" body={canAdd ? 'Add IPs, domains, hashes, URLs, or emails observed during investigation.' : undefined} />}
      {iocs.length > 0 && (
        <ul className="side-rows">
          {iocs.map((i) => {
            const value = i.value || ''
            const meta = [(i.ioc_type || '').toUpperCase(), threatLevel(i).label, i.is_false_positive ? '' : INTAKE_LABEL[i.intake || ''], i.linked === false ? 'Not linked yet' : '', i.source || 'Manual', fmtDT(i.first_seen ?? undefined)].filter(Boolean).join(' · ')
            return (
              <li key={i.ioc_id ?? value} title={i.context || undefined}>
                <div className="side-row-main mono" title={value}>{value}</div>
                <div className="side-meta">{meta}</div>
                {canMark && (
                  <button
                    className="btn ghost mt-1.5"
                    title={i.is_false_positive ? 'Clear the mark: alerts may join or link to this Case on it again, and its Verdict in memory may list the value again' : 'No alert will join or link to this Case on this value. Unless the Case is closed as a false positive, its Verdict in memory won’t list this value, and hunts count it as already checked for a time'}
                    onClick={() => void mark(i)}
                  >
                    {i.is_false_positive ? 'Clear false positive' : 'Mark false positive'}
                  </button>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </SectionCard>
  )
}
