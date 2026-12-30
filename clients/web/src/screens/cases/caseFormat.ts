import { basePath } from '../../config/basePath'
import { NOT_CURRENT } from '../../shared/people'
import { spanText } from '../../shared/duration'
import { parseUtc, utcDayClock, utcWhen } from '../../shared/utc'
import type { Schema } from '../../services/apiTypes'
import { refusalOf } from '../../shared/decisionOffer'
import { responseStatus } from '../../shared/errorText'
import type { CaseInvestigationRef } from './useCases'
import type { CaseRecordRow } from '../../services/api'
import { lookModelWords } from '../../shared/runModels'

export function when(value?: string | null): string {
  if (!value) return '—'
  return utcDayClock(value) ?? value
}

/** Resolve-by clock: "7 h 5 min left", or "2 d 3 h over" once past due. */
export function timeLeft(due: string): string {
  const t = parseUtc(due)
  if (!t) return ''
  const ms = t.getTime() - Date.now()
  return `${spanText(Math.round(Math.abs(ms) / 1000))} ${ms < 0 ? 'over' : 'left'}`
}

/** One look of a hunt run as independent looks (#7611), read off its run's trigger context. */
export interface RunLook {
  n: number | null
  of: number
  model: string | null
  /** another look of its group on this case runs on the same model */
  shared: boolean
}

/** Each case run that is a look: look n of m (the looks listed on this case) and its model. */
export function caseLooks(triggers: Record<string, Record<string, unknown> | null | undefined>): Record<string, RunLook> {
  const groups = new Map<string, { id: string; n: number | null; model: string | null }[]>()
  for (const [id, t] of Object.entries(triggers)) {
    const first = t?.looks_of
    if (typeof first !== 'string' || !first) continue
    const one = { id, n: typeof t?.look === 'number' ? t.look : null, model: typeof t?.run_model === 'string' ? t.run_model : null }
    groups.set(first, [...(groups.get(first) ?? []), one])
  }
  const looks: Record<string, RunLook> = {}
  for (const group of groups.values()) {
    const known = group.map((one) => one.model).filter((m): m is string => m !== null)
    const shared = new Set(known).size < known.length
    for (const one of group) looks[one.id] = { n: one.n, of: group.length, model: one.model, shared }
  }
  return looks
}

/** The one name for a run on the case page: its workflow and when it started, else a short id; a look adds which. */
export function runLabel(ref: CaseInvestigationRef, names: Record<string, string>, look?: RunLook): string {
  const name = names[ref.workflow_id] || ref.workflow_name || ref.workflow_id || ref.run_id.slice(0, 8)
  const clock = utcWhen(ref.created_at) // refs carry naive UTC stamps, read as UTC
  // The look straight after the name, so a label cut short on a narrow page still says which look it is.
  const named = look ? `${name} · look ${look.n ?? '?'} of ${look.of}` : name
  const base = clock ? `${named} · started ${clock} UTC` : named
  return look ? `${base} · ${lookModelWords(look.model)}` : base
}

export function errorDetail(error: unknown, fallback: string): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string' && detail.trim()) return detail
  return (error as { message?: string })?.message || fallback
}

/** A case action refused for a permission the person no longer holds; it names no permission. */
export const ACCESS_CHANGED = 'Your access no longer allows this. The option has been removed.'

/**
 * The words for a failed case action. A missing permission re-reads who the person is,
 * so the control goes and there is nothing to retry; any refusal re-reads the case,
 * so its own answers follow. "Confirm it's you" keeps its own handling.
 */
export function refusedText(error: unknown, fallback: string, refreshUser: () => Promise<void>, reloadCase?: () => void): string {
  const refusal = refusalOf(error)
  const status = responseStatus(error)
  // A team rule refuses as a missing permission too (moving or merging off a team you left): re-read both.
  if (refusal || status === 400 || status === 409) reloadCase?.()
  if (refusal === 'permission') {
    void refreshUser()
    return ACCESS_CHANGED
  }
  return errorDetail(error, fallback)
}

/** The fields a 409 from a case edit says have moved, or null for any other failure. */
export function caseConflicts(error: unknown): Schema<'CaseFieldConflict'>[] | null {
  const response = (error as { response?: { status?: number; data?: Partial<Schema<'CaseConflictResponse'>> } })?.response
  return response?.status === 409 && response.data?.conflicts ? response.data.conflicts : null
}

export type CaseClosed = Schema<'CaseClosedResponse'>

/** The refusal of a write because the case is closed (#6967), or null for any other failure. */
export function caseClosed(error: unknown): CaseClosed | null {
  const response = (error as { response?: { status?: number; data?: Partial<CaseClosed> } })?.response
  return response?.status === 409 && response.data?.code === 'CASE_CLOSED' ? (response.data as CaseClosed) : null
}

/** "Closed by <who> at <time> UTC"; only the time when the closer isn't known (demo mode). */
export function closedByLine(refusal: CaseClosed): string {
  const at = refusal.closed_at ? `${utcDayClock(refusal.closed_at) ?? refusal.closed_at} UTC` : ''
  if (refusal.closed_by_kind === 'jira') {
    const name = (refusal.closed_by ?? '').replace(/^jira:/, '')
    return `Closed from Jira${name ? ` by ${name}` : ''}${at ? ` at ${at}` : ''}`
  }
  const when = at ? ` at ${at}` : ''
  const who = refusal.closed_by ? ` by ${refusal.closed_by}` : ''
  // How a close neither a person nor a run made came in (#7154).
  switch (refusal.closer_kind) {
    case 'chat':
      return `Closed from chat${who}${when}`
    case 'api_token':
      return `Closed${when} with an API token${who}`
    case 'mcp':
      return `Closed${when} by an outside MCP client${refusal.closed_by ? ` as ${refusal.closed_by}` : ''}`
    case 'local':
      return `Closed${when} by the local account`
    case 'unrecorded':
      return `Closed${who}${when}, closer not recorded`
    case 'person':
    case 'run':
    case 'jira':
    case undefined:
    case null:
      break
    default: {
      const _exhaustive: never = refusal.closer_kind
      return _exhaustive
    }
  }
  if (refusal.closed_by) return `Closed${who}${when}`
  return at ? `Closed at ${at}` : 'This case is closed'
}

/** The one label for a stored owner that is not a current account (#4266). */
export const STALE_OWNER_NOTE = NOT_CURRENT

/** A restricted case whose owner isn't a reader: worked out at read (#4357). */
export const OWNER_CANNOT_READ_NOTE = "owner can't see this case"

const IDS_SHOWN = 3

/** What a merge row names as moved: "3 alerts (F-1, F-2, F-3)", "2 tasks (…)", "4 notes". Nothing for what an older merge did not record. */
export function movedParts(merged: NonNullable<CaseRecordRow['merged']>): string[] {
  const kinds: [string[] | undefined, string, string][] = [
    [merged.finding_ids, 'alert', 'alerts'],
    [merged.ioc_ids, 'indicator', 'indicators'],
    [merged.evidence_ids, 'evidence item', 'evidence items'],
    [merged.task_ids, 'task', 'tasks'],
    [merged.comment_ids, 'comment', 'comments'],
  ]
  const parts = kinds.flatMap(([ids, one, many]) =>
    ids?.length ? [`${ids.length} ${ids.length === 1 ? one : many} (${ids.slice(0, IDS_SHOWN).join(', ')}${ids.length > IDS_SHOWN ? `, +${ids.length - IDS_SHOWN}` : ''})`] : [],
  )
  if (merged.notes_moved) parts.push(`${merged.notes_moved} ${merged.notes_moved === 1 ? 'note' : 'notes'}`)
  return parts
}

/** A stored evidence file, streamed by the server, which records the download as custody (#7658). */
export const evidenceFileUrl = (caseId: string, evidenceId: number) =>
  `${basePath}/api/v1/cases/${encodeURIComponent(caseId)}/evidence/${evidenceId}/file`
