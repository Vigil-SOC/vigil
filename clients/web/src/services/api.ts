import axios from 'axios'
import type { SelectionDraft, SelectionView } from '../screens/settings/selectionForm'
import { basePath } from '../config/basePath'
import type { Schema } from './apiTypes'
import type { RecordedCall } from '../screens/workflows/runRead'
import type { operations } from './generated/schema'
import { USER_ACTION_HEADER, justActed } from './userAction'
import { endReasonOf, isMfaSetupRequired, reportMfaSetupRequired, reportSignInEnded } from './signInEnd'
import { askStepUp, stepUpDetailOf } from './stepUp'

// Auth is cookie-based; withCredentials sends the HttpOnly cookies on every
// request, including through the Vite dev proxy.
const api = axios.create({
  baseURL: `${basePath}/api`,
  withCredentials: true,
  // a dead local backend leaves Vite's proxy connection open indefinitely
  timeout: 15_000,
  headers: {
    'Content-Type': 'application/json',
  },
})

// LLM-backed calls can legitimately run for minutes. Streaming endpoints pass
// 0 to disable the timeout for the life of the SSE connection.
export const LLM_TIMEOUT = 180_000

// Switching an MCP server on starts it and waits for it. A first start of an
// npx/uvx server downloads the package, which can take well over 15s.
export const MCP_START_TIMEOUT = 180_000

// The backend seeds csrf_token on any request lacking one, so after the first
// /auth/me call it is always present.
function readCookie(name: string): string | null {
  const match = document.cookie.match(
    new RegExp('(?:^|; )' + name.replace(/[.$?*|{}()[\]\\/+^]/g, '\\$&') + '=([^;]*)')
  )
  return match ? decodeURIComponent(match[1]) : null
}

const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete'])

// Double-submit cookie: a cross-site attacker can't read the cookie, so it
// can't forge a matching header.
api.interceptors.request.use(
  (config) => {
    if (config.method && MUTATING_METHODS.has(config.method.toLowerCase())) {
      const csrf = readCookie('csrf_token')
      if (csrf) {
        config.headers['X-CSRF-Token'] = csrf
      }
    }
    if (justActed()) config.headers[USER_ACTION_HEADER] = '1'
    return config
  },
  (error) => Promise.reject(error)
)

// One refresh serves every request that 401s while it is in flight. /refresh
// is limited to 30 a minute per user across all tabs, and each tab's polling
// expires together, so a refresh per failed request can exhaust it (429).
let refreshPromise: Promise<unknown> | null = null

function refreshSession(): Promise<unknown> {
  if (!refreshPromise) {
    refreshPromise = api.post('/auth/refresh').finally(() => {
      refreshPromise = null
    })
  }
  return refreshPromise
}

// the browser carries the refresh_token cookie automatically
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config

    const isAuthEndpoint =
      originalRequest?.url?.startsWith('/auth/login') ||
      originalRequest?.url?.startsWith('/auth/sso/finish') ||
      originalRequest?.url?.startsWith('/auth/refresh')

    if (isAuthEndpoint) {
      return Promise.reject(error)
    }

    if (isMfaSetupRequired(error)) reportMfaSetupRequired()

    // A privileged change outside the confirmation window: ask once, then retry it
    // as it was. A cancel leaves the original refusal for the caller to show.
    const stepUp = stepUpDetailOf(error)
    if (stepUp && !originalRequest._stepUp) {
      originalRequest._stepUp = true
      try {
        await askStepUp(stepUp)
      } catch {
        return Promise.reject(error)
      }
      return api(originalRequest)
    }

    if (error.response?.status === 401 && !originalRequest._retry) {
      originalRequest._retry = true

      try {
        await refreshSession()
        return api(originalRequest)
      } catch (refreshError) {
        // A 401 on the refresh is the server saying the sign-in is over.
        if ((refreshError as any)?.response?.status === 401) {
          reportSignInEnded(endReasonOf(refreshError) ?? endReasonOf(error))
        }
        return Promise.reject(refreshError)
      }
    }

    return Promise.reject(error)
  }
)

// Axios buffers the whole response body, so SSE has to use fetch — with the
// same cookie credentials, CSRF header and one-shot 401 retry applied by hand.
// `path` is relative to the API base.
export async function streamFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const url = `${basePath}/api${path}`
  const build = (): RequestInit => {
    const headers = new Headers(init.headers || {})
    const csrf = readCookie('csrf_token')
    if (csrf) headers.set('X-CSRF-Token', csrf)
    if (justActed()) headers.set(USER_ACTION_HEADER, '1')
    return { ...init, headers, credentials: 'include' }
  }
  let res = await fetch(url, build())
  if (res.status === 401) {
    try {
      await refreshSession()
      res = await fetch(url, build())
    } catch (refreshError) {
      if ((refreshError as any)?.response?.status === 401) {
        reportSignInEnded(endReasonOf(refreshError))
      }
    }
  }
  return res
}

export type NeedsYouItem = Schema<'NeedsYouItem'>
export type ApprovalAction = Schema<'PendingActionResponse'>

// The shell and the screen under it poll some reads together; callers that overlap share one
// request. Only in-flight reads are shared, so a read that starts after one lands is always fresh.
const inflight = new Map<string, Promise<unknown>>()
function coalesce<T>(key: string, read: () => Promise<T>): Promise<T> {
  const running = inflight.get(key)
  if (running) return running as Promise<T>
  const promise = read().finally(() => {
    if (inflight.get(key) === promise) inflight.delete(key)
  })
  inflight.set(key, promise)
  return promise
}
// a read already in flight when a write lands predates it: don't hand it to the next caller
const afterWrite = <T>(key: string, write: Promise<T>) => write.finally(() => inflight.delete(key))

/** The reason a person gives to reopen a closed case before running a step on it, and which case when it is on several (#7353). */
export interface Reopen {
  reason: string
  caseId?: string
}
const reopenBody = (reopen?: Reopen) => (reopen ? { reopen_reason: reopen.reason, ...(reopen.caseId ? { reopen_case_id: reopen.caseId } : {}) } : {})

export const approvalsApi = {
  list: (params?: {
    status?: string
    workflow_run_id?: string
    case_id?: string
    limit?: number
  }) => api.get<{ count: number; actions: ApprovalAction[] }>('/approvals', { params }),

  listPending: () => api.get('/approvals/pending'),

  /** Containment across cases (#7184): in force (no period), or carried out alone in a named period or two UTC dates. */
  containments: (
    params: { list: 'in_force' | 'alone'; state?: 'in_force' | 'cant_tell' | 'due'; who?: 'alone' | 'person' | 'unrecorded'; period?: '24h' | '7d' | '30d'; since?: string; until?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<Schema<'ContainmentListResponse'>>('/approvals/containments', { params, signal }),

  needsYou: (caseId?: string) =>
    caseId
      ? api.get<{ count: number; items: NeedsYouItem[] }>('/approvals/needs-you', { params: { case_id: caseId } })
      : coalesce('needs-you', () => api.get<{ count: number; items: NeedsYouItem[] }>('/approvals/needs-you')),

  /** An isolation or account disable names the resolved candidate it acts on when there are several.
   *  `recordOnly` records an acceptance Vigil will not carry out, and is sent only then. */
  approve: (actionId: string, candidate?: string, recordOnly?: boolean, reopen?: Reopen) =>
    afterWrite(
      'needs-you',
      api.post(`/approvals/${actionId}/approve`, {
        ...(candidate ? { candidate } : {}),
        ...(recordOnly ? { record_only: true } : {}),
        ...reopenBody(reopen),
      }),
    ),

  /** Release an executed isolation or enable a disabled account (#5060): runs at once, as you.
   *  The reason goes into an analyst note later runs read, once the tool confirms the undo (#6884). */
  undo: (actionId: string, reason?: string, reopen?: Reopen) =>
    afterWrite('needs-you', api.post(`/approvals/${actionId}/undo`, { ...(reason ? { reason } : {}), ...reopenBody(reopen) })),

  reject: (actionId: string, reason: string, rejected_by?: string) =>
    afterWrite('needs-you', api.post(`/approvals/${actionId}/reject`, { reason, rejected_by })),

  /** Answer a containment's review (#7015): keep it with a later date, give it an end time, or release it.
   *  A second answer to the same review changes nothing and comes back with the first. */
  review: (actionId: string, body: Schema<'ReviewAnswerRequest'>) =>
    afterWrite('needs-you', api.post<Schema<'ReviewAnswerResult'>>(`/approvals/${actionId}/review`, body)),
  /** Keep a contain_workload whose test failed in force, with a reason (#7678). The first answer stands. */
  testKeep: (actionId: string, body: Schema<'TestKeepRequest'>) =>
    afterWrite('needs-you', api.post<Schema<'TestKeepResult'>>(`/approvals/${actionId}/test-keep`, body)),
  /** Who may answer for a containment with no end time: the caller first (#7462). */
  responsibleChoices: (actionId: string) =>
    api.get<Schema<'ResponsibleChoices'>>(`/approvals/${actionId}/responsible`),
  /** Name who answers for it and when it comes back for review; no body names the caller, a week on.
   *  A close held only on it goes ahead on the server. On a closed case `reopen` carries the reason that reopens it (#7504). */
  nameResponsible: (actionId: string, body: Schema<'ResponsibleRequest'> = {}, reopen?: Reopen) =>
    afterWrite('needs-you', api.post<Schema<'ResponsibleResult'>>(`/approvals/${actionId}/responsible`, { ...body, ...reopenBody(reopen) })),
  /** A person marks a failed step dealt with, with a reason (#7013). The first answer stands:
   *  a second returns it with `recorded` false. */
  dealtWith: (actionId: string, why: string, reopenCaseId?: string) =>
    afterWrite('needs-you', api.post<Schema<'DealtWithResponse'>>(`/approvals/${actionId}/dealt-with`, { why, ...(reopenCaseId ? { reopen_case_id: reopenCaseId } : {}) })),

  /** A person answers a containment released outside Vigil (#7014): leave it released with a reason,
   *  or contain it again, which proposes it. The first leave-released stands. */
  outside: (actionId: string, answer: 'leave_released' | 'contain_again', why?: string, reopenCaseId?: string) =>
    afterWrite('needs-you', api.post<Schema<'OutsideAnswerResponse'>>(`/approvals/${actionId}/released-outside`, { answer, ...(why ? { why } : {}), ...(reopenCaseId ? { reopen_case_id: reopenCaseId } : {}) })),
}

/** how a findings read treats findings naming an analyst-excluded IP */
export type ExclusionView = 'include' | 'hide' | 'only'

export const findingsApi = {
  getAll: (params?: {
    severity?: string
    data_source?: string
    cluster_id?: number
    min_anomaly_score?: number
    search?: string
    offset?: number
    limit?: number
    exclusions?: ExclusionView
    sort_by?: string
    sort_order?: 'asc' | 'desc'
  }, signal?: AbortSignal) => api.get('/findings', { params, signal }),
  
  /** The findings as one CSV, built on the server with the table's columns. A holder of entities.clear
   * gets real values unless `hideIdentities`; a hidden-identity person's file is always hidden, under
   * pseudonyms of its own (#7121). `search` and a hidden person's `subnet` are refused. */
  exportCsv: (params: {
    severity?: string
    data_source?: string
    exclusions?: ExclusionView
    sort_by?: string
    sort_order?: 'asc' | 'desc'
    start?: string
    end?: string
    subnet?: string
    search?: string
  }, hideIdentities = false, signal?: AbortSignal) =>
    api.get<Schema<'FindingsExportResponse'>>('/findings/export', {
      params: { ...params, ...(hideIdentities ? { hide_identities: true } : {}) },
      signal,
    }),

  getById: (id: string, signal?: AbortSignal) => api.get(`/findings/${id}`, { signal }),

  // What OpenCTI links to the indicator behind one of the finding's saved feed matches.
  feedLinks: (id: string, key: string) =>
    api.get(`/findings/${encodeURIComponent(id)}/feed-links`, { params: { key } }),
  
  getSummary: (params?: { exclusions?: ExclusionView }, signal?: AbortSignal) =>
    api.get('/findings/stats/summary', { params, signal }),
  
  deleteAll: () => api.delete('/findings/all'),

  // A body only when a cause was chosen. No body stores no cause, and the mark still lands.
  markNoise: (id: string, cause?: string) =>
    api.post(
      `/findings/${encodeURIComponent(id)}/noise`,
      cause ? { noise_cause: cause } : undefined,
    ),

  clearNoise: (id: string) =>
    api.delete(`/findings/${encodeURIComponent(id)}/noise`),

  /** Triage's verdict was wrong: the alert is real. Clears any noise mark and queues it for investigation. */
  rescue: (id: string, reason: string) =>
    api.post<operations['post_api_findings_finding_id_rescue']['responses'][200]['content']['application/json']>(
      `/findings/${encodeURIComponent(id)}/rescue`,
      { reason },
    ),

  /** An agent's dismissal drawn for a check was right. Not a noise mark; answers the sample only. */
  agreeNoise: (id: string) =>
    api.post<operations['post_api_findings_finding_id_agree-noise']['responses'][200]['content']['application/json']>(
      `/findings/${encodeURIComponent(id)}/agree-noise`,
    ),

  launchIntake: (id: string) =>
    api.post<{ queued: boolean; already_queued: boolean; trigger_id?: number | null }>(
      `/findings/${encodeURIComponent(id)}/intake`,
    ),
}

export type Exclusion = Schema<'ExclusionOut'>
export type IpExclusion = Exclusion
export type ExclusionOrigin = Schema<'ExclusionCreate'>['origin']
export type ExclusionCreateRequest = Omit<Schema<'ExclusionCreate'>, 'origin'> & {
  origin?: ExclusionOrigin
}
export type ExclusionListResponse = Schema<'ExclusionListResponse'>
export type ExclusionPreviewRequest = Omit<Schema<'ExclusionPreviewRequest'>, 'days'> & {
  days?: number
}
export type ExclusionPreview = Schema<'ExclusionPreviewOut'>
export type ExclusionPreviewCase = Schema<'ExclusionPreviewCase'>
export type FindingExclusionRef = Schema<'FindingExclusionRef'>

/** Other cases and findings holding the entity a pseudonym stands for (#7127). */
export interface EntityPivot {
  cases: { case_id: string; title: string; status: string; priority: string; updated_at: string | null }[]
  findings: { finding_id: string; title: string | null; severity: string | null; timestamp: string | null }[]
  has_more: boolean
}

export const pivotApi = {
  entity: (pseudonym: string, record: { caseId: string } | { findingId: string }) =>
    api.get<EntityPivot>('/pivot/entity', {
      params: { pseudonym, ...('caseId' in record ? { case_id: record.caseId } : { finding_id: record.findingId }) },
    }),
}

export const exclusionsApi = {
  list: (includeRemoved = false) =>
    api.get<ExclusionListResponse>('/exclusions', {
      params: { include_removed: includeRemoved },
    }),
  create: (body: ExclusionCreateRequest) => api.post<Exclusion>('/exclusions', body),
  preview: (body: ExclusionPreviewRequest, signal?: AbortSignal) =>
    api.post<ExclusionPreview>('/exclusions/preview', body, { signal }),
  remove: (id: string, reason?: string) =>
    api.post<Exclusion>(`/exclusions/${encodeURIComponent(id)}/remove`, { reason: reason || null }),
}

export type Note = Schema<'NoteOut'>

/** Analyst notes on an entity (#3605); keys are typed `type:value`, and none means every note. */
export const notesApi = {
  list: (entityKeys: string[]) =>
    api.get<Schema<'NoteListResponse'>>('/memory/notes', {
      params: { entity_key: entityKeys },
      paramsSerializer: { indexes: null }, // entity_key=a&entity_key=b, as FastAPI reads a repeated query
    }),
  create: (body: Schema<'NoteCreate'>) => api.post<Note>('/memory/notes', body),
  withdraw: (id: string) => api.delete<Note>(`/memory/notes/${encodeURIComponent(id)}`),
}

export type HistoryImport = Schema<'ImportOut'>
export type ImportDelete = Schema<'ImportDeleteOut'>

/** Alert and ticket history imported into agent memory (#3965); an id holds a ':'. */
export const importsApi = {
  list: () => api.get<Schema<'ImportListResponse'>>('/memory/imports'),
  /** Marked re-decision ledgers this import would keep. Read when the delete dialog opens. */
  ledgers: (id: string) =>
    api.get<Schema<'LedgerCountOut'> & { queued_reviews: number }>(
      `/memory/imports/ledgers/${encodeURIComponent(id)}`,
    ),
  remove: (id: string) => api.delete<ImportDelete>(`/memory/imports/${encodeURIComponent(id)}`),
  eraseLedgers: (id: string, runIds: string[]) =>
    api.post<Schema<'LedgerEraseOut'>>(`/memory/imports/ledgers/${encodeURIComponent(id)}`, {
      run_ids: runIds,
    }),
}

export interface CaseRecordRow {
  id: string
  at: string
  kind: string
  source: string
  chained: boolean
  text: string
  /** The run a run row is from; absent on audit and activity rows. */
  run_id?: string | null
  /** Added to a closed case: when the close it followed was made. */
  after_close?: string | null
  /** A late run's note that contradicts a person's conclusion, and has not been answered. */
  disagrees?: { category: string; closed_by: string; channel: string; closed_at: string; answered: boolean } | null
  /** The case a merge copied this entry from. */
  from_case_id?: string | null
  /** A merge row: the ids of what moved. An older merge names only alerts, or less. */
  merged?: {
    source_case_id?: string
    finding_ids?: string[]
    ioc_ids?: string[]
    evidence_ids?: string[]
    task_ids?: string[]
    comment_ids?: string[]
    notes_moved?: number
  } | null
  /** The closure text a close or reopen replaced, per field; text is null once erased. */
  replaced_text?: { field: string; text: string | null }[] | null
}

export interface CaseRecordResponse {
  run_id: string | null
  investigation_id: string | null
  rows: CaseRecordRow[]
}

export type RecheckCall = 'real' | 'not real' | "can't tell"

export interface RecheckQueueItem {
  id: number
  batch_id: string
  source: string
  closed_at: string
  ticket_id: string
  title: string | null
  recorded: boolean
  call: RecheckCall | null
  reviewers_differ: boolean
  can_open: boolean
  case_id: string | null
}

export interface RecheckAlert {
  time: string
  title: string
  rule: string
  severity: string
  entity_keys: string[]
  description: string
}

export interface RecheckTicket extends RecheckQueueItem {
  removed: boolean
  notice: string | null
  alerts: RecheckAlert[] | null
  alerts_hidden: boolean
  evidence: { tool: string; result: string }[] | null
  evidence_hidden: boolean
  closure_verdict: string | null
  vigil_verdict: string | null
  summary: string | null
  proposed_actions: { action_type: string; target: string; reason: string }[] | null
  run_id: string | null
}

/** Blind review of a finished capped re-check (#5095). */
export const recheckReviewApi = {
  queue: () => api.get<{ pending: RecheckQueueItem[]; reviewed: RecheckQueueItem[] }>('/recheck-review'),
  get: (id: number) => api.get<RecheckTicket>(`/recheck-review/${id}`),
  confirm: (id: number, call: RecheckCall) =>
    api.post<RecheckTicket>(`/recheck-review/${id}/confirm`, { call }),
  openCase: (id: number) => api.post<{ case_id: string }>(`/recheck-review/${id}/case`),
}

/** `closed_by` on the case list (core/cases/closer_filter.py): `agent` is run + unrecorded + no closure row. */
export type ClosedBy =
  | 'agent' | 'person' | 'jira' | 'draw' | 'run' | 'chat' | 'api_token' | 'mcp' | 'local' | 'unrecorded'

export const casesApi = {
  getAll: (params?: {
    state?: string
    workflow?: string
    priority?: string
    data_source?: string
    sla_at_risk?: boolean
    assignee?: string
    unassigned?: boolean
    closed?: boolean
    query?: string
    needs_you?: boolean
    working?: boolean
    idle?: boolean
    closed_by?: ClosedBy
    alerts_from?: CountRange
    /** alerts_from's cases, plus those opened in the span that hold no alert */
    alerts_or_new_from?: CountRange
    kind?: string
    /** A declared site zone; an undeclared one answers 422. */
    zone?: string
    /** The cases a figure about agents counted (core/cases/figure_lists.py); `model` and `workflow` scope it, `like` is the close what-else-went-the-same-way matches. */
    figure?: string
    model?: string
    like?: string
    /** The figure's window: a named period, or two UTC dates; all time with neither. */
    period?: '24h' | '7d' | '30d'
    since?: string
    until?: string
    /** Owning-team ids. Repeated as `team=`. Omitted returns every readable case. */
    team?: string[]
    limit?: number
    offset?: number
  }, signal?: AbortSignal) =>
    api.get<Schema<'CaseListResponse'>>('/cases', {
      params,
      signal,
      paramsSerializer: { indexes: null },
    }),

  getById: (id: string, signal?: AbortSignal) =>
    api.get<Schema<'CaseDetailResponse'>>(`/cases/${id}`, { signal }),

  /** Where a person overruled an agent (#7060): a named period back from now, or two UTC dates. */
  getDisagreements: (
    params: { period?: '24h' | '7d' | '30d'; since?: string; until?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<Schema<'DisagreementListResponse'>>('/cases/disagreements', { params, signal }),

  /** The owner filter's values: owners stored on readable cases, with their state. */
  getOwners: () => api.get<Schema<'CaseOwnersResponse'>>('/cases/owners'),

  create: (data: Schema<'CaseCreate'>) =>
    api.post<Schema<'CaseSchema'>>('/cases', data),

  update: (id: string, data: Schema<'CaseUpdate'>) =>
    api.patch<Schema<'CaseSuccessResponse'>>(`/cases/${id}`, data),

  /** Assign to me. The case is unowned, or its owner is not a current account. */
  claim: (id: string) => api.post<Schema<'CaseSchema'>>(`/cases/${id}/claim`),

  /** The new owner acknowledges a handover. 403 when not the owner, 409 when nothing is pending. */
  acknowledge: (id: string) => api.post<Schema<'CaseSchema'>>(`/cases/${id}/acknowledge`),

  /** Move the case onto another team. A person sends a reason. */
  move: (id: string, data: Schema<'CaseMove'>) =>
    api.post<Schema<'CaseSchema'>>(`/cases/${id}/move`, data),

  /** Restrict an open case: the whole reader list in one act. */
  restrict: (id: string, data: Schema<'CaseRestrict'>) =>
    api.post<Schema<'CaseSchema'>>(`/cases/${id}/restrict`, data),
  /** Add or remove readers and teams on a restricted case. */
  changeReaders: (id: string, data: Schema<'CaseReadersChange'>) =>
    api.patch<Schema<'CaseSchema'>>(`/cases/${id}/readers`, data),
  /** Lift the restriction: the case is open to everyone again. */
  liftRestriction: (id: string) => api.delete<Schema<'CaseSchema'>>(`/cases/${id}/restrict`),

  delete: (id: string) =>
    api.delete<Schema<'CaseSuccessResponse'>>(`/cases/${id}`),

  deleteAll: () => api.delete<Schema<'CasePurgeResponse'>>('/cases/all'),

  getSummary: (signal?: AbortSignal) => api.get<Schema<'CaseSummaryResponse'>>('/cases/stats/summary', { signal }),

  getComments: (id: string) =>
    api.get<Schema<'CaseCommentsResponse'>>(`/cases/${id}/comments`),
  addComment: (id: string, data: Schema<'CommentAdd'>) =>
    api.post<Schema<'CaseCommentSchema'>>(`/cases/${id}/comments`, data),

  /** Keeps the original of a hunt's attached document on the case, as one `document` evidence row. */
  attachDocument: (id: string, file: File, opts: { name?: string; pages: number }) => {
    const form = new FormData()
    form.append('file', file)
    if (opts.name) form.append('name', opts.name)
    form.append('pages', String(opts.pages))
    return api.post<Schema<'CaseEvidenceSchema'>>(`/cases/${id}/attachments`, form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0,
    })
  },
  getEvidence: (id: string) =>
    api.get<Schema<'CaseEvidenceListResponse'>>(`/cases/${id}/evidence`),
  addEvidence: (id: string, data: Schema<'EvidenceAdd'>) =>
    api.post<Schema<'CaseEvidenceSchema'>>(`/cases/${id}/evidence`, data),

  getIOCs: (id: string) =>
    api.get<Schema<'CaseIOCListResponse'>>(`/cases/${id}/iocs`),
  addIOC: (id: string, data: Schema<'IOCAdd'>) =>
    api.post<Schema<'CaseIOCSchema'>>(`/cases/${id}/iocs`, data),

  /** The case's IOCs as one report. A holder of entities.clear gets real values unless `hideIdentities`;
   * a hidden-identity person's export is always hidden, under pseudonyms of its own (#7120). */
  exportIOCs: (id: string, format: 'json' | 'csv' | 'stix', hideIdentities = false) =>
    api.get<Schema<'CaseIOCExportResponse'>>(`/cases/${id}/iocs/export`, {
      params: { format, ...(hideIdentities ? { hide_identities: true } : {}) },
    }),

  markIOCFalsePositive: (id: string, data: Schema<'IOCMark'>) =>
    api.put<Schema<'CaseIOCListResponse'>>(`/cases/${id}/iocs/false-positive`, data),

  /** OpenCTI indicators the case matched, each with whether it was confirmed as really seen here. */
  getIndicatorConfirmations: (id: string) =>
    api.get<Schema<'CaseIndicatorConfirmationsResponse'>>(`/cases/${encodeURIComponent(id)}/indicator-confirmations`),
  confirmIndicator: (id: string, stixId: string) =>
    api.put<Schema<'CaseIndicatorConfirmationsResponse'>>(`/cases/${encodeURIComponent(id)}/indicator-confirmations/${encodeURIComponent(stixId)}`),
  withdrawIndicator: (id: string, stixId: string) =>
    api.delete<Schema<'CaseIndicatorConfirmationsResponse'>>(`/cases/${encodeURIComponent(id)}/indicator-confirmations/${encodeURIComponent(stixId)}`),

  /** Where the case stands for the next shift; null in demo mode. */
  getStanding: (id: string) =>
    api.get<Schema<'CaseStandingResponse'> | null>(`/cases/${id}/standing`),

  getTasks: (id: string) =>
    api.get<Schema<'CaseTasksResponse'>>(`/cases/${id}/tasks`),
  addTask: (id: string, data: Schema<'TaskAdd'>) =>
    api.post<Schema<'CaseTaskSchema'>>(`/cases/${id}/tasks`, data),
  updateTask: (id: string, taskId: number, data: Schema<'TaskUpdate'>) =>
    api.put<Schema<'CaseTaskSchema'>>(`/cases/${id}/tasks/${taskId}`, data),

  getSLA: (id: string) =>
    api.get<Schema<'CaseSLAStatusSchema'>>(`/cases/${id}/sla`),

  /** Imported rows a Parallel Run's hold kept out of reads made for the case. */
  getHeldImports: (id: string) =>
    api.get<Schema<'CaseHeldImportsResponse'>>(`/cases/${encodeURIComponent(id)}/held-imports`),

  /** The proof card of each rule version that raised the case's alerts, worst first. */
  getRules: (id: string) =>
    api.get<Schema<'CaseRulesResponse'>>(`/cases/${id}/rules`),

  // take_ownership defaults to true on the server; only the edit dialog sends it.
  closeCase: (id: string, data: Omit<Schema<'ClosureInfo'>, 'take_ownership'> & { take_ownership?: boolean }) =>
    api.post<Schema<'CaseCloseResponse'>>(`/cases/${id}/close`, data),

  bulkClosePreview: (data: Schema<'BulkClosePreviewRequest'>) =>
    api.post<Schema<'BulkClosePreviewResponse'>>('/cases/bulk-close/preview', data),

  bulkClose: (data: Schema<'BulkCloseRequest'>) =>
    api.post<Schema<'BulkCloseResponse'>>('/cases/bulk-close', data),

  /** Keep the case open against Jira's resolution: clears its Jira entry in Needs you until Jira has a new resolution. */
  keepJiraOpen: (id: string) =>
    api.post<Schema<'CaseKeepOpenResponse'>>(`/cases/${encodeURIComponent(id)}/jira/keep-open`),
  /** Keep open, against an agent's waiting close (#7152). */
  keepCloseOpen: (id: string) =>
    api.post<Schema<'CaseCloseKeepOpenResponse'>>(`/cases/${encodeURIComponent(id)}/close/keep-open`),

  /** A person's Keep or Change to an agent's challenge (#7006); a 409 carries the answer that stands. */
  answerChallenge: (id: string, data: Schema<'ChallengeAnswerRequest'>) =>
    api.post<Schema<'ChallengeAnswerResponse'>>(`/cases/${encodeURIComponent(id)}/challenge/answer`, data),

  /** The disposition block a close now would append. Read-only; not a reason. */
  closureDispositions: (id: string) =>
    api.get<Schema<'ClosureDispositionsResponse'>>(`/cases/${encodeURIComponent(id)}/closure-dispositions`),

  getEscalations: (id: string) =>
    api.get<Schema<'CaseEscalationsResponse'>>(`/cases/${id}/escalations`),

  /** Links to other Cases, each with that Case's title and status. */
  getRelationships: (id: string) =>
    api.get<Schema<'CaseRelationshipsResponse'>>(`/cases/${id}/relationships`),

  /** A person removes a link (both ways when two-way) with a reason that stays on it. */
  removeRelationship: (id: string, relationshipId: number, reason: string) =>
    api.post<Schema<'CaseRelationshipSchema'>[]>(
      `/cases/${encodeURIComponent(id)}/relationships/${relationshipId}/remove`,
      { reason },
    ),

  // The merged record. There is no audit-log route; this read replaced it.
  getRecord: (id: string) =>
    api.get<CaseRecordResponse>(`/cases/${id}/record`),

  /** A reopen reason reopens a closed target in the same save; `choice` is which conclusion stands on the target, when the server asks (#7168). */
  merge: (
    targetCaseId: string,
    sourceCaseId: string,
    reopenReason?: string,
    choice?: { conclusion_choice: 'source' | 'target' | 'neither'; conclusion_reason: string },
  ) =>
    api.post<Schema<'CaseMergeResponse'>>(`/cases/${targetCaseId}/merge`, {
      source_case_id: sourceCaseId,
      merged_by: 'user',
      ...(reopenReason ? { reopen_reason: reopenReason } : {}),
      ...(choice ?? {}),
    }),

  /** What a send to OpenCTI would carry, and any do-not-share value in the title or summary (#6959). */
  reviewOpenCTI: (id: string, data: Schema<'OpenCTIReviewRequest'>) =>
    api.post<Schema<'OpenCTIReviewResponse'>>(`/v1/cases/${encodeURIComponent(id)}/export/opencti/review`, data),
  sendOpenCTI: (id: string, data: Schema<'OpenCTISendRequest'>) =>
    api.post<Schema<'OpenCTISendResponse'>>(`/v1/cases/${encodeURIComponent(id)}/export/opencti`, data, { timeout: 0 }),

  /** Exports the case to a Jira issue and returns the note to show; a refused export throws its error. */
  exportJira: async (id: string, projectKey: string): Promise<string> => {
    const res = await api.post<Schema<'JiraExportResponse'>>(`/cases/${encodeURIComponent(id)}/export/jira`, {
      project_key: projectKey,
    })
    if (res.data?.success === false) throw new Error(res.data.error || 'Jira export failed')
    return res.data?.issue_key ? `Created ${res.data.issue_key}` : 'Ticket created'
  },
}

export const slaPoliciesApi = {
  getAll: (params?: {
    active_only?: boolean
    priority_level?: string
    default_only?: boolean
  }) => api.get('/sla-policies/', { params }),
  
  getById: (policyId: string) => api.get(`/sla-policies/${policyId}`),
  
  create: (data: {
    policy_id: string
    name: string
    description?: string
    priority_level: string  // critical, high, medium, low
    response_time_hours: number
    resolution_time_hours: number
    business_hours_only?: boolean
    escalation_rules?: any
    notification_thresholds?: number[]
    is_active?: boolean
    is_default?: boolean
  }) => api.post('/sla-policies/', data),
  
  update: (policyId: string, data: {
    name?: string
    description?: string
    response_time_hours?: number
    resolution_time_hours?: number
    business_hours_only?: boolean
    escalation_rules?: any
    notification_thresholds?: number[]
    is_active?: boolean
    is_default?: boolean
  }) => api.put(`/sla-policies/${policyId}`, data),
  
  delete: (policyId: string) => api.delete(`/sla-policies/${policyId}`),
  
  
  getUsage: (policyId: string, params?: { since?: string }) =>
    api.get(`/sla-policies/${policyId}/usage`, { params }),
  
}

export interface MetricsWindow {
  start_date: string
  end_date: string
}

export const caseMetricsApi = {
  getSummary: (params: MetricsWindow) =>
    api.get<Schema<'CaseMetricsSummaryResponse'>>('/cases/metrics/summary', { params }),
  getMTTD: (params: MetricsWindow) =>
    api.get<Schema<'MttdResponse'>>('/cases/metrics/mttd', { params }),
  getMTTR: (params: MetricsWindow) =>
    api.get<Schema<'MttrResponse'>>('/cases/metrics/mttr', { params }),
  getByPriority: (params: MetricsWindow) =>
    api.get<Schema<'ByPriorityResponse'>>('/cases/metrics/by-priority', { params }),
  getByStatus: (params: MetricsWindow) =>
    api.get<Schema<'ByStatusResponse'>>('/cases/metrics/by-status', { params }),
  getAnalystPerformance: (params: MetricsWindow) =>
    api.get('/cases/metrics/analyst-performance', { params }),
}

export const caseSearchApi = {
  search: (data: Schema<'SearchRequest'>) =>
    api.post<Schema<'CaseSearchResponse'>>('/cases/search', data),
}

/** The command bar's one search: exact ids, cases, alerts, workflows, agents and skills. */
export const searchApi = {
  query: (q: string, signal?: AbortSignal) =>
    api.get<Schema<'SearchResults'>>('/search', { params: { q }, signal }),
}

export interface ReloadServersResponse {
  /** false when any server in `failed` could not be reconnected or disconnected */
  success: boolean
  message: string
  total_servers: number
  servers: string[]
  reconnected: string[]
  disconnected: string[]
  failed: Record<string, string | null>
}

export const mcpApi = {
  listServers: () => api.get('/mcp/servers'),

  getStatuses: () => api.get('/mcp/servers/status'),

  setServerEnabled: (name: string, enabled: boolean) =>
    api.put(`/mcp/servers/${name}/enabled`, { enabled }, { timeout: MCP_START_TIMEOUT }),

  // Rebuilds the server catalog (the descriptors' mcp_servers) and integration
  // URLs, then reconnects changed servers and stops removed or disabled ones. A
  // server name defined twice answers 422 and changes nothing. Needs integrations.write.
  reloadServers: () => api.post<ReloadServersResponse>('/mcp/servers/reload'),

  // Vigil's own MCP surface: whether it listens, and whether any token can open it.
  getSurface: () => api.get('/mcp/surface'),

  setSurfaceEnabled: (enabled: boolean) => api.put('/mcp/surface', { enabled }),

  setSurfaceOAuthEnabled: (enabled: boolean) => api.put('/mcp/surface/oauth', { enabled }),

  // Redirect URIs registration allows beyond loopback, and ones it refused lately (#4789).
  getRedirectAllowlist: () => api.get<RedirectAllowlist>('/mcp/surface/oauth/redirects'),
  setRedirectAllowlist: (uris: string[]) => api.put<RedirectAllowlist>('/mcp/surface/oauth/redirects', { uris }),

  setDynamicRegistration: (enabled: boolean) =>
    api.put<{ enabled: boolean }>('/mcp/surface/oauth/dynamic-registration', { enabled }),

  getTrustedClientIds: () => api.get<TrustedClientIds>('/mcp/surface/oauth/clients'),
  setTrustedClientIds: (clientIds: string[]) =>
    api.put<TrustedClientIds>('/mcp/surface/oauth/clients', { client_ids: clientIds }),

  // A remote server that signs in with OAuth (#6678): its grant's metadata, never a token.
  getServerOAuth: (name: string) => api.get<ServerOAuth>(`/mcp/servers/${encodeURIComponent(name)}/oauth`),
  // Answers the URL to send this tab to; the cookie it sets binds the callback to this browser.
  connectServerOAuth: (name: string, body: { client_id?: string; client_secret?: string }) =>
    api.post<{ server: string; authorization_url: string }>(`/mcp/servers/${encodeURIComponent(name)}/oauth/connect`, body),
  disconnectServerOAuth: (name: string) =>
    api.delete<{ server: string; disconnected: boolean; revoked: boolean }>(`/mcp/servers/${encodeURIComponent(name)}/oauth`),
}

/** GET /api/mcp/servers/{name}/oauth (core/integrations/mcp/oauth_client.py status). */
export interface ServerOAuth {
  server: string
  state: 'connected' | 'refused' | 'not_connected'
  /** why reads are held, in the server's words; null when connected */
  reason: string | null
  granted_by: string | null
  granted_at: string | null
  /** space-separated, as the authorization server granted them */
  scopes: string | null
  renewed_at: string | null
  /** when and why the authorization server refused the grant */
  refused: { at: string; reason: string } | null
  revocable: boolean
  /** `from`: where the client ID came from (an admin's, or dynamic registration) */
  client: { client_id: string | null; from: string | null; has_secret: boolean } | null
  /** a sign-in started and not yet back */
  pending: boolean
  /** why Connect cannot work here (VIGIL_FRONTEND_URL not https or loopback) */
  redirect_refused: string | null
}

export interface RedirectAllowlist {
  uris: string[]
  // from the trail, newest first, not yet allowed; `at` is ISO with its zone
  refused: { uri: string; at: string }[]
}

export interface TrustedClientIds {
  client_ids: string[]
  refused: { client_id: string; reason: string; at: string }[]
}

export interface ApiTokenHolder {
  user_id: string
  username: string
  full_name: string | null
  service_account: boolean
}

export type ApiTokenStatus = 'active' | 'rotated' | 'expired' | 'revoked'

export interface ApiToken {
  credential_id: string
  label: string
  created_at: string | null
  last_used_at: string | null
  expires_at: string | null
  revoked_at: string | null
  status: ApiTokenStatus
  // An OAuth grant: an app connected through the consent page. Revoked, never rotated.
  connected_app: boolean
  client_name: string | null
  client_id_host: string | null
  holder: ApiTokenHolder
}

// What a token for its holder may last. `max_days` is null when the stored policy can't be
// read (a mint is then refused). `fixed`: a service account's token has no choice of length.
export interface ApiTokenLimits {
  max_days: number | null
  default_days: number | null
  fixed: boolean
}

// A minted or rotated token is in the response and nowhere else.
export interface MintedApiToken {
  token: string
  credential: ApiToken
  // When the token is revoked if it is never used; null when the rule is off or doesn't reach it.
  unused_rule: string | null
}

export const tokensApi = {
  listOwn: () => api.get<{ tokens: ApiToken[]; limits: ApiTokenLimits }>('/tokens'),

  // users.write. The filter is the server's.
  listAll: (params: { holder?: string; status?: ApiTokenStatus }) =>
    api.get<{ tokens: ApiToken[]; holders: ApiTokenHolder[]; limits: ApiTokenLimits }>('/tokens/all', { params }),

  // userId: a service account's, for a users.write holder; its token lasts its maximum.
  mint: (label: string, expiresInDays: number | undefined, userId?: string) =>
    api.post<MintedApiToken>('/tokens', { label, expires_in_days: expiresInDays, user_id: userId }),

  rotate: (credentialId: string, suspectedCompromise: boolean) =>
    api.post<MintedApiToken>(`/tokens/${credentialId}/rotate`, {
      suspected_compromise: suspectedCompromise,
    }),

  revoke: (credentialId: string) => api.delete(`/tokens/${credentialId}`),
}

export const agentsApi = {
  listAgents: () => api.get('/agents/agents'),
  // the router prefix and the route path both say "agents"
  setEnabled: (agent_id: string, enabled: boolean) =>
    api.put(`/agents/agents/${agent_id}/enabled`, { enabled }),

  getAvailableTools: () => api.get('/agents/custom/_meta/tools'),
  // any agent, built-in or custom, with its prompt
  getAgent: (agent_id: string) => api.get(`/agents/agents/${agent_id}`),
  // investigate's manifest under the first free custom-investigate[-n]; stores nothing
  starterManifest: () => api.get<{ id: string; manifest: string }>('/agents/custom/_starter'),
  // the check a save runs, each refusal and note a sentence to show as it is; stores nothing
  checkManifest: (manifest: string) =>
    api.post<{ ok: boolean; refusals: string[]; notes: string[] }>('/agents/custom/check', { manifest }),
  // an unsaved manifest run on one case or one finding, never both; files nothing on it
  tryManifest: (manifest: string, target: { case_id: string } | { finding_id: string }) =>
    api.post<{ run_id: string }>('/agents/custom/try', { manifest, ...target }),
  // a run's status as the agent layer reports it: queued, running or terminal, with its outcome once it ends
  runStatus: (run_id: string) => api.get<Schema<'RunStatusResponse'>>(`/v1/agent-runs/${run_id}`),
  // `base` with the top-level fields the description changes spliced in, checked as a PUT would be;
  // `changed` names those fields. A refused draft is a 422 with the reason.
  generateManifest: (data: { description: string; base: string }) =>
    api.post<{ manifest: string; changed: string[] }>('/agents/custom/generate', data, { timeout: LLM_TIMEOUT }),

  // Operator agents are manifests (/api/v1/agents): read, PUT whole, delete.
  listManifests: () => api.get<Schema<'AgentManifestListResponse'>>('/v1/agents'),
  getManifest: (agent_id: string) => api.get<AgentManifest>(`/v1/agents/${agent_id}`),
  // a create sends its `base`; an edit the `updated_at` it opened, and a save made since is a 409 naming who and when
  putManifest: (agent_id: string, manifest: string, opts: { base?: string; updated_at?: string | null } = {}) =>
    api.put<Schema<'AgentManifestSaveResponse'>>(`/v1/agents/${agent_id}`, { manifest, ...opts } satisfies Schema<'AgentManifestBody'>),
  deleteManifest: (agent_id: string) => api.delete(`/v1/agents/${agent_id}`),
  // every save's version, newest first, without files; one version with its exact file (beta)
  listVersions: (agent_id: string) => api.get<Schema<'AgentVersionListResponse'>>(`/v1/agents/${agent_id}/versions`),
  getVersion: (agent_id: string, n: number) => api.get<Schema<'AgentVersionFileResponse'>>(`/v1/agents/${agent_id}/versions/${n}`),

  // A custom agent's alert route (#5773): read, its place in the order, a preview, and the two switches.
  // The server types these replies as plain dicts, so their shapes are written out below.
  getRoute: (agent_id: string) => api.get<AgentRoute>(`/agents/custom/${agent_id}/route`),
  listRoutes: () => api.get<{ routes: AgentRoute[] }>('/agents/custom/routes'),
  // with no rules the saved route is tried; sent rules (and command) a save would refuse are a 422 with its reason.
  // An unsaved custom agent is tried as if saved. Stores nothing.
  previewRoute: (agent_id: string, days: number, rules?: Schema<'RouteRules'>, signal?: AbortSignal) =>
    api.post<RoutePreview>(`/agents/custom/${agent_id}/route/preview`, { days, rules } satisfies Schema<'RoutePreviewBody'>, { timeout: LLM_TIMEOUT, signal }),
  // the whole route; the server gates a widening of a route that is on (ai_autonomy.write) and a narrowing (ai_autonomy.stop)
  putRoute: (agent_id: string, route: Schema<'RouteBody'>) =>
    api.put<AgentRoute>(`/agents/custom/${agent_id}/route`, route satisfies Schema<'RouteBody'>),
  // every routed agent's id once, in the order tried; moving a route that is on is a widening
  setRouteOrder: (agent_ids: string[]) =>
    api.put<{ routes: AgentRoute[] }>('/agents/custom/routes/order', { agent_ids } satisfies Schema<'RouteOrder'>),
  switchRoute: (agent_id: string, on: boolean) =>
    api.put<AgentRoute>(`/agents/custom/${agent_id}/route/on`, { on } satisfies Schema<'RouteSwitch'>),
  setTakeCritical: (agent_id: string, take_critical: boolean) =>
    api.put<AgentRoute>(`/agents/custom/${agent_id}/route/take-critical`, { take_critical } satisfies Schema<'RouteCritical'>),
}

/** One stored route, as core/workflows/agent_routes.normalize writes it. */
export interface AgentRoute {
  agent_id: string
  on: boolean
  sources: string[]
  techniques: string[]
  severities: string[]
  title_words: string[]
  take_critical: boolean
  command: string | null
}

/** One matching finding in a preview: who wins it, and where it actually went. */
export interface RoutePreviewFinding {
  finding_id: string
  title: string | null
  severity: string | null
  data_source: string | null
  created_at: string | null
  critical_or_containment: boolean
  taken: boolean
  winner: string | null
  also_matching: string[]
  skipped: string[]
  /** investigation, case_review, nowhere, or a sentence such as "joined an open case with no review" */
  went?: string
  case_id?: string | null
  workflow_id?: string | null
  investigation_id?: string
  review_id?: number
  review_state?: string
  intake_state?: string | null
}

/** POST /agents/custom/{id}/route/preview (core/workflows/route_preview.py). */
export interface RoutePreview {
  agent_id: string
  days: number
  since: string
  route: AgentRoute
  saved: boolean
  /** an unsaved custom agent, tried last as if saved, with no check notes */
  as_if_saved: boolean
  position: number
  matched: number
  taken: number
  won: number
  critical_or_containment: { count: number; taken: number; take_critical: boolean }
  no_severity: number
  other_routes: { agent_id: string; matches: number; wins: number }[]
  findings: RoutePreviewFinding[]
  findings_shown: number
  destinations_hidden?: boolean
  check_notes: string[] | null
  check_unavailable: string | null
}

export type AgentManifest = Schema<'AgentManifestResponse'>

export interface AgentSummary {
  id: string
  name: string
  description?: string
}

/** Reads the shell folds itself. Health is public; processes and the provider map need a sign-in. */
export const consoleApi = {
  getHealth: (signal?: AbortSignal) => api.get('/health', { signal }),
  getProcesses: () => api.get<Schema<'ProcessStates'>>('/processes'),
  getRoutability: () => api.get<Schema<'LlmPathHealth'>>('/llm/health'),
}

export interface IntegrationTestResult {
  /** null is "not checked": neither a pass nor a fail, and nothing was stored */
  success: boolean | null
  message?: string
  // "not_testable": nothing to probe or check.
  // "not_checked": no read-only call, no credential saved, or the read did not run.
  reason?: string
  servers?: { name: string; success: boolean; error?: string; missing_credentials?: string[] }[]
  /** the read-only check of the saved URL and credentials. success null: it did not run. */
  credentials?: { success: boolean | null; message: string }
}

export interface OperatorInstructions {
  text: string
  /** the UTF-8 byte cap the server enforces */
  max_bytes: number
}

/** GET /config/integrations/loglm/status. Intake is the `loglm` row's `enabled`; no row is on. */
export interface LoglmStatus {
  /** a `loglm` integration row exists, on or off */
  saved: boolean
  intake_enabled: boolean
  receiving: { last_at: string | null; hour_count: number }
  /** pushes the daemon refused while LogLM was off, since it started; null when the daemon could not be read */
  rejected_while_off: number | null
}

export const configApi = {
  checkForUpdates: () => api.post<Schema<'ReleaseCheck'>>('/config/release-check'),
  getS3: () => api.get('/config/s3'),
  setS3: (data: {
    bucket_name: string
    region: string
    auth_method?: string
    aws_profile?: string
    access_key_id?: string
    secret_access_key?: string
    session_token?: string
    parquet_prefix?: string
  }) => api.post('/config/s3', data),
  
  getDemoMode: () => api.get('/config/demo-mode'),
  setDemoMode: (enabled: boolean) => api.post('/config/demo-mode', { enabled }),
  /** Whether the site has a route to the internet, as an admin stated it (platform.read). */
  getRouteOut: () => coalesce('route-out', () => api.get<Schema<'RouteOut'>>('/config/route-out')),
  putRouteOut: (routeOut: boolean) =>
    // the answer changes Home's setup steps too, so a read already in flight is not reused
    afterWrite('setup-steps', afterWrite('route-out', api.put<Schema<'RouteOut'>>('/config/route-out', { route_out: routeOut }))),
  getSetupSteps: () =>
    coalesce('setup-steps', () => api.get<Schema<'SetupStepsResponse'>>('/config/setup-steps')),
  /** Marks setup steps Not needed for the whole install, or brings them back (platform.write). */
  putSetupNotNeeded: (ids: string[], notNeeded: boolean) =>
    afterWrite(
      'setup-steps',
      api.put<Schema<'SetupNotNeeded'>>('/config/setup-steps/not-needed', { ids, not_needed: notNeeded }),
    ),
  getInstallReadiness: () => api.get<Schema<'InstallReadiness'>>('/install-readiness'),
  getSetupState: () => api.get<Schema<'SetupState'>>('/config/setup-state'),
  putSetupState: (update: Schema<'SetupStateUpdate'>) =>
    afterWrite('setup-steps', api.put<Schema<'SetupState'>>('/config/setup-state', update)),
  resetDemoData: () => api.post('/config/demo-mode/reset'),
  
  getIntegrations: () => api.get('/config/integrations'),
  setIntegrations: (data: {
    enabled_integrations: string[]
    integrations: Record<string, any>
  }) => api.post('/config/integrations', data),
  // Removes an instance (#5353): config, credentials, enabled state and tool classes. 400 for an integration's own row.
  deleteIntegration: (id: string) =>
    api.delete<{ success: boolean; removed: string }>(`/config/integrations/${encodeURIComponent(id)}`),
  // Probes the stored config, so save first. 400 when nothing is saved.
  testIntegration: (id: string) =>
    api.post<IntegrationTestResult>(`/config/integrations/${encodeURIComponent(id)}/test`),
  // the refusal a save of this draft would answer, without saving it
  checkIntegrationDraft: (id: string, config: Record<string, unknown>) =>
    api.post<{ refusal: { field: string | null; reason: string; detail: string } | null }>(
      `/config/integrations/${encodeURIComponent(id)}/check`,
      { config },
    ),
  // LogLM's one status (#6089): intake on/off, findings received, pushes refused while off
  getLoglmStatus: () => api.get<LoglmStatus>('/config/integrations/loglm/status'),
  
  getGeneral: () => api.get('/config/general'),
  setGeneral: (data: {
    show_notifications: boolean
    enable_keyring: boolean
  }) => api.post('/config/general', data),
  
  getTheme: () => api.get('/config/theme'),
  setTheme: (theme: string) => api.post('/config/theme', { theme }),

  getPostgreSQL: () => api.get('/config/postgresql'),
  setPostgreSQL: (connection_string: string) => api.post('/config/postgresql', { connection_string }),

  // settings live in the encrypted secrets store, so they're readable before
  // the engine boots. Restart-required.
  getPlatformDatabase: () => api.get<PlatformDatabaseProxyConfig>('/config/platform-database'),
  setPlatformDatabase: (data: {
    proxy_type: string
    proxy_host?: string
    proxy_port?: number
    proxy_username?: string
    proxy_password?: string
    ssh_private_key_path?: string
    ssh_key_passphrase?: string
    ssh_host_key?: string
    verify_proxy_tls?: boolean
    database_password?: string
  }) => api.post('/config/platform-database', data),

  // Deployment-wide text every agent run appends to its system prompt (#4918).
  getOperatorInstructions: () => api.get<OperatorInstructions>('/config/operator-instructions'),
  setOperatorInstructions: (text: string) =>
    api.post<OperatorInstructions>('/config/operator-instructions', { text }),

  getDarktrace: () => api.get('/config/darktrace'),
  setDarktrace: (data: {
    enabled: boolean
    url: string
    max_body_kb: number
    webhook_secret?: string
  }) => api.post('/config/darktrace', data),

  getOrchestrator: () => coalesce('orchestrator', () => api.get('/config/orchestrator')),
  getIntent: () => api.get<Schema<'IntentReportResponse'>>('/config/intent'),
  // The applied site/ revision, read-only (#5214); a hunt may start on one of its zones (#5212).
  getSite: () => api.get<Schema<'SiteContextResponse'>>('/config/site'),
  /** The Site map (#7207): zones by level with what is open in each, and the links of the last `days` closed days. */
  getSiteMap: (days?: number) => api.get<Schema<'SiteMapResponse'>>('/config/site/map', { params: days ? { days } : {} }),
  // The open site proposal (#5229): its folder as a .tar.gz, its discard, and a refresh by the site agent (#5259).
  getSiteProposalArchive: () => api.get<Blob>('/config/site/proposal/archive', { responseType: 'blob' }),
  // The install's effective settings as a declared directory (.tar.gz, #5813).
  getDeclaredExport: () => api.get<Blob>('/config/declared/export', { responseType: 'blob' }),
  discardSiteProposal: (reason: string) =>
    api.post<Schema<'SiteProposalResponse'>>('/config/site/proposal/discard', { reason }),
  applySiteProposal: () => api.post<Schema<'SiteProposalResponse'>>('/config/site/proposal/apply'),
  refreshSiteProposal: () => api.post<{ status: string; message: string }>('/config/site/proposal/refresh'),
  // Declared remote MCP sources (#5304): read, and a person's accept of the pending ones
  getSources: () => api.get<DeclaredSources>('/config/sources'),
  acceptSources: (data: Schema<'SourcesAcceptBody'>) =>
    api.post<DeclaredSources>('/config/sources/accept', data),
  /** add or change a console source (no declared directory); a null header keeps its template */
  putSource: (name: string, data: Schema<'ConsoleSourceBody'>) =>
    api.put<DeclaredSources>(`/config/sources/${encodeURIComponent(name)}`, data),
  deleteSource: (name: string) => api.delete<DeclaredSources>(`/config/sources/${encodeURIComponent(name)}`),
  // Declared shipped integrations (#5812): read, and a person's accept of the pending ones
  getDeclaredIntegrations: () => api.get<DeclaredIntegrations>('/config/integrations/declared'),
  acceptIntegrations: (data: Schema<'IntegrationsAcceptBody'>) =>
    api.post<DeclaredIntegrations>('/config/integrations/accept', data),
  // A person's accept of the applied revision's pending loosenings (#5069)
  acceptIntent: (data: Schema<'IntentAcceptBody'>) =>
    api.post<Schema<'IntentReportResponse'>>('/config/intent/accept', data),
  setOrchestrator: (data: {
    enabled: boolean
    dry_run: boolean
    max_concurrent_agents: number
    max_iterations_per_agent: number
    max_runtime_per_investigation: number
    max_cost_per_investigation: number
    max_total_hourly_cost: number
    loop_interval: number
    stale_threshold: number
    storm_threshold: number
    case_review_threshold: number
    unclaimed_alarm_minutes: number
    workdir_base: string
  }) => {
    // GET also carries profiles, defaults and bounds; none are stored
    const rest: Record<string, unknown> = { ...data }
    for (const key of ['profiles', 'defaults', 'bounds']) delete rest[key]
    return afterWrite('orchestrator', api.post('/config/orchestrator', rest))
  },
}

export const productionStartApi = {
  get: () => api.get<Schema<'ProductionStart'>>('/production-start'),
  set: (started_at: string | null) =>
    api.put<Schema<'ProductionStart'>>('/production-start', { started_at }),
}

export const parallelRunApi = {
  get: () => api.get<Schema<'ParallelRunStatus'>>('/parallel-run'),
  start: (length_days: number) => api.post<Schema<'ParallelRun'>>('/parallel-run', { length_days }),
  end: (id: string) => api.post<Schema<'ParallelRun'>>(`/parallel-run/${encodeURIComponent(id)}/end`),
  extend: (id: string, length_days: number) =>
    api.post<Schema<'ParallelRun'>>(`/parallel-run/${encodeURIComponent(id)}/extend`, { length_days }),
  freeze: (id: string) => api.post<Schema<'ParallelRun'>>(`/parallel-run/${encodeURIComponent(id)}/freeze`),
  /** Pull the analysts' tickets again from the run's connected sources; a pull that fails again is in the run's `pulls`. */
  pull: (id: string) => api.post<Schema<'ParallelRun'>>(`/parallel-run/${encodeURIComponent(id)}/pull`),
  /** The analysts' export for one of the run's sources; the response carries counts only. */
  uploadTickets: (id: string, source: string, file: File) => {
    const form = new FormData()
    form.append('source', source)
    form.append('file', file)
    return api.post<Schema<'TicketsArrived'>>(`/parallel-run/${encodeURIComponent(id)}/tickets`, form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0,
    })
  },
}

export const productionReportApi = {
  status: () => api.get<Schema<'ProductionReportStatus'>>('/production-report/status'),
  get: (record?: string) =>
    api.get<Schema<'ProductionReport'>>('/production-report', { params: record ? { record } : {} }),
  run: () => api.post<Schema<'ProductionReport'>>('/production-report'),
}

export const proofReportApi = {
  status: () => api.get<Schema<'ProductionReportStatus'>>('/proof-report/status'),
  get: (record?: string) =>
    api.get<Schema<'ProofReport'>>('/proof-report', { params: record ? { record } : {} }),
  run: () => api.post<Schema<'ProofReport'>>('/proof-report'),
}

// Use case check (#6050): the start returns at once; the status line says when it is written.
export const useCaseCheckApi = {
  status: () => api.get<Schema<'UseCaseCheckStatus'>>('/use-case-check/status'),
  get: (record?: string) =>
    api.get<Schema<'UseCaseCheck'>>('/use-case-check', { params: record ? { record } : {} }),
  start: () => api.post<Schema<'UseCaseCheckStarted'>>('/use-case-check'),
}

export const day1Api = {
  status: () => api.get<Schema<'Day1Status'>>('/day1-report/status'),
  get: (record?: string) =>
    api.get<Schema<'Day1Report'>>('/day1-report', { params: record ? { record } : {} }),
  run: () => api.post<Schema<'Day1Report'>>('/day1-report'),
  modules: () => api.get<Schema<'Day1Module'>[]>('/day1-report/modules'),
  setModule: (id: string, enabled: boolean) =>
    api.put<Schema<'Day1Module'>>(`/day1-report/modules/${encodeURIComponent(id)}`, { enabled }),
  // Whole days between automatic re-runs; 0 is off (#5045).
  recurring: () => api.get<Schema<'Day1Recurring'>>('/day1-report/recurring'),
  setRecurring: (days: number) => api.put<Schema<'Day1Recurring'>>('/day1-report/recurring', { days }),
  // Jurisdictions and data or organisation kinds (#5010). The catalogue in the
  // response is the only copy of the closure rules the form uses.
  selection: () => api.get<SelectionView>('/day1-report/selection'),
  setSelection: (data: SelectionDraft) =>
    api.put<SelectionView>('/day1-report/selection', data),
  // Findings per application identity condition, all off by default (#6580).
  identityFindings: () => api.get<Schema<'IdentityFindings'>>('/day1-report/selection/identity-findings'),
  setIdentityFindings: (data: Schema<'IdentityFindingsWrite'>) =>
    api.put<Schema<'IdentityFindings'>>('/day1-report/selection/identity-findings', data),
}

export const cappedRecheckApi = {
  latest: () => api.get<Schema<'Projection'>>('/day1-report/capped-recheck'),
  start: () => api.post<Schema<'Projection'>>('/day1-report/capped-recheck'),
}

// KEV hunts per day: the hunt panel's facts, and the setting (#6002).
export const kevHuntsApi = {
  panel: () => api.get<Schema<'KevHuntsPanel'>>('/kev-hunts/panel'),
  setPerDay: (perDay: number) => api.put<Schema<'KevHuntsPerDay'>>('/kev-hunts/per-day', { per_day: perDay }),
}

// What a CVE is, read live from each tool bound to vulnerability_record (#7371). Nothing is stored.
export const vulnerabilitiesApi = {
  get: (cve: string) => api.get<Schema<'VulnerabilityRecord'>>(`/v1/vulnerabilities/${encodeURIComponent(cve)}`),
}

export interface PlatformDatabaseProxyConfig {
  proxy_type: string
  proxy_host: string
  proxy_port: number
  proxy_username: string
  ssh_private_key_path: string
  ssh_host_key: string
  verify_proxy_tls: boolean
  // Booleans only — secret values are never returned by the API.
  has_proxy_password: boolean
  has_ssh_key_passphrase: boolean
}

// the backend calls the connector BFF server-to-server, so the mint secret
// never reaches the browser
export const extensionsApi = {
  getSessionToken: (integrationId: string) =>
    api.get<{ token: string | null; expires_in: number | null; user: string }>(
      `/integrations/${integrationId}/session-token`,
    ),
}

export const customIntegrationsApi = {
  generate: (data: Schema<'CustomIntegrationRequest'>) =>
    api.post('/custom-integrations/generate', data, { timeout: LLM_TIMEOUT }),
  save: (data: Schema<'SaveIntegrationRequest'>) =>
    api.post('/custom-integrations/save', data),
  validate: (integrationId: string) =>
    api.post(`/custom-integrations/${integrationId}/validate`),
}

export interface LLMProvider {
  provider_id: string
  provider_type: 'anthropic' | 'openai' | 'ollama' | 'vertex' | 'openrouter'
  name: string
  base_url: string | null
  has_api_key: boolean
  default_model: string
  is_active: boolean
  is_default: boolean
  config: Record<string, any>
  last_test_at: string | null
  last_test_success: boolean | null
  last_error: string | null
  created_at: string | null
  updated_at: string | null
  /** where its calls go, as the server classifies it (shared/residency.ts labels it) */
  residency: Schema<'ProviderResidency'>
  /** the type's Provider Statements, by name (core/llm/statements.py) */
  statements: Record<string, StatementView>
}

export type StatementView = Schema<'StatementView'>

export const llmProviderApi = {
  list: () => api.get<LLMProvider[]>('/llm/providers/'),
  /** Records statements onto every active row of the provider's type. */
  state: (providerId: string, statements: Record<string, string>) =>
    api.put<LLMProvider>(`/llm/providers/${encodeURIComponent(providerId)}`, { statements }),
}

export interface AIModelInfo {
  model_id: string
  provider_id: string
  provider_type: 'anthropic' | 'openai' | 'ollama' | string
  display_name: string
  context_window: number
  input_cost_per_1k: number
  output_cost_per_1k: number
  supports_tools: boolean
  supports_thinking: boolean
  supports_vision: boolean
}

export interface ComponentAssignment {
  component: string
  provider_id: string
  model_id: string
  settings: Record<string, any>
  updated_by: string | null
  updated_at: string | null
}

export interface AIConfigResponse {
  components: string[]
  assignments: Record<string, ComponentAssignment>
}

export type InvestigationReplayResponse = Schema<'InvestigationReplayResponse'>
export type WorkflowReplayTally = Schema<'WorkflowReplayTally'>
export type ModelRecord = Schema<'ModelRecord'>
export type ModelRecordFunction = Schema<'FunctionRecord'>
export type ModelRecordRow = Schema<'ModelRow'>
export type ModelRecordRate = Schema<'Rate'>
export type RouteProfiles = Schema<'RouteProfilesView'>
export type ModelComparisonResponse = Schema<'ModelComparisonResponse'>
export type ComparisonCandidate = Schema<'ComparisonCandidate'>
export type SideBySide = Schema<'SideBySideResponse'>
export type SharedFigures = Schema<'SharedFigures'>
export type SharedPart = Schema<'SharedPart'>
export type StatedDifference = Schema<'StatedDifference'>
export type ComparisonSchedule = Schema<'ComparisonSchedule'>

// Install-wide: identities hidden in what Vigil sends to Slack, Teams, PagerDuty and Jira (#7122).
export const hiddenIdentitiesApi = {
  getSharedChannels: () => api.get<Schema<'SharedChannels'>>('/hidden-identities/shared-channels'),
  setSharedChannels: (enabled: boolean) => api.put<Schema<'SharedChannels'>>('/hidden-identities/shared-channels', { enabled }),
}

export const aiConfigApi = {
  getConfig: () => api.get<AIConfigResponse>('/ai/config'),
  setComponent: (
    component: string,
    payload: { provider_id: string; model_id: string; settings?: Record<string, any> },
  ) => api.put<ComponentAssignment>(`/ai/config/${component}`, payload),
  clearComponent: (component: string) =>
    api.delete<{ component: string; cleared: boolean }>(`/ai/config/${component}`),
  listModels: () => api.get<{ models: AIModelInfo[] }>('/ai/models'),
  // Model comparison (#6058): every candidate result is kept, newest first.
  listComparisonResults: (params: { model_id?: string; status?: string; limit?: number } = {}) =>
    api.get<Schema<'ModelComparisonResults'>>('/ai/model-comparisons', { params }),
  getComparison: (comparisonId: string) =>
    api.get<ModelComparisonResponse>(`/ai/model-comparisons/${encodeURIComponent(comparisonId)}`),
  startComparison: (candidates: ComparisonCandidate[]) =>
    api.post<ModelComparisonResponse>('/ai/model-comparisons', { component: 'investigation', candidates }),
  stopComparison: (comparisonId: string) =>
    api.post<ModelComparisonResponse>(`/ai/model-comparisons/${encodeURIComponent(comparisonId)}/stop`),
  // Kept results side by side on the cases both replayed (#6059); computed on read.
  compareResults: (ids: number[]) =>
    api.get<SideBySide>('/ai/model-comparisons/side-by-side', { params: { ids }, paramsSerializer: { indexes: null } }),
  // Scheduled comparisons' daily UTC window, "" for none, and the last window's outcome (#6078).
  getComparisonSchedule: () => api.get<ComparisonSchedule>('/ai/model-comparisons/schedule'),
  setComparisonSchedule: (window: string) => api.put<ComparisonSchedule>('/ai/model-comparisons/schedule', { window }),
  // Install-wide: payment cards, IBANs and US SSNs out of model input (#7002).
  getPersonalDataMasking: () => api.get<Schema<'PersonalDataMasking'>>('/ai/personal-data-masking'),
  setPersonalDataMasking: (enabled: boolean) => api.put<Schema<'PersonalDataMasking'>>('/ai/personal-data-masking', { enabled }),
  // Each model's evidence for investigation and triage (#6060).
  getModelRecord: () => api.get<ModelRecord>('/ai/model-record'),
  // Each served route's request shapes, the site layer over the shipped one, and what the
  // agent learned (#6334).
  getRouteProfiles: (all = false) => api.get<RouteProfiles>('/ai/route-profiles', { params: all ? { all: true } : {} }),
  validateRouteProfiles: (text: string) => api.post<Schema<'SiteValidation'>>('/ai/route-profiles/validate', { text }),
  replaceRouteProfiles: (text: string) => api.put('/ai/route-profiles', { text }),
  setRouteProfile: (entry: { provider: string; model: string; kind: string; value: string | boolean }) =>
    api.put('/ai/route-profiles/entries', entry),
  discardRouteProfile: (provider: string, model: string, kind?: string) =>
    api.delete('/ai/route-profiles/entries', { params: { provider, model, kind } }),
  promoteLearned: (wire_model: string, kind: string) =>
    api.post('/ai/route-profiles/learned/promote', { wire_model, kind }),
  clearLearned: (wire_model: string, kind: string) =>
    api.delete('/ai/route-profiles/learned', { params: { wire_model, kind } }),
}

export interface IngestionJob {
  job_id: string
  filename: string
  format: string
  data_type: string
  status: 'running' | 'succeeded' | 'failed'
  determinate: boolean // false for CSV/JSONL — row count unknown until read ends
  processed: number
  total: number
  created_at: string
  finished_at: string | null
  message: string
  error: string | null
  stats: Record<string, number>
}

export const ingestionApi = {
  listS3Files: (prefix?: string) =>
    api.get('/ingest/s3-files', { params: { prefix: prefix ?? '' } }),
  ingestS3File: (key: string) =>
    api.post('/ingest/s3-file', { key }),
  // returns once the body is spooled; the ingest runs as a background job
  uploadFile: (file: File, dataType: string = 'finding', sourceSystem?: string) => {
    const formData = new FormData()
    formData.append('file', file)
    formData.append('data_type', dataType)
    if (sourceSystem) formData.append('source_system', sourceSystem)
    return api.post<IngestionJob>('/ingest/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0,
    })
  },
  // closed, classified records from a configured Defender or Sentinel, read into memory
  importConnectedHistory: (source: ConnectedHistorySource, days: number) =>
    api.post<IngestionJob>('/ingest/history/connected', { source, days }),
  listJobs: () => api.get<IngestionJob[]>('/ingest/jobs'),
  getJob: (jobId: string) => api.get<IngestionJob>(`/ingest/jobs/${jobId}`),
  // a fixed set of example alerts, stored as findings the daemon triages
  sampleAlerts: () => api.get<SampleAlertsStatus>('/ingest/sample-alerts'),
  loadSampleAlerts: (kind: SampleKind = 'office') =>
    api.post<SampleAlertsLoaded>('/ingest/sample-alerts', undefined, { params: { kind } }),
  clearSampleAlerts: () => api.delete<SampleAlertsCleared>('/ingest/sample-alerts'),
}

export type ConnectedHistorySource = Schema<'ConnectedHistoryRequest'>['source']
export type SampleAlertsStatus = Schema<'SampleAlertsStatus'>
export type SampleAlertsLoaded = Schema<'SampleAlertsLoaded'>
export type SampleKind = NonNullable<SampleAlertsStatus['example_site']>
export type SampleAlertsCleared = Schema<'SampleAlertsCleared'>

export interface BudgetSettings {
  default_vk: string
}

interface BifrostBudgetTier {
  id: string
  max_limit: number
  current_usage: number
  reset_duration: string
  calendar_aligned: boolean
  last_reset: string
}

export interface BifrostRateLimit {
  id: string
  token_max_limit: number
  token_current_usage: number
  token_reset_duration: string
  request_max_limit: number | null
  request_current_usage: number
  request_reset_duration: string | null
}

export interface BudgetQuotaResponse {
  configured: boolean
  available?: boolean
  message?: string
  quota?: {
    virtual_key_name: string
    is_active: boolean
    budgets: BifrostBudgetTier[]
    rate_limit?: BifrostRateLimit
  }
}

export const budgetsApi = {
  get: () => api.get<BudgetSettings>('/analytics/budget'),
  set: (payload: BudgetSettings) =>
    api.put<BudgetSettings>('/analytics/budget', payload),
  getQuota: () => api.get<BudgetQuotaResponse>('/analytics/budget/quota'),
}

/** One tally in `agent_agreement` (core/reporting/analytics_service.py): overall, or one workflow. Rates are fractions from 0 to 1. */
export interface AgreementTally {
  agreed: number
  disagreed: number
  agreement_rate: number | null
  /** 95% Wilson range on agreement; null with no scored closes. Not the false-close range below. */
  agreement_wilson_low: number | null
  agreement_wilson_high: number | null
  abstained: number
  closed_without_determination: number
  /** A Vigil run's close; the next four are the other non-person closes, counted apart and never scored. */
  closed_by_agent_alone: number
  closed_by_chat: number
  closed_by_api_token: number
  closed_by_mcp: number
  closed_by_unrecorded: number
  agreed_unchecked: number
  /** Agreed where Vigil does not know whether the person opened the evidence; out of the rate. */
  agreed_unknown: number
  /** Drawn into the sample in the window, open cases included. */
  draws: number
  answered: number
  /** Draws no person has answered yet. */
  not_checked_yet: number
  false_closes: number
  false_close_rate: number | null
  wilson_low: number | null
  wilson_high: number | null
  /** Agreed and disagreed by the run's stored step, then stored band; sums with no_step to agreed + disagreed. */
  by_step_score?: Record<string, Record<StepBand, BandAgreement>>
  /** Agreed and disagreed whose run named no step. */
  no_step?: { agreed: number; disagreed: number }
}

/** A stored step-score band: none is no factors in force; unknown, none and unscored are counted apart. */
export type StepBand = 'high' | 'medium' | 'low' | 'unknown' | 'none' | 'unscored'

/** One band's judged closes, with the server's rate and 95% Wilson range (null with none judged). */
export interface BandAgreement {
  agreed: number
  disagreed: number
  rate: number | null
  wilson_low: number | null
  wilson_high: number | null
}

/** One model's tally within a workflow: the model its investigate runs' spend recorded. */
export interface ModelAgreement extends AgreementTally {
  model: string
}

/** One workflow's tally. `overall` is the same shape without a workflow id. */
export interface WorkflowAgreement extends AgreementTally {
  workflow_id: string
  /** The same tally split by the model that ran each investigation. */
  by_model: ModelAgreement[]
  /** Closes and draws whose run used more than one model, or recorded none. */
  unattributed: number
}

/** How one kind of held dismissal's cases stand now. */
export interface AfterHold {
  open: number
  not_real: number
  real: number
  no_determination: number
  /** A Vigil run's close. */
  by_agent: number
  /** Chat, an API token, an outside MCP client, or an agent-channel close that names no run. */
  by_other: number
}

/** One workflow's scored runs of one step in the window, from workflow_runs.step_score (#5276). */
export interface StepScoreTally {
  bands: Record<StepBand, number>
  held_by_bar: number
  /** Held by the workflow's priority cap (#5770). */
  held_by_cap: number
  passed_bar: number
  held_by_autonomy: number
  after_hold: { bar: AfterHold; cap: AfterHold; autonomy: AfterHold }
}

export interface AgentAgreement {
  overall?: AgreementTally
  by_workflow: WorkflowAgreement[]
  /** By workflow, then by stored step: dismissal (also every row without one), blocked_attempt, or any other. */
  step_scores: Record<string, Record<string, StepScoreTally>>
  /** By workflow: its containments a hold on unnamed targets would have held (not named, unknown) of those checked (#7711). */
  target_holds: Record<string, TargetHoldTally>
}

export interface TargetHoldTally {
  held: number
  of: number
}

export type AnalyticsRange = '24h' | '7d' | '30d' | 'all'

/** GET /analytics (findings.read), typed here because the route returns an
 *  untyped dict. Probes and other sources that observe Vigil itself are left
 *  out of every block; sources and severities are case and space folded.
 *  Without cases.read every case aggregate is null and `missing` names it. */
export interface AnalyticsPayload {
  metrics: {
    totalFindings: number
    /** percent against the window before */
    findingsChange: number
    totalCases: number | null
    avgResponseTime: number | null
    falsePositiveRate: number | null
    casesChange: number | null
    responseTimeChange: number | null
    falsePositiveChange: number | null
    restrictedNotCounted: number | null
  }
  /** naive UTC; a bucket runs from `timestamp` to `end` (the next one's start).
   *  `alerts` counts the high and critical findings in the bucket */
  timeSeriesData: { timestamp: string; end: string; findings: number; cases: number | null; alerts: number }[]
  severityDistribution: { name: string; value: number; color: string }[]
  /** the ten busiest sources */
  topSources: { name: string; count: number }[]
  /** every source that sent findings in the window, uncapped */
  distinctSources: number
  /** up to 15 of each type, riskiest first; `count` is findings naming it */
  affectedEntities: {
    entity: string
    type: 'host' | 'ip' | 'user'
    count: number
    critical: number
    high: number
    medium: number
    low: number
    riskScore: number
  }[]
  /** 7 × 24 cells; dayNum 0 is Monday, hours UTC */
  attackHeatmap: { day: string; dayNum: number; hour: number; count: number; critical: number; high: number }[]
  mitreTechniques: { techniqueId: string; techniqueName: string; tactic: string; count: number }[]
  /** the permissions whose blocks were left out (null) */
  missing?: string[]
}

export const analyticsApi = {
  /** GET /analytics/close-counts: agent closes held, and closes over open work, in the last 30 days (#7153). */
  getCloseCounts: () => api.get<Schema<'CloseCountsResponse'>>('/analytics/close-counts'),
  getAnalytics: (timeRange: AnalyticsRange, signal?: AbortSignal) =>
    api.get<AnalyticsPayload>('/analytics', { params: { time_range: timeRange }, signal }),
  /** GET /analytics/agreement; the route returns an untyped dict, so the block is typed here. */
  getAgreement: (timeRange: '24h' | '7d' | '30d' | 'all' = '30d') =>
    api
      .get<Partial<AgentAgreement>>('/analytics/agreement', { params: { time_range: timeRange } })
      .then((res): AgentAgreement => ({
        overall: res.data.overall,
        by_workflow: res.data.by_workflow ?? [],
        step_scores: res.data.step_scores ?? {},
        target_holds: res.data.target_holds ?? {},
      })),
}

export const storageApi = {
  getStatus: () => api.get('/storage/status'),
  getHealth: () => api.get('/storage/health'),
  reconnect: () => api.post('/storage/reconnect'),
}

export const attackApi = {
  getTechniqueRollup: (
    min_confidence: number = 0.0,
    time_range: string = 'all',
    run_id?: string,
  ) =>
    api.get('/attack/techniques/rollup', {
      params: {
        min_confidence,
        time_range,
        ...(run_id ? { run_id } : {}),
      },
    }),
  
  getFindingsByTechnique: (technique_id: string, min_confidence: number, time_range: string) =>
    api.get(`/attack/techniques/${technique_id}/findings`, { params: { min_confidence, time_range } }),
}

export const timelineApi = {
  
  
  getTimelineRange: (params: {
    start?: string
    end?: string
    severity?: string
    data_source?: string
    limit?: number
  }) => api.get('/timeline/range', { params }),

  /** The events `getTimelineRange` returns for the same range and limit, as one CSV built on the server. */
  exportCsv: (params: { start?: string; end?: string; limit?: number }) =>
    api.get<Schema<'TimelineExportResponse'>>('/timeline/export', { params }),
  
}

/** A live rule only Vigil runs: Stop halts its detection. */
export interface OverlayOnlyRule {
  id: number
  name: string
  language: string
  /** Its format has a deploy target Vigil deploys to, so it can open a deploy pull request. */
  deploy_target: boolean
  /** Why its format's deploy target is refused (not a GitHub repo); null when it isn't. */
  target_refused: string | null
  /** What its deploy pull request came to on its current version; null before one.
   *  On a failure, error is the raw line and reason says what a person can do.
   *  supersede_error: closing an older version's PR failed (retried next sweep); the PR still stands. */
  deploy: {
    version: number
    at: string
    pr_url?: string
    in_repo?: string
    error?: string
    reason?: string
    supersede_error?: string
  } | null
}

/** One open rule-health flag: a check on a live rule that went pass -> fail (unknown results skipped). A rule or drift item in the bell. */
export interface HealthEntry {
  key: string
  cause: 'rule' | 'drift'
  change_id: number
  /** [change_id]: what marking it read sends. */
  change_ids: number[]
  rule_id: number
  name: string
  tool: string
  siem: string | null
  status: string
  /** A check key; or Vigil's own move, its change_id negative: 'revert' (live -> shadow) or 'off' (turned off from live or shadow). */
  check: string
  reason: string | null
  /** A Sees flag whose data source was not recorded (from before sources were kept). */
  note?: string
  since: string
  read: boolean
}

/** One flag folded under a source or field item. */
export interface HealthMember {
  change_id: number
  rule_id: number
  name: string
  tool: string
  check: string
  reason: string | null
  since: string
}

/** One SIEM data source with no events ('source'), or one required field missing from it ('field'): every Sees flag it causes, and (a source) the Runs and Silent flags of the rules it blinds. */
export interface HealthGroup {
  key: string
  cause: 'source' | 'field'
  siem: string
  data_source: string
  field?: string
  /** What Sees knows, from the newest Sees flag ('no events in 7d'). */
  reason: string | null
  /** Active rules it blinds. */
  rules: number
  /** Its oldest open flag. */
  since: string
  change_ids: number[]
  rule_ids: number[]
  flags: HealthMember[]
  /** The site's owners whose data_source: selector names it, each resolved to a team or unassigned with why. */
  owners: HealthOwner[]
  /** With no owner: the selector line to add under the site's owners. */
  declare?: string
  read: boolean
}

export interface HealthOwner {
  team: string
  team_id?: string
  resolved?: string
  unassigned?: string
  file?: string
  line?: number
}

export type HealthItem = HealthEntry | HealthGroup

/** Each rollout metric carries where its numbers come from and what they can't say. */
interface MetricNotes { source: string; unknown: string[] }

/** One SIEM's active copies of the rules declaring a technique. */
export interface CoverageSiem {
  copies: number
  proven: number
  /** Copies whose latest version caught a real attack step. */
  caught: number
  failing: number
  state: 'proven' | 'unproven'
}

export type CoverageState = 'proven' | 'unproven' | 'no_rule'
export type CoverageSiemName = 'elastic' | 'splunk' | 'wazuh' | 'azure_sentinel' | 'microsoft_defender' | 'falco' | 'tetragon' | 'seclang'

/** One ATT&CK technique on the coverage heat map. */
export interface CoverageCell {
  technique: string
  name: string
  tactic: string
  state: CoverageState
  rules: number
  disabled: number
  /** Active rules declaring it that the import check holds from coverage. */
  held: number
  /** Rules declaring it whose overlay copies are switched off, so no coverage. */
  off: number
  seen: number
  replayed: number
  /** Active rules whose latest version caught a real attack step, counted once across copies. */
  caught: number
  /** Every caught rule's pass is older than caught_max_days: still caught, not a state. */
  caught_stale: boolean
  /** The newest caught pass, or null. */
  caught_at: string | null
  /** The lowest fresh variation result a caught rule holds with a miss (null when none); caught/total null under 2 decided. */
  caught_variations?: { caught: number | null; total: number | null; at: string } | null
  siems: Partial<Record<CoverageSiemName, CoverageSiem>>
}

/** prevented reads on the combined cell only (#6451): a tied block and a reported failure, never validated. */
export type LayerState = 'validated' | 'partial' | 'present' | 'no_detection' | 'not_checked' | 'prevented'
/** Caught, prevented and checked steps behind a prevented or partial combined cell, or a path's technique. */
export interface BlockCounts { caught: number; prevented: number; checked: number }
/** A block a cited alert recorded (#6451), tied to the step: the tool's word, what it blocked, where and when. */
export interface LayerBlock {
  source: string | null
  word: string | null
  kind: string | null
  program: string | null
  device: string | null
  at: string | null
  finding_id?: string
  /** Said while the source's reading is untried against a real tenant. */
  unverified?: string
  /** The alert's techniques, when it names several. */
  record_techniques?: string[]
  /** On a block read from Defender's event data, not an alert (#6452): the program was not matched to the test. */
  matched?: string
}
/** A block on the step's alerts that did not tie to it: its note, and why. */
export interface LayerBlockBeside extends LayerBlock { note: string; why: string }
/** A step's block lines, as the coverage read lists them. */
export interface LayerBlocks {
  blocked?: LayerBlock[]
  blocks_beside?: LayerBlockBeside[]
  target_alerts?: string[]
  /** The event-data blocks a WMI step's unknown line rests on (#6452), and what "blocked earlier in this hour" means. */
  blocks_earlier?: LayerBlock[]
  blocks_earlier_means?: string
  /** Every T1047 step of a compose run: whether its Defender blocks without an alert were read. */
  blocks_read?: BlocksRead
}
/** A WMI step's event-data read status, as defender_blocks writes it; every string is the server's. */
export interface BlocksRead {
  state: 'read' | 'not_yet_read' | 'not_read'
  why?: string
  /** When the pass read it, or failed to. */
  at?: string
  /** On a read: the sides whose answer reached the row cap. */
  in_part?: string[]
  /** On a not_read: the sides that were read. */
  read_on?: string[]
  /** A later pass's failure beside an earlier good read. */
  retry?: { why: string; at: string }
  unverified: string
}
export type LayerMark = 'tested_missed' | 'shadow' | 'not_observable' | 'tactic_level'

/** A compose emulation run in a cell's evidence; run_id is null when it ran on a Case the reader can't read. */
export interface LayerRun {
  run_id: string | null
  restricted?: boolean
  /** A run's; an engagement's carries engagement_id and ended_at instead (#5398). */
  finished_at?: string
  engagement_id?: string
  ended_at?: string
  hosts: string[]
  steps_caught: number
  steps_run: number
}

/** A SIEM rule declaring the technique, with its checks. */
export interface LayerRule {
  rule_id: number
  name: string
  runs: string | null
  sees: string | null
  caught: string | null
  caught_at: string | null
  /** A pass older than caught_max_days, judged when read (kept records too). */
  stale?: boolean
  shadow?: boolean
}

/** One layer's answer for one technique. */
export interface LayerCell {
  state: LayerState
  marks?: LayerMark[]
  /** On a combined cell resting on a prevented step. */
  counts?: BlockCounts
  reason?: string
  evidence?: {
    rules?: LayerRule[]
    blind_spot?: string[]
    labelled?: number
    loglm_flags?: number
    newest_run?: LayerRun
    older_runs?: LayerRun[]
  }
}

/** A row of the by-layer map: a SIEM, an alert source, LogLM, or every layer together (last). */
export interface CoverageLayer {
  layer: string
  kind: 'siem' | 'alerts' | 'loglm' | 'combined'
  reads: string
  rules?: number
  observable?: string
  state?: 'not_checked'
  reason?: string
  judged_real?: LayerJudged
}

/** A layer's findings in the window and their determinations, as the Accurate check reads them. */
export interface LayerJudged {
  result: 'counted' | 'unknown' | 'not_checked'
  reason: string
  findings?: number
  judged?: number
  real?: number
  not_real?: number
  person?: number
  agent?: number
  emulation?: number
}

/** A run's id, or null and restricted when it ran on a Case the reader can't read. */
export interface LayerRunId {
  run_id: string | null
  restricted?: boolean
}

/** The steps scored unknown in the newest run that tried a technique, each with its reason. */
export interface LayerUnknown extends Partial<LayerRunId> {
  engagement_id?: string
  steps: number
  /** combined: prevented checks the step on the combined cell; combined_only: still scored on its layers. */
  reasons?: ({ technique: string; host: string | null; reason: string; combined?: 'prevented'; means?: string; combined_only?: boolean } & LayerBlocks)[]
  in_progress?: boolean
}

export interface LayerTechnique {
  technique: string
  name: string
  tactic: string
  layers: Record<string, LayerCell>
  unknown?: LayerUnknown
  /** Real attempts (#7654), beside the cells and never in them; absent on a Day 1 record. */
  real_attempts?: RealAttempts
}

/** A real attempt's result, as the server decides it from the tool's block record and the case's conclusion. */
export type RealResult = 'blocked' | 'reached' | 'no_result'
/** One alert behind a technique's real attempts; ids null and restricted on a Case the reader can't read. */
export interface RealAttemptLine {
  finding_id: string | null
  case_id: string | null
  /** The deciding close's outcome word. */
  outcome: string
  result: RealResult
  at: string
  /** Its exact ATT&CK ids; shared when they span more than one technique. */
  techniques: string[]
  shared: boolean
  restricted?: boolean
  /** On a blocked line: the tool's own record of each block. */
  blocked?: Pick<LayerBlock, 'source' | 'word' | 'device' | 'program' | 'at'>[]
}
export type RealAttemptsNotChecked = { result: 'not_checked'; reason: string | null }
/** A technique row's real attempts: counts by result and the lines behind them, or not checked with why (never zeros). */
export type RealAttempts = (Record<RealResult, number> & { shared: number; alerts: RealAttemptLine[] }) | RealAttemptsNotChecked
/** The by-layer read's real-attempts section: its window, attempts no row in scope places, and the server's notes. */
export type RealAttemptsSection = { window_days: number; unplaced: Record<RealResult, number>; notes: string[] } | (RealAttemptsNotChecked & { window_days: number })

/** One run's emulator reports never scored (with why) and handles still unfinished. */
export interface LayerSetAside extends Partial<LayerRunId> {
  /** A run's; an engagement's carries engagement_id and ended_at instead. */
  finished_at?: string
  engagement_id?: string
  ended_at?: string
  in_progress?: boolean
  set_aside: { technique_id?: string; hostname?: string; tool?: string; reason: string }[]
  unfinished: string[]
}

/** One step on a run's path: a scored step carries the checked layers crediting it, an unknown one its reason. */
export interface LayerPathStep extends LayerBlocks {
  /** null on an engagement step with no technique: it counts toward depth, cited, never credited. */
  technique: string | null
  cited?: string[]
  credit?: string
  host: string | null
  started_at: string | null
  layers?: string[]
  unknown?: string
  prevented?: boolean
}

/** emulation.paths (#5395): a run's steps in order of start, how far they ran before a layer credited one, and how long that took. */
export interface LayerPath extends Partial<LayerRunId> {
  /** A run's path; an engagement's carries engagement_id, ended_at and campaign instead. */
  finished_at?: string
  engagement_id?: string
  ended_at?: string
  campaign?: string | null
  in_progress?: boolean
  steps: LayerPathStep[]
  scored: number
  seen: boolean
  /** Scored steps before the first credited one; null when unseen. */
  depth: number | null
  /** Index into steps of the first credited step. */
  first_step: number | null
  first_layers: string[]
  seconds_to_first: number | null
  first_finding_at?: string
  time_not_read?: string
  uncredited: { technique: string; host: string | null; started_at: string | null }[]
  /** Layers whose read failed: they credit nothing on the path. */
  not_checked?: Record<string, string>
}

export type LayerMoveKind = 'improved' | 'regressed' | 'newly_scored' | 'no_longer_scored' | 'changed'

/** A kept Day 1 record with a by-layer body. */
export interface LayerRecord {
  record_id: string
  recorded_at: string
}

/** compare_to: each cell of an older kept record against the live read (#5374). */
export interface LayerComparison {
  newer: { live: true } | LayerRecord
  older: LayerRecord
  /** changed is absent on a comparison read before #6451. */
  counts: Record<Exclude<LayerMoveKind, 'changed'> | 'unchanged' | 'not_compared', number> & { changed?: number }
  moves: { technique: string; name: string | null; layer: string; kind: LayerMoveKind; before: LayerState | null; after: LayerState | null }[]
}

/** history: each technique's state per layer in the newest kept records; states line up with records. */
export interface LayerHistory {
  depth: number
  records: LayerRecord[]
  techniques: { technique: string; name: string | null; states: Record<string, (LayerState | null)[]> }[]
}

export type CoverageScope = 'all' | 'emulated' | 'intel'

/** by_layer on GET /detection-rules/coverage (#5135): each technique's state per detection layer. With no
 * threat intelligence connected, an intel scope carries intel.connected false and a note, and no map. */
export interface CoverageByLayer {
  scope: CoverageScope | 'techniques'
  intel?: { connected: boolean; named_by?: Record<string, unknown> }
  note?: string
  window_days?: number
  layers?: CoverageLayer[]
  unlabelled?: string[]
  unresolved_findings?: number
  emulation?: { runs: number; error?: string; note?: string; blocks_not_read?: string; set_aside?: LayerSetAside[]; paths?: LayerPath[] }
  techniques?: LayerTechnique[]
  tactics?: string[]
  measures?: {
    techniques: number
    validated: Record<string, number>
    validated_by_one_layer: number
    present_never_validated: number
    not_observable: number
    /** Per layer, the techniques the combined row validates that it would not without that layer. */
    lift?: Record<string, number>
    validated_only_by?: Record<string, string[]>
    /** Per row, validated techniques marked tactic_level (#5370); absent on a record kept before it. */
    validated_on_tactic_labels?: Record<string, number>
    /** Equals lift.loglm. */
    loglm_lift?: number
    /** How many of loglm_lift's techniques rest on tactic labels alone. */
    loglm_lift_on_tactic_labels?: number
  }
  comparison?: LayerComparison | null
  history?: LayerHistory
  /** Only when a crown_jewel is asked for (#6437). */
  crown_jewel?: CrownJewelPaths
  /** Real attempts (#7654); absent on a Day 1 record. */
  real_attempts?: RealAttemptsSection
  source: string
}

/** One step's result on a crown jewel's path, with its evidence; a restricted run is counted, not named. */
export type PathResult = 'caught' | 'partly_caught' | 'prevented' | 'alert_seen_technique_not_matched' | 'seen_at_tactic_level' | 'missed' | 'not_checked'
export interface PathStep extends Omit<LayerBlocks, 'target_alerts'> {
  technique: string
  source: string | null
  target: string | null
  started_at: string | null
  run_id?: string | null
  restricted?: boolean
  engagement_id?: string
  finished_at?: string
  ended_at?: string
  in_progress?: boolean
  test: string
  exit?: number | null
  result: Exclude<PathResult, 'partly_caught'>
  layers?: string[]
  tactic_level_layers?: string[]
  reason?: string
  /** What prevented means, on a prevented step. */
  means?: string
  fix?: string[]
  alerts: { finding_id: string; data_source: string; seen_on: 'source' | 'target'; credit?: string }[]
}
export interface PathTechnique {
  technique: string
  state: PathResult
  /** On prevented and partly_caught. */
  counts?: BlockCounts
  unchecked: number
  reason?: string
  steps?: PathStep[]
  in_progress?: boolean
  tactic_level_layers?: string[]
  stale?: { caught_at: string; caught_max_days: number }
  newer_unchecked?: { steps: PathStep[]; reasons: string[] }
}
/** by_layer.crown_jewel: one declared crown jewel's administered_by paths, as _crown_jewel reads them. */
export interface CrownJewelPaths {
  name: string
  relation: string
  techniques: string[]
  source: string
  found?: boolean
  /** The declared names, when the one asked for is not declared. */
  declared?: string[]
  selectors?: string[]
  revision?: string | null
  /** 'not declared' when the jewel lists no administered_by. */
  administrators?: string
  note?: string
  could_not_read?: string[]
  summary?: string
  paths?: { entry: string; kind: string; declared: boolean; sources: string[]; targets: string[]; techniques: PathTechnique[] }[]
  test_next?: { entry: string; technique: string; state: PathResult; reason?: string; source: string; target: string; needs_person?: string }[]
  cannot_test?: { entry: string; technique: string; reason: string; must_change: string | string[] }[]
  /** On a found crown jewel (#6525): its weak points in a fixed order, read live. */
  weak_points?: WeakPoints
  /** Why weak_points is absent on a found crown jewel. */
  weak_points_not_read?: string
}

export type CrownJewelTestNext = NonNullable<CrownJewelPaths['test_next']>[number]
export type WeakRoute = 'crown_jewel' | 'administrator' | 'dependency' | 'zone'
/** One source's share of a Day 1 traffic line (#6536): kept apart, never summed. */
export interface WeakLinkSource {
  source: string
  days: number
  change?: string
  first_day?: string
  first_kept?: string
  first_seen?: string
  last_seen?: string
}
/** One next step, offered and never started: a hunt on the entry or zone, the view's own test_next item,
 *  (standing undeclared admin access) declaring it at the crown jewel's file and line beside a hunt,
 *  or (failing cloud control) the open case of its Security Hub alert; case_id null when the reader can't read it. */
export interface WeakNext {
  hunt?: { hypothesis: string; subjects: string[]; zone?: string }
  case?: { case_id: string | null; title?: string; restricted?: boolean }
  test?: CrownJewelTestNext
  declare?: { file?: string | null; line?: number | null; what: string }
}
/** One weak point; fields beyond kind, route and entry depend on the kind. */
export interface WeakPoint {
  kind: 'combined' | 'new_undeclared_admin' | 'sensor' | 'flaw' | 'proven_weakness' | 'failing_cloud_control' | 'tested_not_caught' | 'standing_undeclared_admin' | 'second_hop_blind_spot' | 'not_tested' | string
  /** On a sensor item: a declared blind spot, not a sensor gone quiet. */
  blind_spot?: boolean
  route: WeakRoute
  entry: string
  /** Team names, or "no owner" / "owners not read". */
  owners: string[] | string
  evidence?: string
  source?: string
  /** The evidence date, and what it means: silent since, record date, last read, tested on. */
  at?: string | null
  at_means?: string
  record_at?: string
  unverified?: string
  next?: WeakNext | null
  host?: string
  ransomware?: boolean
  /** listed_by and ransomware_use only while a catalog beside CISA's is held. */
  entries?: { cve: string; ransomware: boolean; added: string; listed_by?: string; ransomware_use?: string }[]
  unverified_source?: string
  technique?: string
  /** A path kind's result; on a proven weakness, its stored state (never closed). */
  state?: PathResult | WeaknessState
  reason?: string
  must_change?: string | string[]
  hosts?: { from: string[]; to: string[] }
  /** Traffic kinds: the line to the crown jewel from entry (the from end), as the Day 1 record keeps it. */
  to?: string
  service?: string
  sources?: WeakLinkSource[]
  change?: string
  /** The site module's own words for change. */
  change_words?: string
  may_overlap?: boolean
  why?: string
  first_day?: string
  last_seen?: string
  /** Combined: the items it replaces, each named. */
  combines?: Partial<WeakPoint>[]
  cannot_tell?: string
  /** Second-hop blind spot: the declared blind spot, and the services its zone reached the crown jewel over. */
  spot?: string
  services?: string[]
  /** Failing cloud control (#6586): the selector read (any kind a bound controls part reads), the resource and the control, as the reporting tool answers. */
  selector?: string
  resource?: string
  control?: string
  title?: string
  severity?: string
  remediation_url?: string
  /** An open Finding from another source names the resource. */
  named_by_open_finding?: boolean
  /** No alert of it reached Vigil: there is no next step. */
  not_alerted?: string
  /** Proven weakness (#7384): the listed target, the latest history entry's date and source (a run or act id), and when first proven. */
  target?: string
  weakness_id?: string
  state_at?: string | null
  state_source?: string | null
  first_proven_at?: string | null
  tool?: string
  /** Proven weakness: its stored id, and while a retest is due and the ceiling holds the pass back, why (#7432). */
  id?: string
  retest_due?: string
}
export type WeaknessState = 'proven' | 'blocked' | 'fixed' | 'reopened' | 'unknown'
export interface WeakStrength {
  kind: 'tested_and_caught' | 'heard_from'
  route: WeakRoute
  entry: string
  at?: string | null
  technique?: string
  state?: PathResult
  hosts?: string[]
  stale?: string
  stale_since?: string
  owners?: string[] | string
  unverified?: string
  evidence?: string
  source?: string
  record_at?: string
}
export interface WeakPoints {
  order: { kind: string; label: string }[]
  items: WeakPoint[]
  /** Declared blind spots in second-hop zones (#6536), a count that opens into its items. */
  second_hop: { count: number; items: WeakPoint[] }
  not_tested: { count: number; items: WeakPoint[] }
  strengths: WeakStrength[]
  sources: { source: string; label?: string; read_at: string | null; state: string }[]
  not_checked: { kind: string; what?: string; route?: WeakRoute; entry?: string; since: string | null; reason: string }[]
  not_read: string
  none_found?: string
  source: string
}

/** An engagement (#5396): an attack Vigil did not start, its window, scope and attacker. */
export interface Engagement {
  engagement_id: string
  name: string
  start: string
  end: string
  scope: string[]
  attacker: string[]
  recorded_by: string
  ended_at: string | null
  ended_by: string | null
  created_at: string
  updated_at: string
  /** On GET /engagements only. */
  steps?: { kept: number; set_aside: number }
}

/** A declared crown jewel an engagement's scope touches; none is refused. */
export interface EngagementCrownJewel {
  selector: string
  name: string
  mission?: string
  zone?: string
  why?: string
  value: string
}

export interface EngagementDraft {
  name: string
  start: string
  end: string
  scope: string[]
  emulation_hosts: string[]
  attacker: string[]
}

/** POST /engagements/check: each field the server would refuse, with why; stores nothing. */
export interface EngagementCheck {
  ok: boolean
  errors: Partial<Record<'name' | 'start' | 'end' | 'scope' | 'attacker', string>>
  scope?: string[]
  crown_jewels?: EngagementCrownJewel[]
  attacker?: string[]
}

export type EngagementVerdict = 'rule' | 'loglm' | 'both' | 'missed' | 'unknown'

/** One stored step: a kept one carries its verdict and citations, a set-aside one its kind and reason. */
export interface EngagementStep {
  key: string
  id?: string
  technique_id?: string
  hostname?: string
  address?: string
  subject?: string
  campaign?: string
  parent?: string
  agent?: string
  action?: string
  started_at: string | null
  ended_at: string | null
  exit?: number | null
  verdict?: EngagementVerdict
  citations?: { finding_id?: string; data_source?: string; [k: string]: unknown }[]
  technique_coverage?: string
  set_aside?: string
  reason?: string
}

export interface EngagementImport {
  posted: number
  taken: number
  set_aside: number
  refused: number
  replaced: number
  duplicates_in_post: number
  refusals: { index: number; reason: string; id?: string }[]
  steps_stored: number
}

/** A path's figures in a comparison, set beside the other's and never diffed. */
export interface EngagementPathFigures {
  campaign: string | null
  steps: number
  scored: number
  seen: boolean
  depth: number | null
  first_layers: string[]
  seconds_to_first: number | null
}

/** GET /engagements/{id}: the result (#5398). */
export interface EngagementResult {
  engagement: Engagement
  steps: {
    kept: number
    by_verdict: Partial<Record<EngagementVerdict, number>>
    no_technique: number
    unknown_by_reason: Record<string, number>
    rescored: number
    offset: number
    limit: number
    page: EngagementStep[]
  }
  set_aside: { total: number; by_kind: Record<string, number>; steps: EngagementStep[] }
  raised: {
    read: number
    cut_off: boolean
    note?: string
    by_data_source: Record<string, number>
    newest: { finding_id: string; data_source: string; timestamp: string }[]
  }
  by_layer: CoverageByLayer
  paths: LayerPath[]
  comparison?: {
    compared_to: Pick<Engagement, 'engagement_id' | 'name' | 'start' | 'end'>
    scopes_equal: boolean
    scope: string
    counts?: LayerComparison['counts']
    moves?: LayerComparison['moves']
    paths: { this: EngagementPathFigures[]; compared_to: EngagementPathFigures[] }
  }
}

/** GET /detection-rules/coverage: ATT&CK coverage by technique and SIEM (#4103). */
export interface DetectionCoverage {
  techniques: CoverageCell[]
  tactics: string[]
  /** Every SIEM with a listed (active or disabled) rule, in order, whether or not its rules declare a technique. */
  siems: CoverageSiemName[]
  summary: Record<CoverageState, number>
  /** Techniques with any caught rule. */
  caught_techniques: number
  /** Techniques whose every caught rule's pass is stale. */
  caught_stale_techniques: number
  /** Days a Caught pass counts as fresh (the rollout limit in force). */
  caught_max_days: number
  /** Technique ids in the order to emulate next: no rule, unproven, proven with nothing caught, caught with every catch stale, caught with a fresh result that missed a variation, then the rest. */
  emulate_next: string[]
  rule_total: number
  mapped: number
  source: string
  /** Only when asked for with by_layer, a scope or techniques. */
  by_layer?: CoverageByLayer
}

/** GET /detection-rules/metrics: the rollout's success metrics from stored data. */
export interface DetectionMetrics {
  generated_at: string
  gap_to_shadow: MetricNotes & { gaps: number; closed: number; median_hours: number | null; within_target: number; target_hours: number }
  shadow_to_live: MetricNotes & { promoted: number; promoted_by_vigil: number; median_hours: number | null; in_shadow: number; exit_criteria: string }
  live_health: MetricNotes & { live_rules: number; passing: number; proven: number; not_seen: number; broken: number; share: number | null; target: number; blind_spots: number; rules_starved: number }
  first_week: MetricNotes & {
    started_at: string | null
    ends_at: string | null
    week_over: boolean
    silent: number
    no_data: number
    never_firing: number
    first_found_day: Partial<Record<'silent' | 'no_data' | 'never_firing', number>>
  }
  search_budget: MetricNotes & {
    integrations: Record<string, { searches_last_hour: number; max_searches_per_hour: number }>
    throttle_errors: number
  }
}

export interface HealthInbox {
  /** Unread items, newest first; source and field items always, rule and drift ones only when no summary stands for them. */
  entries: HealthItem[]
  /** The newest few read items, for the panel's Earlier row. */
  earlier: HealthItem[]
  earlier_total: number
  total: number
  unread: number
  /** Past five unread rule and drift items: their count by check, the rules they name, and their change ids (what its Mark all read sends). */
  summary: { count: number; by_check: Record<string, number>; rules: number; rule_ids: number[]; change_ids: number[]; since: string } | null
}

/** One notice addressed to the signed-in person. */
export interface Notice {
  id: number
  kind: string
  title: string
  message: string
  /** An in-app path ('/cases?x=1'), when the notice has one. */
  link: string | null
  priority: string
  read: boolean
  created_at: string
}

/** GET /notices: the person's notices and the live warnings computed on this request. */
export interface Notices {
  /** Unread, newest first. */
  notices: Notice[]
  /** The newest few read ones, for the panel's Earlier row. */
  earlier: Notice[]
  unread: number
  total: number
  conditions: { message: string; link?: string | null }[]
}

/** One stage row of an overlay rule: a move between stages, by Vigil or a person. */
export interface RuleStageRow {
  stage_id: number
  version: number
  /** null on the rule's first row. */
  from_stage: 'shadow' | 'live' | 'off' | null
  to_stage: 'shadow' | 'live' | 'off'
  /** 'system' for Vigil's own moves, else the person's username. */
  actor: string
  reason: string
  /** What the row did to a person's hold: true a Revert or switch off set it, false a release lifted it; null otherwise. */
  hold?: boolean | null
  at: string
}

export interface RuleStages {
  rule_id: number
  /** Newest first. */
  stages: RuleStageRow[]
  /** A person's Revert (in shadow) or switch off (off) holds it until a person releases it. */
  held: boolean
}

/** What a person's Revert or release wrote. `hold` is true while the rule is held in shadow. */
export interface RuleStageChange {
  success: boolean
  rule_id: number
  stage: 'shadow' | 'live' | 'off'
  hold: boolean
}

/** One stored check on a rule version, as the sync and sweeps wrote it. */
export interface RuleCheck {
  result?: 'pass' | 'fail' | 'unknown' | string
  reason?: string | null
  checked_at?: string
  [key: string]: unknown
}

/** checks['kept'] on an overlay copy's version: whether the events that proved it survive its exceptions. */
export interface KeptCheck extends RuleCheck {
  result?: 'pass' | 'fail' | 'none'
  kept?: number
  left?: number
  too_large?: number
  dropped_by?: number[]
  /** Splunk/Elastic only: false when this version was saved without its query replayed on the SIEM. */
  query_replayed?: boolean
  /** Sigma only: kept events the current form no longer matches. */
  form_missed?: number
}

/** One kept proof event, as GET /detection-rules/rules/{id}/kept-events returns it. */
export interface KeptEvent {
  siem: string
  event_id: string
  kept_at: string | null
  document: Record<string, unknown>
  /** Active exception ids that match it, oldest first: the first drops it. */
  dropped_by: number[]
  /** Sigma copies only: whether the current form still matches it. */
  form_matches?: boolean
}

/** Where a Tetragon policy or SecLang rule was enforced, for how long, and how often a person undid it (#7573, #7680). */
export interface RuleEnforcement {
  /** contain_workload (on workloads) or block_request (on hosts). */
  kind: 'contain_workload' | 'block_request'
  enforced: number
  released: number
  latest_release: { on: string; by: string; at: string | null; reason: string | null } | null
  /** Each carried-out act: the workload or host, and how long it lasted (seconds null while in force or untimed).
   *  gone_since: its carrier read it gone then and no one undid it (#7716); the span ends there. */
  enforcements: { on: string; carried_out_at: string | null; undone_at: string | null; gone_since: string | null; in_force: boolean; seconds: number | null }[]
  /** A contain_workload's tests after it was carried out (#7677): how many held and failed, and the newest. */
  held?: number
  failed?: number
  latest_test?: { workload: string | null; outcome: string; run_id: string | null; at: string | null } | null
}

/** GET /detection-rules/rules/{id}: one listed rule copy with its query and stored checks. */
export interface RuleDetail {
  rule_id: number
  title: string
  /** The copy's language: splunk, elastic, wazuh, kql, falco, tetragon, seclang or sigma. */
  source: string
  /** 'overlay' for Vigil's own rules. */
  tool: string
  /** Its file in the overlay or repo; a kql copy's folder (defender/, sentinel/) is its target. */
  file_path?: string | null
  version: number
  description: string
  query: string
  checks: Record<string, RuleCheck | undefined>
  stage: 'shadow' | 'live' | 'off' | null
  /** Oldest first, each with the proof the move was made on. */
  stages: { version: number; stage: 'shadow' | 'live' | 'off'; proof: Record<string, unknown>; actor: string; reason: string; at: string }[]
  /** The import check holds its latest version from coverage (checks.import says why). */
  held: boolean
  /** The latest version's parsed content (a Sigma rule's YAML as an object). */
  content: Record<string, unknown>
}

/** checks['import'] on a repo rule version: whether it counts as coverage yet. */
export interface ImportCheck {
  result: 'pending' | 'passed' | 'flagged' | 'failed' | 'approved' | 'unchecked'
  reason?: string
  /** Flagged for absent fields: the fields each SIEM lacks. */
  absent_fields?: Record<string, string[]>
  /** Approved: who, when, and the state it was approved from. */
  by?: string
  at?: string
  was?: { result?: string; reason?: string }
}

/** The gap a gaps-run proposal answers, as the run recorded it. */
export interface ProposalGap {
  kind: 'missed' | 'paper' | 'intel' | 'kev' | 'blind'
  technique: string
  count: number
  confirmed: number
  /** Missed runs by key: "hunt:<id>", "case:<id>". */
  runs: string[]
  /** Alerts on a paper-only technique, by finding id. */
  alerts: string[]
  /** The intrusion sets and reports that name an intel gap's technique; a KEV gap's catalogs. */
  sources: string[]
  /** A KEV gap: its CVE, and whether the technique is that CVE's exploitation technique. */
  cve?: string
  exploitation?: boolean
  /** What found each missed run's attack first: "loglm", or the run kind ("hunt", "case",
   * "emulation"). Absent on proposals made before it was kept. */
  found_by?: Record<string, string>
  /** How many of its Cases this reader can't read. */
  runs_withheld?: number
  /** Its alerts are hidden: the reader can't read findings. */
  alerts_withheld?: boolean
}

/** One detection proposal as GET /detection-engineering/proposals lists it. */
export interface ProposalRow {
  proposal_id: string
  title: string
  technique: string | null
  case_id: string | null
  state: string
  origin: { source?: string; rollout?: string; gap?: ProposalGap; [key: string]: unknown }
  created_by: string
  created_at: string
  updated_at: string
  /** The run the proposal was handed to, and the rule copies attached to it. */
  run_id: string | null
  rule_ids: number[]
  /** The copy its stages follow: a SIEM's or a runtime sensor's, else the Sigma form. */
  rule_id: number | null
  /** Its run's status: running, paused, completed, failed or cancelled. */
  run_status: string | null
  /** Its run still working as the backend counts it, which can outlast ``run_status``. */
  run_working: boolean
}

export interface ProposalEvent {
  id: number
  from_state: string | null
  to_state: string
  actor: string
  actor_kind: string
  reason: string
  at: string
  evidence: { step?: string; run_id?: string; rule_ids?: number[]; [key: string]: unknown }
  /** Whether the step judged the proposal's current text. */
  judges_current_text?: boolean
}

/** GET /detection-engineering/proposals/{id}: the proposal with its text, copies and events. */
export interface Proposal extends ProposalRow {
  sigma: string
  copies: Record<string, string>
  events: ProposalEvent[]
  /** The attached copies' stage rows, oldest first; kept after a copy is removed. */
  stages: { rule_id: number; version: number; stage: 'shadow' | 'live' | 'off'; actor: string; reason: string; at: string }[]
  /** Each "hunt:<id>" in its evidence, by hunt id; a hunt with no distil marker is absent. */
  hunts: Record<string, HuntRunLink>
}

/** A hunt's run, from its distil marker; withheld when it ran on a Case the reader can't read. */
export interface HuntRunLink {
  run_id: string | null
  withheld: boolean
}

/** A rule copy's proof on the version its stage follows, as the Rules list judges it. */
export interface CopyProof {
  /** How the version was shown to fire; null when it never was. */
  shown: string | null
  /** Its stored Caught result. */
  caught: { result?: string; reason?: string; caught_at?: string } | null
  /** A person's acceptance of a Falco or Tetragon copy unproven. */
  accepted: { by: string | null; reason: string | null; at: string } | null
  /** Why a copy in shadow is not proven, as the Rules list says it. */
  why_not: string | null
}

/** A proposal in brief, as a hunt, a rule or a case reads the ones it led to or answers. */
export interface LinkedProposal {
  proposal_id: string
  title: string
  technique: string | null
  state: string
  created_at: string
  run_id: string | null
  run_status: string | null
  run_working: boolean
  rule_id: number | null
  rule_ids: number[]
  /** Each attached copy and its current stage; a removed one has ``status: 'removed'``. */
  rules: { rule_id: number; name: string | null; language: string | null; status: string; version: number | null; stage: 'shadow' | 'live' | 'off' | null; proof: CopyProof | null }[]
  hunts: Record<string, HuntRunLink>
  /** What found each hunt's attack first, by hunt id: "loglm" or "hunt". */
  found_by?: Record<string, string>
}

/** Why a proven hypothesis got no proposal, in the order the backend checks them. */
export type NoProposalReason = 'outside_window' | 'no_technique' | 'unknown' | 'caught' | 'workflow_off' | 'held' | 'waiting' | 'below_floor'

/** What a hunt run led to for detection (GET /detection-engineering/hunts/{run_id}). */
export interface HuntDetections {
  run_id: string
  hunt_ids: string[]
  proposals: LinkedProposal[]
  /** Each proven hypothesis on a technique none of the proposals covers, and why. */
  without: {
    hunt_id: string
    hypothesis_id: string
    statement: string
    techniques: string[]
    trust: string
    concluded_at: string
    reason: NoProposalReason
    detail: string
  }[]
}

/** Detection proposals: rules Vigil or a person drafted, with every step on the record. */
export const detectionEngineeringApi = {
  /** Newest first. */
  proposals: () => api.get<{ proposals: ProposalRow[] }>('/detection-engineering/proposals'),

  proposal: (proposalId: string) => api.get<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}`),

  /** A proposal to prove an inventory Sigma rule, or its open one if it has one. */
  fromRule: (ruleId: number) => api.post<Proposal>('/detection-engineering/proposals/from-rule', { rule_id: ruleId }),

  /** Lints a draft's Sigma form; a pass moves it to linted. */
  lint: (proposalId: string) => api.post<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}/lint`),

  /** Attaches pasted copies by key; a refused one is a row on the convert step's evidence. */
  convert: (proposalId: string, pasted: Record<string, string>, acceptReason = '') =>
    api.post<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}/convert`, { pasted, accept_reason: acceptReason }),

  /** Saves a converted proposal's copies to the overlay and puts them into shadow. */
  shadow: (proposalId: string) => api.post<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}/shadow`),

  /** Accepts its Falco or Tetragon copy in shadow unproven by emulation; the reason is required
   * and stays on its record. The rollout sweep may then move it live; this moves nothing itself. */
  acceptUnproven: (proposalId: string, reason: string) =>
    api.post<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}/accept-unproven`, { reason }),

  /** Rejects a proposal; the reason is required and stays on its record. */
  reject: (proposalId: string, reason: string) =>
    api.post<Proposal>(`/detection-engineering/proposals/${encodeURIComponent(proposalId)}/reject`, { reason }),

  /** What a hunt run led to: its proposals and their rules, and why a proven hypothesis got none. */
  hunt: (runId: string) => api.get<HuntDetections>(`/detection-engineering/hunts/${encodeURIComponent(runId)}`),

  /** The gaps-run proposals a rule copy answers, oldest first, each with its hunts. */
  ruleProposals: (ruleId: number) => api.get<{ proposals: LinkedProposal[] }>(`/detection-engineering/rules/${ruleId}/proposals`),

  /** The proposals on a case, oldest first, rejected ones too, each copy with its stage and proof. */
  caseProposals: (caseId: string) => api.get<{ proposals: LinkedProposal[] }>(`/detection-engineering/cases/${encodeURIComponent(caseId)}/proposals`),
}

/** The signed-in person's notices and live conditions (the bell's second source). */
export const noticesApi = {
  list: () => api.get<Notices>('/notices'),

  /** Marks these of the person's own notices read, or all of them; returns the list. */
  markRead: (ids: number[] | 'all') =>
    api.post<Notices>('/notices/read', ids === 'all' ? { all: true } : { ids }),
}

/** Saved views on Cases and Triage: a list's query under a name, private or on one of the person's teams. */
export const savedViewsApi = {
  list: (screen: Schema<'SavedViewCreate'>['screen']) => api.get<Schema<'SavedViewList'>>('/saved-views', { params: { screen } }),
  create: (body: Schema<'SavedViewCreate'>) => api.post<Schema<'SavedViewOut'>>('/saved-views', body),
  /** Rename, or (the owner only) change the team; team_id null makes it private. */
  change: (id: string, body: Schema<'SavedViewChange'>) =>
    api.patch<Schema<'SavedViewOut'>>(`/saved-views/${encodeURIComponent(id)}`, body),
  remove: (id: string) => api.delete(`/saved-views/${encodeURIComponent(id)}`),
}

/** One rule file a repo read found: its rules' language and techniques, and why it can't be picked. */
export interface RuleLibraryFile {
  path: string
  name: string
  language: string | null
  techniques: string[]
  keys: string[]
  problem: string | null
  /** A proposal adopted this rule at an earlier version: that version */
  adopted_version?: number
}

export interface RuleLibraryChange {
  path: string
  name: string
  problem?: string | null
}

export interface RuleLibraryRead {
  repo: string
  url: string
  ref: string
  path: string
  commit: string
  format: string
  rule_files: number
  folders: { folder: string; rules: RuleLibraryFile[] }[]
  library: {
    id: string
    name: string | null
    commit: string | null
    changed: RuleLibraryChange[]
    gone: RuleLibraryChange[]
    new: RuleLibraryChange[]
  } | null
}

export const detectionRulesApi = {
  listSources: () => api.get('/detection-rules/sources'),

  /** Every listed rule copy's health and its reason, worst first; one health's when given. */
  rules: (params: { health?: string; tool?: string; q?: string; offset?: number; sort?: string; flag?: string; rules?: string; has_exceptions?: boolean; stage?: 'shadow' | 'live' | 'off'; evidence?: string; overlaps?: boolean; reads?: string } = {}) =>
    api.get('/detection-rules/rules', { params }),

  /** The findings a rule copy raised in the fires window, newest first, as the rules list counts them. */
  ruleFindings: (ruleId: number) => api.get(`/detection-rules/rules/${ruleId}/findings`),

  /** Per Tetragon or SecLang rule id: the workloads or hosts an act under it was carried out on, each one's duration, and a person's undos (#7573, #7680). */
  enforcements: () => api.get<{ rules: Record<string, RuleEnforcement> }>('/detection-rules/enforcements'),

  /** A rule's stage history, newest first. */
  ruleStages: (ruleId: number) => api.get<RuleStages>(`/detection-rules/rules/${ruleId}/stages`),

  /** Moves a live rule to shadow and holds it there until a person releases it. */
  revertRule: (ruleId: number, reason: string) =>
    api.post<RuleStageChange>(`/detection-rules/rules/${ruleId}/revert`, { reason }),

  /** One rule copy: its latest version's query, description and stored checks. */
  rule: (ruleId: number) => api.get<RuleDetail>(`/detection-rules/rules/${ruleId}`),

  /** Switches a shadow or live rule off and holds it there; a live one asks the person to confirm it's them. */
  switchOffRule: (ruleId: number, reason: string) =>
    api.post<RuleStageChange>(`/detection-rules/rules/${ruleId}/switch-off`, { reason }),

  /** Returns an off rule to shadow with no hold; 409 when its source was removed or it fails lint. */
  switchOnRule: (ruleId: number, reason: string) =>
    api.post<RuleStageChange>(`/detection-rules/rules/${ruleId}/switch-on`, { reason }),

  /** Makes a held repo rule's latest version count as coverage; 409 when lint fails or it is not held. */
  approveRule: (ruleId: number, reason: string) =>
    api.post<{ success: boolean; rule_id: number; version: number; import: ImportCheck }>(`/detection-rules/rules/${ruleId}/approve`, { reason }),

  /** Lifts a person's hold: the normal rollout applies again. A rule a person switched off goes back to shadow (Switch on). */
  releaseRule: (ruleId: number, reason: string) =>
    api.post<RuleStageChange>(`/detection-rules/rules/${ruleId}/release`, { reason }),

  /** The open rule-health flags, newest first, read or unread for the signed-in person. */
  /** With mine, only the source and field items the person's teams own. */
  healthInbox: (mine = false) => api.get<HealthInbox>('/detection-rules/health-inbox', { params: mine ? { mine: true } : {} }),

  /** The rollout's success metrics, each with its source and what it can't say. It
   * reads 30 days of check changes, so it gets longer than the default timeout. */
  metrics: () => api.get<DetectionMetrics>('/detection-rules/metrics'),

  /** ATT&CK coverage by technique and SIEM: the heat map. */
  coverage: () => api.get<DetectionCoverage>('/detection-rules/coverage'),
  /** The same, with by_layer for a scope or these technique ids; a bad id is a 422. With the kept
   * records' history, and compared with an older kept record when compareTo is given (404 / 400 on a bad one). */
  coverageByLayer: (scope: CoverageScope, techniques?: string[], compareTo?: string, crownJewel?: string) =>
    api.get<DetectionCoverage>('/detection-rules/coverage', {
      params: {
        by_layer: true, history: true, ...(techniques?.length ? { techniques } : { scope }),
        ...(compareTo ? { compare_to: compareTo } : {}),
        // A declared crown jewel's paths (#6437); needs platform.read, a 403 without it.
        ...(crownJewel ? { crown_jewel: crownJewel } : {}),
      },
      paramsSerializer: { indexes: null },
    }),

  /** The newest 500 engagements (#5396; the route's most), each with its kept and set-aside step counts. */
  engagements: () => api.get<{ engagements: Engagement[] }>('/detection-rules/engagements', { params: { limit: 500 } }),
  /** One engagement's result; compareTo, another engagement, adds comparison. */
  engagement: (id: string, params: { offset?: number; limit?: number; verdict?: EngagementVerdict; compare_to?: string } = {}) =>
    api.get<EngagementResult>(`/detection-rules/engagements/${encodeURIComponent(id)}`, { params, timeout: 120000 }),
  /** A draft read as recording would read it; stores nothing. */
  checkEngagement: (draft: EngagementDraft) => api.post<EngagementCheck>('/detection-rules/engagements/check', draft),
  recordEngagement: (draft: EngagementDraft) =>
    api.post<{ engagement: Engagement; crown_jewels: EngagementCrownJewel[] }>('/detection-rules/engagements', draft),
  changeEngagement: (id: string, draft: Partial<EngagementDraft>) =>
    api.patch<{ engagement: Engagement; changed: string[]; crown_jewels: EngagementCrownJewel[] }>(`/detection-rules/engagements/${encodeURIComponent(id)}`, draft),
  endEngagement: (id: string) => api.post<{ engagement: Engagement }>(`/detection-rules/engagements/${encodeURIComponent(id)}/end`),
  /** At most 2,000 steps per post (the server's MAX_STEPS_PER_POST). */
  importEngagementSteps: (id: string, steps: unknown[]) =>
    api.post<EngagementImport>(`/detection-rules/engagements/${encodeURIComponent(id)}/steps`, { steps }, { timeout: 300000 }),

  /** Marks these entries read for the signed-in person, or every open one; returns the inbox. */
  markHealthRead: (changeIds: number[] | 'all', mine = false) =>
    api.post<HealthInbox>(
      '/detection-rules/health-inbox/read',
      changeIds === 'all' ? { all: true } : { change_ids: changeIds },
      { params: mine ? { mine: true } : {} },
    ),

  /** An overlay copy's exceptions, active and removed, with per-day matches. */
  exceptions: (ruleId: number) => api.get(`/detection-rules/rules/${ruleId}/exceptions`),

  addException: (ruleId: number, data: { match: Record<string, string>; note: string }) =>
    api.post(`/detection-rules/rules/${ruleId}/exceptions`, data),

  removeException: (ruleId: number, exceptionId: number, reason: string) =>
    api.delete(`/detection-rules/rules/${ruleId}/exceptions/${exceptionId}`, { params: { reason } }),

  /** The events kept as an overlay copy's proof, each whole with the exceptions that match it (findings.read). */
  keptEvents: (ruleId: number) => api.get<{ rule_id: number; events: KeptEvent[] }>(`/detection-rules/rules/${ruleId}/kept-events`),
  
  
  addSource: (data: {
    name: string
    source_type: 'git' | 'local'
    format: 'sigma' | 'splunk' | 'elastic' | 'kql' | 'falco' | 'tetragon' | 'seclang' | 'auto'
    url?: string
    path?: string
    subdirectory?: string
    story_subdirectory?: string
    deploy_target?: boolean
    github_enterprise?: boolean
  }) => api.post('/detection-rules/sources', data),

  /** Mark (or clear) the git source Vigil's live rules of its format go to. */
  setDeployTarget: (sourceId: string, deployTarget: boolean, githubEnterprise?: boolean) =>
    api.post(`/detection-rules/sources/${sourceId}/deploy-target`, {
      deploy_target: deployTarget,
      ...(githubEnterprise === undefined ? {} : { github_enterprise: githubEnterprise }),
    }),
  
  /** Read a repo (new library) or a library (with its update diff) at the commit it is at now. A clone runs long. */
  readLibrary: (data: { repo: string; format: string } | { source_id: string }) =>
    api.post<RuleLibraryRead>('/detection-rules/libraries/read', data, { timeout: 0 }),

  /** Import picked rule files at the commit read: a new library from repo, or an update to source_id. */
  importLibrary: (data: { commit: string; picks: string[]; repo?: string; source_id?: string; name?: string; format?: string }) =>
    api.post('/detection-rules/libraries/import', data, { timeout: 0 }),

  /** Remove a rule library and its files (step-up gated). */
  removeLibrary: (sourceId: string) => api.delete(`/detection-rules/libraries/${sourceId}`),

  removeSource: (sourceId: string, deleteFiles: boolean = false) =>
    api.delete(`/detection-rules/sources/${sourceId}`, { params: { delete_files: deleteFiles } }),
  
  // A clone or pull runs for minutes (the server allows 300 s per repository).
  updateSource: (sourceId: string) =>
    api.post(`/detection-rules/sources/${sourceId}/update`, undefined, { timeout: 0 }),
  
  updateAll: () => api.post('/detection-rules/update-all', undefined, { timeout: 0 }),
  
  getStats: () => api.get('/detection-rules/stats'),

  /** Live overlay rules no SIEM rule runs: only Vigil detects with them. */
  getOverlayOnly: () =>
    api.get<{ rules: OverlayOnlyRule[] }>('/detection-rules/overlay-only'),

  /** Queue a deploy pull request for these live overlay-only rules (all when none given). */
  deployOverlayOnly: (ruleIds?: number[]) =>
    api.post<{
      /** Under Assist, the ones now waiting for a person's approval. */
      asked?: { rule_id: number; action_id: string }[]
      opened: { rule_id: number; pr_url?: string; in_repo?: string; supersede_error?: string }[]
      failed: { rule_id: number; error: string; reason: string }[]
      skipped: { rule_id: number; reason: string }[]
    }>('/detection-rules/overlay-only/deploy', { rule_ids: ruleIds ?? null }),
  
  
  reload: () => api.post('/detection-rules/reload'),

  /** The proof card zip (signed proof-card/v1 JSON, its .sig, a PDF, the public key):
   * these rule copies, or every SIEM and Vigil rule with coverage when none given. */
  proofCard: (ruleIds?: number[]) =>
    api.post<Blob>('/detection-rules/proof-card', { rule_ids: ruleIds ?? null }, { responseType: 'blob', timeout: 0 }),
}

export const localServicesApi = {
  getSplunkStatus: () => api.get('/services/splunk/status'),
  startSplunk: () => api.post('/services/splunk/start'),
  stopSplunk: () => api.post('/services/splunk/stop'),
  restartSplunk: () => api.post('/services/splunk/restart'),

  // service names are allowlisted server-side
  list: () => api.get('/services'),
  getStatus: (name: string) => api.get(`/services/${name}/status`),
  start: (name: string) => api.post(`/services/${name}/start`),
  stop: (name: string) => api.post(`/services/${name}/stop`),
  restart: (name: string) => api.post(`/services/${name}/restart`),

  setAutostart: (services: string[]) => api.put('/services/autostart', { services }),
}

interface WorkflowPhase {
  phase_id?: string
  order?: number
  agent_id: string
  name: string
  purpose?: string
  steps: string[]
  expected_output?: string
  approval_required?: boolean
}

/** What POST /workflows/generate returns: a definition that is not saved anywhere. */
export interface GeneratedDraft {
  name: string
  description: string
  use_case?: string
  trigger_examples?: string[]
  phases: WorkflowPhase[]
}

/** What a hunt lead was shown before one decision. Mirrors `Digest` in
 *  services/agent/plugins/hunt/types.ts; only what the console renders is typed. */
export interface ReplayDigest {
  iteration: number
  narrative: string
  hypotheses: { hypothesis_id: string; statement: string; status: string }[]
  recent_evidence: { evidence_id: string; source_system: string; summary: string; salience: string; why_notable: string; instruction_like: boolean }[]
  focus: { entity: string | null; hypothesis: string | null }
  omitted: { count: number; evidence_ids: string[] }
  open_questions: string[]
  budget_remaining: { iterations: number; cost_usd: number }
  directives: string[]
  notes: string[]
}
export interface ReplayedDecision {
  decision_id: string
  iteration: number
  action: string
  target: string | null
  cost_usd: number
  /** False when the digest was not rebuilt exactly; always false now nothing is rebuilt. */
  exact: boolean
  /** Null: the digest builder went with the controller, so the record is shown as journaled. */
  rebuilt: ReplayDigest | null
  recorded: ReplayDigest
  mismatch: string | null
}
/** One Entity Key a run holds (GET /workflows/runs/{id}/entities). Names are null for a hidden reader. */
export interface RunEntity {
  entity_key: string
  crown_jewel: boolean
  crown_jewel_name: string | null
  /** The declared subject naming it, from the applied site. */
  subject: string | null
  /** From a held, unexpired entity_facts row with no case or the run's own. */
  display_name: string | null
  display_role: string | null
  display_source: string | null
  /** Links in force, each with its source as a hold reason words it. */
  links: { entity_key: string; source: string; said_by: string }[]
}
export interface RunEntities {
  entities: RunEntity[]
  held_at: string
}
export interface ReplayReport {
  hunt_id: string
  decisions: ReplayedDecision[]
  reproduced: number
  inexact: number
  /** Read off the run's own recall event, not a live memory read. */
  recalled: string[]
}

interface HuntDocument {
  text: string
  pages: number
  condensed: boolean
}

export type LeadList = Required<Omit<Schema<'InsiderLeadsBody'>, 'decoy' | 'credential'>>
export type DecoyPlace = 'off_path' | 'path' | 'jewel'
export type DecoyReader = 'agent' | 'account' | 'host'
export type DecoyStep = 'watch' | 'slow' | 'mark' | 'stop'
/** The step a decoy read's reader gets proposed, by where the read landed and what read it (#6421). */
export type DecoySteps = Record<DecoyPlace, Record<DecoyReader, DecoyStep>>
/** The insider list at the top level; the decoy list, of the same shape plus its step map, under ``decoy`` (#5872);
 *  the credential list under ``credential`` (#6588). */
export type InsiderLeads = LeadList & { decoy: LeadList & { steps: DecoySteps }; credential: LeadList }
export type LeadOutcome = 'proven' | 'disproven' | 'inconclusive' | 'handed_off' | 'running' | 'none'
/** What one source or rule name yielded, read as the caller (#5874). Only ``counted`` and
 *  ``no_leads`` carry numbers; ``not_shown_to_you`` is never a zero. */
export type LeadCounts = {
  shown: 'counted' | 'no_leads'
  leads: { opened: number; joined: number }
  outcomes: Record<LeadOutcome, number>
  changed: number
  /** Containment steps filed on the leads' cases: proposed, carried out, undone by a person (#6421). */
  steps: { proposed: number; carried_out: number; undone: number }
  not_starts: { count: number; recent: { finding_id: string | null; reason: string; at: string | null }[] }
}
/** One declared decoy's share of a decoy entry's yield (#6354): reads tied to it. ``noisy`` lists
 *  subject keys with three or more leads, every one disproven. */
/** One reader key on a decoy's Cases (#7595): times Vigil observed in findings, not time the reader spent.
 *  Seconds; ``active`` (a Case still open) times are not final; ``cut_short`` times leave the medians. */
export type DecoyReaderTimes = {
  key: string
  first_read: string | null
  last_activity: string | null
  active: boolean
  cut_short: 'stopped' | 'closed' | null
  read_to_last_activity: number | null
  steps: { act: string; step: DecoyStep; status: string; carried_out_at: string | null; undone: boolean; to_last_activity: number | null }[]
}
/** A median over readers neither active nor cut short; null under three of them. */
export type DecoyMeasure = { counted: number; median: number | null }
export type DecoyBaitLink = {
  cases: [string, string]
  type: string
  reason: string | null
  by: string
  at: string | null
  removed: { at: string | null; by: string | null; reason: string | null } | null
}
/** What a planted bait linked across the Cases holding its reads (#7595). */
export type DecoyBait = { value: string } & (
  | { shown: 'not_shown_to_you' }
  | { shown: 'counted'; readers_linked: number; links: DecoyBaitLink[]; removed: number; cases: { case_id: string; status: string | null; outcome: LeadOutcome }[] }
)
/** Reads past a push source's cap, counted and not kept; readers unknown (#7631). */
export type DecoyPastCap = { reads: number; first: string; last: string; note: string }
export type DecoyYieldRow = { name: string } & (
  | { shown: 'not_shown_to_you' }
  | (LeadCounts & {
      reads: number
      noisy: string[]
      readers: DecoyReaderTimes[]
      /** Set, with no readers, when a read of the decoy under another entry is on a Case the caller cannot read. */
      readers_shown?: 'not_shown_to_you'
      times: { read_to_last_activity: DecoyMeasure; step_to_last_activity: DecoyMeasure }
      bait?: DecoyBait
      past_cap?: DecoyPastCap
    })
)
export type LeadYieldRow = { by: 'source' | 'rule_name'; value: string } & (
  | { shown: 'not_shown_to_you' }
  | (LeadCounts & {
      decoys?: DecoyYieldRow[]
      /** One row per kind among the leads' earliest findings: people's judgements and the 95% Wilson
       *  lower bound of "real" that step confidence scores (#6371). Absent when there are no leads. */
      precedent?: LeadPrecedent[]
    })
)
export type LeadPrecedent = {
  kind: { kind: 'rule'; rule_id: string; name: string } | { kind: 'title'; source: string; title: string | null }
  analyst: number
  false_person: number
  bound: number
}
export type InsiderLeadsRead = InsiderLeads & { lead_yield: Record<'insider' | 'decoy' | 'credential', LeadYieldRow[]> }
/** One suggested kind and place for a path no confirmed decoy is on, and the worked example that fits (#6353). */
export type DecoySuggestion = { kind: string; place: string; example: string; doc: string | null }
export type DecoyPath = { relation: 'zone' | 'depends_on' | 'administered_by' | 'agent' } & (
  | { state: 'not_declared' }
  | { state: 'covered' | 'uncovered'; decoys: string[]; unconfirmed: string[]; suggestion: DecoySuggestion | null }
)
/** A test read window on one decoy (#6354); an ended window with no read is ``failed``. */
export type DecoyTest = {
  decoy: string
  reader: string
  starts_at: string
  ends_at: string
  state: 'open' | 'passed' | 'failed'
  passed_at?: string
  scheduled_by: string
}
export type DeclaredDecoy = {
  name: string
  kind: string
  place: string
  reported_by: string
  identified_by?: string[]
  /** The planted bait this decoy is (#7592); Vigil holds no value and does not check the claim. */
  bait?: string
  file: string
  line: number
  state: 'confirmed' | 'not_confirmed' | 'reporter_not_on_lead_list'
  last_read: string | null
  latest_test: DecoyTest | null
}
/** Where the declared decoys are, read as the caller: a decoy reader gets names and places, anyone else counts. */
export type DecoyCoverage =
  | { site_declared: false }
  | {
      site_declared: true
      decoys_declared: boolean
      counts: {
        decoys: number
        confirmed: number
        uncovered_paths: number
        uncovered_crown_jewels: number
      }
      confirm_days: number
      reader: false
    }
  | {
      site_declared: true
      decoys_declared: boolean
      counts: {
        decoys: number
        confirmed: number
        uncovered_paths: number
        uncovered_crown_jewels: number
      }
      confirm_days: number
      reader: true
      revision: string | null
      state: string
      reason: string
      rejected: { file: string; line: number; reason: string } | null
      decoys: DeclaredDecoy[]
      crown_jewels: { name: string; zone: string | null; paths: DecoyPath[] }[]
      zones: ({ name: string } & DecoyPath)[]
      agents: ({ name: string } & DecoyPath)[]
      kind_names: string[]
      test_minutes: number
      test_max_minutes: number
    }

/** One look of a hunt run as independent looks (#7611): its run, number and model route (`<provider>/<model>`). */
export interface HuntLookStarted {
  run_id: string
  look: number
  model: string | null
}

/** A hunt run's place among its looks, on the run read: look n of m, each look's model, and whether they share one. */
export interface HuntLooks {
  look: number | null
  of: number
  looks_of: string
  looks: (HuntLookStarted & { status: string; look: number | null })[]
  shared_model: boolean
}

/** A look's proven or handed-off hypothesis, off its ledger, with its subjects' entity keys. */
export interface LookProof {
  hypothesis_id: string
  statement: string
  status: string
  technique: string | null
  keys: string[]
}

/** The join of a hunt's looks (#7612): what each look proved and added, worked out on read. No vote. */
export interface LooksJoin {
  looks_of: string
  case_id: string | null
  of: number
  ended: boolean
  /** a completed look cleared the case and another proved something */
  disagree: boolean
  /** looks that failed or were stopped */
  unfinished: (number | null)[]
  /** the one hunt that settles a disagreement or an unfinished look */
  settling: { run_id: string; status: string } | null
  looks: {
    run_id: string
    look: number | null
    model: string | null
    started_at: string | null
    status: string
    disposition: string | null
    cost_usd: number | null
    duration_ms: number | null
    proved: LookProof[]
    /** proven hypotheses naming a key or technique no earlier look's did; [] is "added nothing" */
    added: string[]
  }[]
  /** Whether one more look is suggested, once the latest look ended (#7613); null while it runs. */
  next_look: { suggested: boolean; text: string } | null
}

/** A hunt's stakes reason (#7613): the first that holds. */
export type LooksStakes = 'crown_jewel' | 'path_to_crown_jewel' | 'critical_case' | 'none'

/** What a hunt start would be, for its suggestion: zones and a cost limit size a split (#7635). */
export interface LooksSuggestionBody { case_id?: string; zone?: string; hypothesis_subjects?: Record<string, string[]>; zones?: string[]; max_cost_usd?: number }

/** The shape a hunt start is suggested (#7635): separate hunts, one agent, or a wide hunt. */
export type HuntShape = 'queue' | 'one_agent' | 'wide_hunt'

/** The shape a hunt is suggested before it starts and, for one agent, how many looks; why in plain words. A rule, no model call. */
export interface LooksSuggestion {
  shape: HuntShape
  /** why this shape, in plain words */
  reasons: string[]
  reason: LooksStakes
  /** the looks, for one agent only */
  count: number | null
  /** the stakes reason in words */
  text: string
}

/** The site's record of looks (#7613), worked out on read from each hunt's start stamp. */
export interface LooksRecord {
  floor: number
  reasons: {
    reason: LooksStakes
    hunts: number
    /** started the suggested count */
    followed: number
    /** hunts that ran two or more looks */
    groups: number
    look2_added: number
    look3_groups: number
    look3_added: number
    later_cost_usd: number
    added_findings: number
    cost_per_added_usd: number | null
    text: string
  }[]
  /** per shape (#7635): suggested against started, with what started as it cost and took */
  shapes: {
    shape: HuntShape
    suggested: number
    followed: number
    overridden: number
    started: number
    cost_usd: number
    wall_minutes: number
    /** wide_hunt only (#7639): its wide hunts' not-covered entries, summed; null on other shapes */
    not_covered?: number | null
  }[]
  groups: {
    run_id: string
    case_id: string | null
    started_at: string | null
    reason: LooksStakes | null
    /** the shape suggested; null on a stamp from before #7635 */
    shape: HuntShape | null
    reasons: string[]
    started_shape: HuntShape
    suggested: number | null
    started: number | null
    text: string | null
    looks: { run_id: string; look: number | null; model: string | null; status: string; cost_usd: number | null; added: number; proved: number }[]
    person_close: { category: string; closed_at: string } | null
    /** a wide hunt's not-covered entries (#7639); null for one agent, or when unread */
    not_covered?: number | null
  }[]
}

export const workflowApi = {
  listAll: () => api.get('/workflows'),
  /** The command bar's command names: the built-ins, and each custom agent's command that can run. */
  commands: () => api.get<{ builtin: string[]; agents: { name: string; agent_id: string; agent_name: string }[] }>('/commands'),
  get: (id: string) => api.get(`/workflows/${id}`),
  /** Who runs it, its model, what it may do, where it stops and pauses; a hunt kind adds capabilities and pricing. */
  /** With a model named for the run, pricing prices it; a 422 says why it is refused. */
  preflight: (id: string, model?: { provider: string; model: string } | null) =>
    api.get(`/workflows/${id}/preflight`, model ? { params: { provider: model.provider, model: model.model } } : undefined),
  /** The lead list, insider and decoy: which findings count as leads, who reads the cases they open, and what each entry yielded (#4778, #5872, #5874). */
  insiderLeads: () => api.get<InsiderLeadsRead>('/workflows/threat-hunt/insider-leads'),
  /** Replaces both kinds, checked before either is written. Adding anything needs a person's own session; a refusal carries its reason. */
  setInsiderLeads: (body: InsiderLeads) => api.put<InsiderLeads>('/workflows/threat-hunt/insider-leads', body),
  /** Declared decoys against the site's crown jewel paths, zones and agents (#6353). Counts only unless the caller reads decoy cases. */
  decoyCoverage: () => api.get<DecoyCoverage>('/workflows/threat-hunt/decoy-coverage'),
  /** Opens a test read window on one decoy for one named reader key. Only a person who reads decoy cases; a refusal carries its reason. */
  scheduleDecoyTest: (body: { decoy: string; reader: string; minutes: number }) => api.post<DecoyTest>('/workflows/threat-hunt/decoy-tests', body),
  /** Turns a workflow on or off. A 409 carries the reason it cannot be turned off. */
  setEnabled: (id: string, enabled: boolean) => api.put(`/workflows/${id}/enabled`, { enabled }),
  execute: (id: string, params: {
    finding_id?: string
    case_id?: string
    context?: string
    hypothesis?: string
    /** Text a person attached (at most 64 KB), read by the run as material. */
    document?: string
    hypothesis_subjects?: Record<string, string[]>
    iterations?: number
    approve_hypotheses?: boolean
    /** Run on a restricted case: the named one, or a new one only the starter reads. */
    restricted?: boolean
    /** A zone the applied site revision declares: the hunt's scope is its selectors. */
    zone?: string
    /** A model for this hunt only, in place of the site's assignment; refused with its reason. */
    model?: { provider: string; model: string; effort?: string }
    /** Independent looks of this hunt on one case (#7611), 1-5; the model above is look 1's. */
    looks?: number
  }) => api.post<{ run_id?: string; case_id?: string; looks?: HuntLookStarted[]; looks_error?: string }>(`/workflows/${id}/execute`, params, { timeout: LLM_TIMEOUT }),
  /** One more look of the hunt a run is in (or is): the first look's case and parameters, its own model. */
  addLook: (runId: string, model?: { provider: string; model: string } | null) =>
    api.post<HuntLookStarted & { case_id?: string; of: number }>(`/workflows/runs/${runId}/looks`, model ? { model } : {}, { timeout: LLM_TIMEOUT }),
  /** The join of the looks a run is one of: each look's record, what it added, and whether they disagree. */
  looks: (runId: string) => api.get<LooksJoin>(`/workflows/runs/${runId}/looks`),
  /** The shape a hunt would be suggested before it starts and, for one agent, its looks: shape, reasons, stakes, count. */
  suggestLooks: (body: LooksSuggestionBody) =>
    api.post<LooksSuggestion>('/workflows/looks/suggestion', body),
  /** The site's record of looks: per stakes reason and per hunt. */
  looksRecord: () => api.get<LooksRecord>('/workflows/looks/record'),
  /** Reads an attached file on the server and keeps nothing. Over 64 KB it is condensed, and says so on line one. */
  readHuntDocument: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return api.post<HuntDocument>('/workflows/threat-hunt/document', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: LLM_TIMEOUT,
    })
  },
  // Read-only: is this report already hunted? Answers running | concluded | uncovered, each
  // with a `proposal` body execute() accepts as-is. Never starts anything.
  checkCoverage: (body: { report?: string; entity_keys?: string[]; techniques?: string[] }) =>
    api.post('/workflows/threat-hunt/coverage', body, { timeout: LLM_TIMEOUT }),
  // Read-only: an execute body on a restricted case, of the kind the lead list puts the finding
  // on: each account's data movement, or for a decoy finding the agent, account or source address that read it.
  // 400 with the reason when it names no key its kind can hunt.
  leadProposal: (findingId: string) =>
    api.get<{ accounts?: string[]; kind?: 'decoy'; by?: string; value?: string; subjects?: string[]; proposal: { hypothesis: string; hypothesis_subjects: Record<string, string[]>; approve_hypotheses?: boolean; restricted?: boolean; finding_id: string } }>(
      '/workflows/threat-hunt/lead-proposal', { params: { finding_id: findingId } }),

  // persisted to workflow_runs, so History lists past runs without retrieving
  // every prompt transcript
  listRuns: (id: string, params: { limit?: number; offset?: number; status?: string } = {}) =>
    api.get(`/workflows/${id}/runs`, { params }),
  // A hunt lists its newest rows; evidenceLimit and movesLimit ask for more of them.
  getRun: (runId: string, evidenceLimit?: number, movesLimit?: number) => {
    const params: Record<string, number> = {}
    if (evidenceLimit) params.evidence_limit = evidenceLimit
    if (movesLimit) params.moves_limit = movesLimit
    return api.get(`/workflows/runs/${runId}`, Object.keys(params).length > 0 ? { params } : undefined)
  },
  // The run's Entity Keys named as Vigil holds them now: asked once per Graph view open, never on the poll.
  getRunEntities: (runId: string) => api.get<RunEntities>(`/workflows/runs/${runId}/entities`),
  // What one decision was shown, rebuilt against the record. Folds the whole ledger on
  // the agent side, so it is asked for on a click and never on the getRun poll.
  getReplay: (runId: string, decisionId: string) =>
    api.get<ReplayReport>(`/workflows/runs/${runId}/replay`, { params: { decision_id: decisionId } }),
  replayRun: (runId: string) => api.get(`/workflows/runs/${runId}/replay`),
  verifyRun: (runId: string) => api.get(`/workflows/runs/${runId}/verify`),
  /** One call as journaled: the query it sent and the result it got back. */
  getCall: (runId: string, ref: string) => api.get(`/workflows/runs/${runId}/calls/${encodeURIComponent(ref)}`),
  /** What the model was given on one frame: labelled parts, or why none are shown. `ledger` is a child's, when it is not the run's own. */
  getFrame: (runId: string, seq: number, ledger?: string) =>
    api.get(`/workflows/runs/${runId}/frames/${seq}`, ledger ? { params: { ledger } } : undefined),
  // Hides a finished run from History. The row and its ledger stay: what the
  // agents did is still auditable by run_id after an operator tidies the list.
  deleteRun: (runId: string) => api.delete(`/workflows/runs/${runId}`),

  // Stop, as opposed to steer. Queues the abort so the run can settle itself and write
  // a report, and escalates behind that: steer('abort') alone leaves a wedged worker running.
  cancelRun: (runId: string, reason: string) =>
    api.post(`/workflows/runs/${runId}/cancel`, { reason }),

  // Another pass over the same ledger, for a finished run whose write-up reads badly.
  // The timeout sits above the backend's own 180s so its answer — the account is still
  // being written, reopen the run for it — is what an operator sees, not a client giving up.
  narrateRun: (runId: string) =>
    api.post(`/workflows/runs/${runId}/narrate`, null, { timeout: LLM_TIMEOUT + 20_000 }),

  // Steer a run that is already going. Queued rather than journalled: the worker holding
  // the ledger is what turns a directive into an event on it. `fields` carries the typed
  // half — the entity a benign suppresses, the grant an extend buys — which prose in
  // `text` cannot say unambiguously, and which the run's regex used to have to guess at.
  steer: (runId: string, kind: string, text = '', fields?: Record<string, unknown>) =>
    api.post(`/agent-runs/${runId}/directives`, { kind, text, ...(fields && { fields }) }),

  createCustom: (data: {
    name: string
    description: string
    use_case?: string
    trigger_examples?: string[]
    phases: WorkflowPhase[]
  }) => api.post('/workflows/custom', data),
  updateCustom: (id: string, data: Partial<{
    name: string
    description: string
    use_case: string
    trigger_examples: string[]
    phases: WorkflowPhase[]
    is_active: boolean
  }>) => api.put(`/workflows/custom/${id}`, data),
  deleteCustom: (id: string) => api.delete(`/workflows/custom/${id}`),

  generate: (description: string) =>
    api.post('/workflows/generate', { description }, { timeout: LLM_TIMEOUT }),
}

// The autonomy ceiling (#2918). Stop is orchestratorApi.kill; PUT has no stopped field.
export type Ceiling = Schema<'CeilingResponse'>
export type ResumeResult = Schema<'ResumeResponse'>
export type Interrupted = Schema<'InterruptedResponse'>
export type ToolClass = Schema<'ToolClassEntry'>
export type EffectClass = NonNullable<ToolClass['effect_class']>
export type ToolBindingBody = Schema<'BindingBody'>
// What Vigil holds from Entra, Okta and Falcon (#4743): read only, findings.read.
export type EntityFacts = Schema<'EntityFactsResponse'>
export const entityFactsApi = {
  get: (limit = 100) => api.get<EntityFacts>('/v1/entity-facts', { params: { limit } }),
}

// The rule-rollout limits (#4058): promotion cap, days in shadow, hits a day. The SIEM
// Quiet/Noisy/Silent thresholds ride along read only; they are edited on the integration.
export type RolloutLimits = Schema<'RolloutLimitsResponse'>
// Which outside tools are emulators, and the one host list they run on (#5061).
export type Emulation = Schema<'EmulationResponse'>
export const autonomyApi = {
  emulation: () => api.get<Emulation>('/autonomy/emulation'),
  updateEmulation: (body: Schema<'EmulationBody'>) => api.put<Emulation>('/autonomy/emulation', body),
  // A person's Test on a listed target (#7382): queues the threat hunt that tests it
  testTarget: (body: Schema<'WeaknessTestBody'>) =>
    api.post<{ trigger_id: number | null; target: string; tool: string }>('/autonomy/emulation/test', body),
  // Test again on a carried-out contain_workload (#7677): one emulated step in its workload; a refusal's detail says why
  testContainment: (actionId: string) =>
    afterWrite('needs-you', api.post<{ trigger_id: number | null; action_id: string; workload: string }>(`/autonomy/emulation/test-containment/${encodeURIComponent(actionId)}`)),
  rolloutLimits: () => api.get<RolloutLimits>('/autonomy/rollout-limits'),
  updateRolloutLimits: (body: Schema<'RolloutLimitsBody'>) =>
    api.put<RolloutLimits>('/autonomy/rollout-limits', body),
  get: () => api.get<Ceiling>('/autonomy'),
  update: (body: Schema<'CeilingBody'>) => api.put<Ceiling>('/autonomy', body),
  // restart_interrupted starts again each case's run the emergency Stop interrupted (#7021)
  resume: (body?: Schema<'ResumeBody'>) => api.post<ResumeResult>('/autonomy/resume', body ?? {}),
  // What that offer covers: the cases Needs you lists from the Stop, and its runs with no case
  interrupted: () => api.get<Interrupted>('/autonomy/interrupted'),
  tools: () => api.get<ToolClass[]>('/autonomy/tools'),
  // definition_hash is the definition the person was shown; a changed one answers 409 (#5300)
  classifyTool: (name: string, effect_class: EffectClass, definition_hash?: string | null) =>
    api.put<ToolClass>(`/autonomy/tools/${encodeURIComponent(name)}`, { effect_class, definition_hash }),
  // The capability a tool answers (#5312): null puts the shipped binding back, {} binds nothing
  bindTool: (name: string, binding: ToolBindingBody | null) =>
    api.put<ToolClass>(`/autonomy/tools/${encodeURIComponent(name)}`, { binding }),
  capabilities: () => api.get<string[]>('/autonomy/capabilities'),
  // tier null follows the fleet; the server decides whether the change is a raise
  setWorkflow: (id: string, body: Schema<'WorkflowAutonomyBody'>) =>
    api.put<Ceiling>(`/autonomy/workflows/${encodeURIComponent(id)}`, body),
  // Clears the stop's hold and runs the row at once, as the person releasing it.
  // An act with an unanswered start is un-held but not sent: the answer's `released` says which.
  releaseHeld: (actionId: string) =>
    api.post<Schema<'ReleaseResponse'>>(`/autonomy/held/${encodeURIComponent(actionId)}/release`),
  releaseAllHeld: () => api.post<Schema<'ReleaseResponse'>>('/autonomy/held/release'),
  // What saving component as provider/model would do to Act workflows; the save's own judgement, nothing stored.
  previewModelChange: (component: string, provider_id: string, model_id: string) =>
    api.get<ModelChangePreview>('/autonomy/model-change', { params: { component, provider_id, model_id } }),
}
export type ModelChangePreview = Schema<'ModelChangePreview'>

export interface OrchestratorStatus {
  enabled?: boolean
  /** Workers that ticked lately; 0 means none is running and runs wait. Null: could not be asked, which claims nothing. */
  workers_running?: number | null
  /** The record could not be read, so no run changes status until it can. */
  record_unreadable?: boolean
  // Absent when the API has no orchestrator to ask; a banner then claims nothing.
  // hourly_other_cost_usd: runs with no investigation, shown but not counted against the limit.
  cost: { hourly_paused?: boolean; hourly_cost_usd?: number; hourly_limit_usd?: number; hourly_other_cost_usd?: number | null }
  max_concurrent_agents?: number
  /** Every run a worker holds now, chat aside; null when unread. */
  runs_held?: number | null
  /** Start jobs no worker has taken; null when unread. */
  worker_queue_waiting?: number | null
  /** Summed from the workers; runs and llm are null when unknown, and `unknown` workers gave no figure. */
  worker_capacity?: { workers: number | null; runs: number | null; llm: number | null; unknown: number | null }
  model_call_wait?: { median_ms: number | null; calls: number | null; window_s: number; high_ms: number }
  /** What holds runs back, closest to the work first. */
  held_by?: 'model_calls' | 'workers' | 'slots' | 'budget' | null
}

export const orchestratorApi = {
  // What keeps alerts from moving, for the banners and the status line.
  getStatus: () => api.get<OrchestratorStatus>('/orchestrator/status'),
  kill: () => api.post('/orchestrator/kill'),
  // The gentler turn-down: automatic investigation off, nothing else stopped. Its own gate, not the config save's.
  disable: () => api.post('/orchestrator/disable'),
  purgeAll: () => api.post('/orchestrator/investigations/purge'),
  // Run again: a new investigation on the same case, as the person asking.
  wake: (investigationId: string) =>
    api.post<{ success: boolean; message: string }>(`/orchestrator/investigations/${encodeURIComponent(investigationId)}/wake`),
  // Queues a run as a Human Ask. no_case is only for the MITRE analyst (Emulate).
  investigate: (body: { workflow_id: string; hypothesis: string; no_case?: boolean }) =>
    api.post<{ success: boolean; message: string }>('/orchestrator/investigations', body),
}

/** The trail filter (core.audit.trail.make_query): the list and the export send the same one. */
export type AuditFilter = Omit<
  NonNullable<operations['get_api_audit_export']['parameters']['query']>,
  'after'
>

/** A principal an entry names, read from principals when the entry is read (#3308). */
export interface AuditPrincipal {
  id: string
  label: string | null
  kind: string | null
  deleted: boolean
  erased: boolean
}

export interface AuditEntry {
  seq: number
  occurred_at: string
  late: boolean
  entry_hash: string
  payload: Record<string, unknown>
  // A narrowed entry (restricted) leaves these off.
  source_ip?: string | null
  actor_text: string | null
  operator_text?: string | null
  attempted_name?: string | null
  personal?: unknown
  actor?: AuditPrincipal | null
  on_behalf_of?: AuditPrincipal | null
  /** What the entry was, in words, from the server. */
  sentence?: string
  /** About a restricted case the reader can't read: who and when only (#4362). */
  restricted?: boolean
}

export interface AuditTip { seq: number; hash: string }

/** The feed as the Audit section sees it: no host, no certificates (#3191). */
export interface AuditFeedHealth {
  enabled: boolean
  behind: number | null
  last_delivered_at: string | null
  last_delivered_seq: number | null
  last_error: string | null
  /** A restore entry not yet pushed, polled or exported. */
  unconfirmed: number | null
  /** New entries are refused until the push carries it, for up to 30 seconds. */
  paused: boolean
  /** Entries waiting to be recorded late. Open collapse windows are not counted. */
  held: number | null
  /** When the oldest waiting entry happened. Null when none is waiting. */
  held_since: string | null
}

export interface AuditVerify {
  first: number | null
  last: number | null
  first_bad: number | null
  reason: string
  ok: boolean
}

export interface AuditErasure {
  principal_id: string
  on: string
  unconfirmed: boolean
}

export interface AuditRetention {
  effective_days: number | null
  pending_days: number | null
  pending_on: string | null
  unconfirmed: boolean
  erasure_unconfirmed: boolean
  /** Why a due erasure is waiting (the list can't be written); null when fine. */
  blocked: string | null
  erasures: AuditErasure[]
}

export const AUDIT_PAGE = 100

/** The filter as query params, empty ones left out. */
export function auditParams(filter: AuditFilter): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(filter)) {
    const text = value == null ? '' : String(value).trim()
    if (text) out[key] = text
  }
  return out
}

export const auditApi = {
  entries: (filter: AuditFilter, after?: number, limit = AUDIT_PAGE) =>
    api.get<{ entries: AuditEntry[]; tip: AuditTip; feed?: AuditFeedHealth }>('/audit/entries', {
      params: { ...auditParams(filter), ...(after != null ? { after } : {}), limit },
    }),
  exportTrail: (filter: AuditFilter) =>
    api.get<Blob>('/audit/export', { params: auditParams(filter), responseType: 'blob' }),
  /** Export the filter and save it as an NDJSON file. */
  download: async (filter: AuditFilter, filename = 'audit.ndjson') => {
    const res = await auditApi.exportTrail(filter).catch(async (e) => {
      // a blob response carries its error body as a Blob; read it so the caller sees the detail
      const data = e?.response?.data
      if (data instanceof Blob) {
        try { e.response.data = JSON.parse(await data.text()) } catch { /* not JSON */ }
      }
      throw e
    })
    const url = URL.createObjectURL(res.data)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  },
  verify: (first?: number, last?: number) =>
    api.get<AuditVerify>('/audit/verify', { params: { first, last } }),
  retention: () => api.get<AuditRetention>('/audit/retention'),
  saveRetention: (days: number) => api.put<AuditRetention>('/audit/retention', { days }),
  erasePrincipal: (principal_id: string, reason: string) =>
    api.post<AuditRetention>('/audit/erasure', { principal_id, reason }),
}

export interface FederationSourceView {
  source_id: string
  enabled: boolean
  interval_seconds: number
  max_items: number
  min_severity: string | null
  cursor: Record<string, unknown> | null
  last_poll_at: string | null
  last_success_at: string | null
  last_error: string | null
  consecutive_errors: number
  /** Seconds since the last successful poll; null until one has succeeded. Absent on a PATCH response. */
  lag_seconds?: number | null
  /** The server's read of "has not kept up with interval_seconds". Absent on a PATCH response. */
  quiet?: boolean
  is_configured: boolean
  default_interval_seconds: number
  /** Null where the intake check does not cover the source (#6748). Absent on a PATCH response. */
  intake_check?: IntakeCheckSummary | null
}

export type IntakeCheckState = 'verified' | 'recovered' | 'missed' | 'could_not_check'
export type IntakeCheckReason = 'auth_failed' | 'rate_limited' | 'listing_incomplete' | 'upstream_error'

/** One checked UTC hour; counts and ID lists are null when it could not be checked. */
export interface IntakeCheckHour {
  window_start: string
  window_end: string
  state: IntakeCheckState
  reason: IntakeCheckReason | null
  checked_at: string
  min_severity: string | null
  upstream: number | null
  stored: number | null
  filtered: number | null
  recovered: number | null
  missed: number | null
  missed_ids: string[] | null
  recovered_ids: string[] | null
}

export interface IntakeCheckSummary {
  /** Null for a covered source with no checked hour yet. */
  checked_at: string | null
  verified_through: string | null
  overdue: boolean
  /** The newest hour whose state is not verified, without its ID lists. */
  latest_unverified: Omit<IntakeCheckHour, 'missed_ids' | 'recovered_ids'> | null
}

export interface IntakeChecksResponse {
  source_id: string
  covered: boolean
  /** Newest first. */
  checks: IntakeCheckHour[]
}

interface FederationListResponse {
  sources: FederationSourceView[]
  global: { enabled: boolean }
}

export interface AuditFeed {
  enabled: boolean
  host: string
  port: number | null
  ca_set: boolean
  client_cert_set: boolean
  last_delivered_at: string | null
  last_delivered_seq: number | null
  last_error: string | null
  behind: number
  tip_seq: number
}

export const auditFeedApi = {
  get: () => api.get<AuditFeed>('/audit/feed'),
  save: (body: {
    enabled: boolean
    host: string
    port: number | null
    ca_pem: string | null
    client_cert_pem: string | null
    client_key_pem: string | null
  }) => api.put<AuditFeed>('/audit/feed', body),
  test: () => api.post<{ ok: boolean }>('/audit/feed/test'),
}

/** States from core/integrations/health.py judge. The client does not derive one. */
export type IntegrationHealthState =
  | 'healthy'
  | 'no_attempt'
  | 'unhealthy'
  | 'failing_once'
  | 'requires_test'
  | 'not_checked'
  | 'switched_off'
  | 'unknown'

/** GET /api/config/sources (core/sources.py sources_view); the schema leaves the body untyped. Never a value. */
export interface DeclaredSources {
  directory: string | null
  /** true only when a declared directory is applied */
  declared: boolean
  /** console: Settings adds, changes and removes sources; directory: sources/ does */
  owner: 'console' | 'directory'
  revision: string | null
  hash: string | null
  /** none, ok, rejected or degraded */
  state: string
  reason: string
  applied_at: string | null
  rejected: { revision: string; file: string; line: number | null; reason: string } | null
  sources: DeclaredSource[]
}

export interface DeclaredSource {
  name: string
  /** source-<name>: its credentials' integration id and its Integration Health row */
  integration_id: string
  /** null for a source added in Settings */
  file: string | null
  url: string
  /** header names only */
  headers: string[]
  /** `from`: stored (encrypted store), environment, or null when unset */
  credentials: { field: string; key: string; set: boolean; from: 'stored' | 'environment' | null }[]
  body: string
  launch_hash: string
  status: 'accepted' | 'pending'
  pending: {
    kind: 'new' | 'changed'
    changes: string[]
    url_from?: string | null
    url_to?: string
    asks_credentials_again?: boolean
    headers_changed?: string[]
    credentials_added?: string[]
    credentials_removed?: string[]
  } | null
  accepted: { hash: string; revision: string; by_name: string; at: string } | null
  /** set when the source signs in with OAuth: true, or its scope */
  oauth?: true | { scope?: string } | null
}

/** GET /api/config/integrations/declared (core/integrations/declared.py integrations_view). Never a credential value. */
export interface DeclaredIntegrations {
  directory: string | null
  declared: boolean
  revision: string | null
  hash: string | null
  /** none, ok, rejected or degraded */
  state: string
  reason: string
  applied_at: string | null
  rejected: { revision: string; file: string; line: number | null; reason: string } | null
  integrations: DeclaredIntegration[]
}

export interface DeclaredIntegration {
  id: string
  file: string
  line: number
  enabled: boolean
  /** null: the file leaves the saved settings as they are */
  fields: Record<string, string | number | boolean> | null
  instance_of: string | null
  /** MCP servers whose switch follows `enabled` */
  servers: string[]
  status: 'applied' | 'pending' | 'skipped'
  why: string | null
  pending: {
    kind: 'new' | 'changed'
    enabled_from: boolean | null
    enabled_to: boolean
    fields: { field: string; from: unknown; to: unknown }[]
    /** store keys the accept deletes */
    credentials_deleted: string[]
  } | null
  not_copied: string | null
  accepted: { revision: string; by_name: string; at: string } | null
}

/** One source from GET /api/integration-health. `record` is not read: state, reason and since are the judgement. */
export interface IntegrationHealthSource {
  source_id: string
  kind: string
  switched_on: boolean
  state: IntegrationHealthState
  reason: string | null
  since: string | null
  /** The stored record; window counts read null when expired or not yet counted. */
  record?: IntegrationHealthRecord | null
}

export interface IntegrationHealthRecord {
  dropped_window_start: string | null
  returned_window: number | null
  stored_window: number | null
  filtered_window: number | null
  dropped_window: number | null
  /** returned − stored − filtered − dropped; negative is an accounting error */
  duplicate_window: number | null
  dropped_total: number
  /** What a collector read from the source itself: OpenCTI (services/api/opencti_facts.py) or a metrics endpoint (services/api/metrics_facts.py). */
  facts?: SourceFacts | null
  [key: string]: unknown
}

export interface SourceFacts {
  collected_at: string
  /** the collector's interval: older than two of these and the facts are unknown */
  interval_seconds: number
  version?: string | null
  newest_intel_at?: string | null
  queue_messages_total?: number | null
  connectors?: { name: string; active: boolean; queue_messages: number }[] | null
  /** facts the token could not read, each with a plain reason */
  missing?: { fact: string; reason: string }[]
  /** a metrics endpoint's kept samples; value is null for NaN or infinity */
  samples?: { name: string; labels: Record<string, string>; value: number | null }[]
}

export interface IntegrationHealthResponse {
  checked_at: string
  sources: IntegrationHealthSource[]
}

export const integrationHealthApi = {
  get: () => api.get<IntegrationHealthResponse>('/integration-health'),
}

export const federationApi = {
  setSettings: (enabled: boolean) =>
    api.put<{ enabled: boolean }>('/federation/settings', { enabled }),
  listSources: () => api.get<FederationListResponse>('/federation/sources'),
  updateSource: (
    sourceId: string,
    patch: Partial<{
      enabled: boolean
      interval_seconds: number
      max_items: number
      min_severity: string | null
    }>,
  ) => api.patch<FederationSourceView>(`/federation/sources/${sourceId}`, patch),
  pollNow: (sourceId: string) =>
    api.post<{ ok: boolean; source_id: string }>(
      `/federation/sources/${sourceId}/poll-now`,
    ),
  getHealth: () => api.get('/federation/health'),
  intakeChecks: (sourceId: string) =>
    api.get<IntakeChecksResponse>(`/federation/sources/${sourceId}/intake-checks`),
}

// returns raw axios responses (read `res.data`), matching casesApi
export interface ConversationSummary {
  id: string
  user_id: string | null
  title: string | null
  case_id: string | null
  page_context: string | null
  agent_id: string | null
  model: string | null
  archived: boolean
  message_count: number
  created_at: string | null
  updated_at: string | null
  last_message_at: string | null
}

interface ConversationMessage {
  id: number
  conversation_id: string
  seq: number
  role: 'user' | 'assistant' | 'system'
  content: string
  thinking: string | null
  tool_calls: unknown[]
  complete: boolean
  /** Set when the provider cut the answer off: the text stands, and is incomplete. */
  stop_cause?: string | null
  model: string | null
  input_tokens: number
  output_tokens: number
  cost_usd: number
  created_at: string | null
}

export interface ConversationDetail extends ConversationSummary {
  messages: ConversationMessage[]
}

export const conversationsApi = {
  // trailing slash avoids a 307 to the backend root route
  list: (params?: { archived?: boolean; limit?: number; offset?: number; q?: string; case_id?: string }) =>
    api.get('/conversations/', { params }),

  get: (id: string) => api.get(`/conversations/${encodeURIComponent(id)}`),

  update: (id: string, data: { title?: string; archived?: boolean; case_id?: string }) =>
    api.patch(`/conversations/${encodeURIComponent(id)}`, data),

  delete: (id: string) => api.delete(`/conversations/${encodeURIComponent(id)}`),
}

export const kafkaApi = {
  getConfig: () => api.get('/kafka/config'),
  setConfig: (config: {
    enabled: boolean
    bootstrap_servers: string
    consumer_group: string
    topics: string[]
    auto_offset_reset: string
    security_protocol: string
    sasl_mechanism?: string | null
    sasl_username?: string | null
    max_poll_records: number
    session_timeout_ms: number
  }) => api.put('/kafka/config', config),
  getStatus: () => api.get('/kafka/status'),
}

interface BootstrapStatus {
  required: boolean
  // single sign-on is on: the login page offers "Sign in with SSO"
  sso_enabled?: boolean
  require_sso?: boolean
}

interface BootstrapPayload {
  username: string
  email: string
  password: string
  full_name?: string
  setup_code?: string
}

// First-account creation: creating a user otherwise needs an existing admin.
// Self-closes once any user exists.
interface OverviewArrival {
  data_source: string
  count: number
  source_text: string
}

/** Cases opened in the range that hold no alerts, by what started them. */
export interface OverviewCaseArrivals {
  count: number
  origins: { origin: string; label: string; count: number }[]
  info: string
}

export interface OverviewOutcome {
  state: string
  label: string
  count: number | null
  // cases the alerts of a case node are in, plus cases with no alerts in its state; null for the other nodes
  case_count: number | null
  // how many of Not picked up ran out of time in the queue; null when none or another node
  expired_count: number | null
  info: string | null
  unmeasured_text: string | null
  /** resolved_other only: its alerts and cases by closer kind, each a Cases `closed_by` value; null for the other nodes */
  kinds?: { kind: string; label: string; count: number; case_count: number }[] | null
}

export interface OverviewAgent {
  workflow_id: string
  name: string
  running: number
  sample_size: number
  rate: number | null
  level: 'good' | 'fair' | 'poor' | null
  current_step: string | null
  /** Runs left out of the level: the provider, gateway or worker stopped them. By stop cause, most first. */
  platform_faults: { cause: string; count: number }[]
  /** In the sample but not completed: stopped at the budget, or without its data. */
  stopped_short: { budget: number; no_data: number }
  /** Verdicts against people's closures, last 30 days; null with none scored. */
  agreement: { rate: number; agreed: number; disagreed: number } | null
}

export interface OverviewFeedItem {
  finding_id: string
  severity: string | null
  data_source: string
  terminal_state: string
  title: string | null
  description: string | null
  created_at: string | null
  source_evidence: Record<string, unknown> | null
  source_link: string | null
  case_id: string | null
  /** in a restricted case the reader can't see: case_id is withheld */
  case_restricted?: boolean
  noise_marked: boolean
  /** resolved_other only: chat, api_token, mcp, local or unrecorded */
  closer_kind?: string | null
}

/** The span Overview and Triage count over: the last 24 hours, the UTC day, or every row. */
export type CountRange = '24h' | 'today' | 'all'

export interface OverviewNeedsYou {
  count: number
  alarm: number | null
  approve: number | null
  not_settled: number | null
  held_dismissal: number | null
  unreadable: number
  list_cannot_show: number
}

export interface OverviewOpenNow {
  needs_you: OverviewNeedsYou | null
  needs_you_error: boolean
  needs_you_denied?: boolean
  working: number | null
  idle: number | null
  cases_error: boolean
  cases_denied?: boolean
  restricted_not_counted: number | null
  restricted_error: boolean
  last_alert_at: string | null
  last_alert_error: boolean
  last_alert_denied?: boolean
  last_run_ended_at: string | null
  last_run_error: boolean
  last_run_denied?: boolean
  demo: boolean
}

export interface OverviewPayload {
  day: string
  range: CountRange
  /** ISO UTC bounds of a `24h` window; absent for the others */
  window_start?: string
  window_end?: string
  empty: boolean
  arrivals: OverviewArrival[]
  case_arrivals: OverviewCaseArrivals
  outcomes: OverviewOutcome[]
  running_source: string
  step_source: string
  rate_info: string
  good_at: number
  fair_at: number
  agents: OverviewAgent[]
  feed: OverviewFeedItem[]
  feed_limit: number
  open_now: OverviewOpenNow
  /** Set while the model budget is spent: investigations wait for it (core/cases/run_retry.py) */
  budget?: { state: 'spent'; reset_at: string | null; waiting: number; message: string } | null
  // Set when the role lacks a read: that part is empty and this names it.
  missing?: string[]
}

export const overviewApi = {
  get: (range: CountRange = '24h') =>
    api.get<OverviewPayload>('/overview', { params: { range } }),
  alert: (findingId: string) =>
    api.get<OverviewFeedItem>(`/overview/alerts/${encodeURIComponent(findingId)}`),
}

export type TriageRaisedBy =
  | {
      source: 'crown_jewel'
      name: string
      file: string
      line: number
      revision: string | null
      selector: string
      key: string
      // set when a declared dependency or administrator of the crown jewel raised it (#5839)
      relation?: 'depends_on' | 'administered_by'
    }
  | { source: 'enrichment'; criticality: 'critical' }

export interface TriageRow {
  id: number
  kind: string
  kind_label: string
  state: string
  state_label: string
  /** the alert's noise mark is the word shown */
  dismissed: boolean
  source: string
  severity_band: string
  age_seconds: number
  ttl_seconds: number
  last_quarter: boolean
  /** What launches it ahead of older rows in its band; null when nothing does. */
  raised_by: TriageRaisedBy | null
  pickup_seconds: number | null
  workflow_id: string
  case_door: string | null
  /** The run this row started, when one is recorded. A merged alert has none of its own. */
  run_id: string | null
  merge_note: string | null
  /** Why a not-picked-up alert was not picked up, when its latest intake row says. */
  reason: string | null
  /** What the row's decision rested on; only keys the breakdown reads. */
  payload?: { dismiss_precedent?: DismissPrecedent }
  document: string | null
  source_link: string | null
  source_evidence: Record<string, unknown> | null
  title: string | null
  description: string | null
  /** What the daemon's triage saved; null on rows that are not alerts. */
  triage: TriageVerdict | null
  /** What the threat-intel feed said at enrichment; null when no outcome was recorded. */
  threat_intel_check: ThreatIntelCheck | null
  /** A person's word that triage was wrong and the alert is real; null when none stands. */
  rescue: { by: string | null; at: string; reason: string | null } | null
  /** Who dismissed the alert now, and what permitted it; null when nobody did. */
  dismissal: TriageDismissal | null
  /** The alert's dismissal drawn for a check, kept after a rescue; null when none was. */
  dismissal_sample: DismissalSample | null
  /** On the Overruled list: the agent's dismissal a person undid or rescued, read from the audit trail; null elsewhere. */
  overruled: TriageOverruled | null
  /** The emulated step that explains this alert (#6773); null when none does. */
  emulation: FindingEmulation | null
  finding_id: string | null
  created_at: string | null
  decided_at: string | null
}

export interface TriageDismissal {
  by: 'agent' | 'person' | 'triage'
  who: string | null
  at: string | null
  /** the run the audit trail names, for an agent's dismissal */
  run_id: string | null
  /** what permitted it, from the trail; null is "not recorded" */
  permitted: string | null
  /** set when the trail could not be read, instead of "not recorded" */
  permitted_error: string | null
}

export interface TriageOverruled {
  how: 'undone' | 'rescued'
  /** who overruled it; null when the entry does not say */
  by: string | null
  at: string
  /** a rescue's reason; an undo has none */
  reason: string | null
  dismissed_by: 'agent' | 'triage'
  /** null is "not recorded" */
  dismissed_at: string | null
  dismiss_reason: string | null
  run_id: string | null
  permitted: string | null
}

export interface DismissalSample {
  drawn_at: string
  kind: 'triage' | 'run'
  run_id: string | null
  /** the agent's reason as copied at the draw */
  reason: string | null
  answer: 'real' | 'noise' | null
  answered_by: string | null
  answered_at: string | null
}

/** The check of agents' dismissals; `error` instead of the figures when the list could not be read. */
export type DismissalSamples =
  | { drawn: number; unanswered: number; answered: number; wrong: number; note: string; drawn_on: string | null; error?: undefined }
  | { error: string; note: string }

/** A finding's emulation mark (#6773): the compose run step that explains it. */
export interface FindingEmulation {
  run_id: string
  /** The step's id, or its 0-based index when it has none. */
  step: string | number
  technique: string
  hostname: string | null
  marked_at: string
}

/** People's precedent a triage dismissal was weighed on (#5772); `error` when it could not be read. */
export interface DismissPrecedent {
  kind?: { kind: 'rule'; rule_id: string | number; name: string | null } | { kind: 'title'; source: string; title: string | null } | null
  analyst?: number
  false_person?: number
  bound?: number
  threshold: number
  error?: string
}

export interface ThreatIntelCheck {
  outcome: 'hit' | 'no_hit' | 'nothing_to_check' | 'could_not_check'
  detail: string | null
}

/** A saved verdict reads as stored: a field triage did not give is null, never defaulted. */
export type TriageVerdict =
  | {
      state: 'done'
      severity: 'critical' | 'high' | 'medium' | 'low' | null
      category: string | null
      confidence: number | null
      reasoning: string | null
      triaged_at: string | null
    }
  | { state: 'failed'; error: string }
  | { state: 'none' }
  /** Not triaged on purpose: a storm member while AutoOps was on (#5778). */
  | { state: 'skipped'; reason: 'storm'; skipped_at: string | null }
  /** Not triaged on purpose: its rule is a Falco or Tetragon copy in shadow (#7568); ``why`` names it. */
  | { state: 'skipped'; reason: 'shadow'; why: string; skipped_at: string | null }

export interface TriageSource {
  data_source: string
  arrivals: number
  lag_seconds: number | null
  quiet: boolean | null
}

export interface TriageInfo {
  source: string
  calculation: string
}

export interface TriagePayload {
  rows: TriageRow[]
  strip: {
    picked_up: {
      launched_or_merged: number
      created_today: number
      share: number | null
      /** the denominator's alerts; the rest are schedule, ask and review rows */
      alerts: number
      /** alerts in range left out because triage did not offer them */
      not_offered: number
    }
    /** alerts only, as Overview counts them */
    waiting: number
    /** queued schedule and ask rows, which are not alerts */
    waiting_other: number
    cases_created_today: number
  }
  /** rows that pass the filters, before the row cap */
  matched: number
  /** every intake row, before the filters and the row cap; zero entries are left out */
  counts: {
    total: number
    kind: Record<string, number>
    source: Record<string, number>
    state: Record<string, number>
  }
  /** Absent in demo data written before the check existed. */
  dismissal_samples?: DismissalSamples
  sources: TriageSource[]
  range: CountRange
  /** the span of a Dismissed by or Overruled list; null with neither on */
  period?: { since: string; until: string } | null
  /** set with the Overruled filter: `error` when the trail could not be read, else where its history begins */
  overruled?: { error?: string; history_starts: string | null } | null
  window_start?: string
  window_end?: string
  arrival_info: string
  strip_info: {
    picked_up: TriageInfo
    waiting: TriageInfo
    cases_created_today: TriageInfo
    trust_floor: TriageInfo & { limit: string }
  }
  breakdown_info: { trust: string; weight: string; score: string; reason: string }
}

export interface TriageQuery {
  kind?: string
  source?: string
  state?: string
  range?: CountRange
  /** UTC day (YYYY-MM-DD) a dismissal was drawn for a check; not bounded by arrival */
  drawn?: string
  /** alerts now dismissed by agents or by people; the range then bounds the dismissal */
  by?: 'agents' | 'people'
  /** A declared site zone; an undeclared one answers 422. */
  zone?: string
  /** alerts an agent dismissed that a person undid or rescued; the period then bounds when the person did */
  overruled?: boolean
  /** with `by` or `overruled`, replaces `range`: a span back from now, or `since` and `until` (YYYY-MM-DD, UTC) */
  period?: '24h' | '7d' | '30d'
  since?: string
  until?: string
}

export const triageApi = {
  get: (params: TriageQuery = {}) => api.get<TriagePayload>('/triage', { params }),
  /** Every model call triage made for one alert, newest first. Read on expand, never polled. */
  calls: (findingId: string) => api.get<{ calls: RecordedCall[]; retention_days: number }>(`/triage/${encodeURIComponent(findingId)}/calls`),
}

export const bootstrapApi = {
  status: () => api.get<BootstrapStatus>('/auth/bootstrap'),
  create: (payload: BootstrapPayload) => api.post('/auth/bootstrap', payload),
}

// Invites: a person sets up their own account through a single-use link.
export const invitesApi = {
  list: () => api.get<Schema<'InviteList'>>('/users/invites'),
  create: (body: Schema<'InviteRequest'>) => api.post<Schema<'InviteIssued'>>('/users/invites', body),
  resend: (linkId: string, channel: Schema<'ResendRequest'>['channel']) =>
    api.post<Schema<'InviteIssued'>>(`/users/invites/${encodeURIComponent(linkId)}/resend`, { channel }),
  revoke: (linkId: string) => api.delete(`/users/invites/${encodeURIComponent(linkId)}`),
  // Public. The value rides in a header so no log line carries it; opening a link uses nothing up.
  check: (token: string) => api.get<Schema<'InviteCheck'>>('/auth/invite', { headers: { 'X-Invite-Token': token } }),
  accept: (body: Schema<'AcceptInvite'>) => api.post<{ message: string }>('/auth/accept-invite', body),
}

// Directory pushes that wait for a link, and undoing a window of sync deactivations (#4507).
export const directoryPushesApi = {
  pending: () => api.get<Schema<'PendingPushes'>>('/users/sync/pending'),
  link: (pendingId: string, userId: string) =>
    api.post(`/users/sync/pending/${encodeURIComponent(pendingId)}/link`, { user_id: userId } satisfies Schema<'LinkRequest'>),
  countWindow: (since: string, until: string) =>
    api.get<Schema<'SyncWindowCount'>>('/users/sync/window', { params: { since, until } }),
  reactivateWindow: (since: string, until: string) =>
    api.post<Schema<'SyncWindowResult'>>('/users/sync/window', { since, until } satisfies Schema<'SyncWindow'>),
  removeUnused: (userId: string) => api.post(`/users/${encodeURIComponent(userId)}/remove-unused`),
}

// Teams on Team & access. Reads need users.read; changes need teams.manage.
export const teamsApi = {
  list: () => api.get<Schema<'TeamOut'>[]>('/users/teams'),
  get: (id: string) => api.get<Schema<'TeamDetail'>>(`/users/teams/${encodeURIComponent(id)}`),
  create: (name: string) =>
    api.post<Schema<'TeamOut'>>('/users/teams', { name } satisfies Schema<'TeamName'>),
  rename: (id: string, name: string) =>
    api.post<Schema<'TeamOut'>>(`/users/teams/${encodeURIComponent(id)}/rename`, { name } satisfies Schema<'TeamName'>),
  archive: (id: string) => api.post<Schema<'TeamOut'>>(`/users/teams/${encodeURIComponent(id)}/archive`),
  unarchive: (id: string) => api.post<Schema<'TeamOut'>>(`/users/teams/${encodeURIComponent(id)}/unarchive`),
  addMember: (id: string, userId: string) =>
    api.post<Schema<'TeamDetail'>>(`/users/teams/${encodeURIComponent(id)}/members`, {
      user_id: userId,
    } satisfies Schema<'TeamMemberAdd'>),
  removeMember: (id: string, userId: string) =>
    api.delete<Schema<'TeamMemberRemoved'>>(
      `/users/teams/${encodeURIComponent(id)}/members/${encodeURIComponent(userId)}`,
    ),
}

export const authApi = {
  // Public password reset. `request` answers the same whether or not the email
  // matches an account; the emailed link lands on /reset-password?token=…
  requestPasswordReset: (email: string) =>
    api.post<{ message: string }>('/auth/password-reset/request', {
      email,
    } satisfies Schema<'PasswordResetRequest'>),
  confirmPasswordReset: (payload: Schema<'PasswordResetConfirm'>) =>
    api.post<{ message: string; recovery_codes_removed?: boolean }>('/auth/password-reset/confirm', payload),
  // Public. Opening /confirm-email does not send this; the button does.
  confirmEmail: (token: string) =>
    api.post<{ message: string }>('/auth/email-confirmation/confirm', { token }),
  /** Revokes every token the user holds and clears the auth cookies, so the
   *  caller is signed out once this resolves. */
  changePassword: (body: Schema<'ChangePasswordRequest'>) =>
    api.post<{ message: string }>('/auth/change-password', body),
  /** Own profile. A new email ends every sign-in; `message` is set when mail is not configured. */
  updateMe: (body: Schema<'ProfileUpdateRequest'>) =>
    api.put<{ message?: string }>('/auth/me', body),
  /** Records on the account that its person has seen the console tour, so a sign-in elsewhere skips it. */
  markConsoleTourSeen: (userId?: string) =>
    api.post<void>('/auth/me/console-tour-seen', userId ? { user_id: userId } : undefined),
  /** Records on the account that its person closed the setup guide, so the console does not open it by itself again. */
  markSetupGuideSeen: (userId?: string) =>
    api.post<void>('/auth/me/setup-guide-seen', userId ? { user_id: userId } : undefined),
  /** The screen `/` sends this account to; null follows the console's rule. */
  setLandingScreen: (body: Schema<'LandingScreenRequest'>) => api.put<void>('/auth/me/landing-screen', body),
}

// Confirm it's you: opens the window the privileged changes read.
export const confirmApi = {
  confirm: (body: Schema<'ConfirmItRequest'>) => api.post<Schema<'ConfirmedResponse'>>('/auth/confirm', body),
}

export type SignIn = Schema<'SignInEntry'>
/** The one-factor check before ending sign-ins: the password, or a code with MFA. */
export type SignInConfirm = Schema<'ConfirmRequest'>

// A person's own sign-ins (account menu). Every ending needs a fresh check.
export const signInsApi = {
  mine: () => api.get<SignIn[]>('/auth/sign-ins'),
  endOne: (id: string, body: SignInConfirm) =>
    api.post<Schema<'EndedSignIns'>>(`/auth/sign-ins/${encodeURIComponent(id)}/end`, body),
  endOthers: (body: SignInConfirm) => api.post<Schema<'EndedSignIns'>>('/auth/sign-ins/end-others', body),
  endAll: (body: SignInConfirm) => api.post<Schema<'EndedSignIns'>>('/auth/sign-ins/end-all', body),
  // Another person's, for managers (users.write over the account). A typed reason is required.
  ofUser: (userId: string) => api.get<SignIn[]>(`/users/${encodeURIComponent(userId)}/sign-ins`),
  endUsersOne: (userId: string, id: string, reason: string) =>
    api.post<Schema<'EndedSignIns'>>(
      `/users/${encodeURIComponent(userId)}/sign-ins/${encodeURIComponent(id)}/end`,
      { reason } satisfies Schema<'EndSignInsRequest'>,
    ),
  endUsersAll: (userId: string, reason: string) =>
    api.post<Schema<'EndedSignIns'>>(`/users/${encodeURIComponent(userId)}/sign-ins/end`, {
      reason,
    } satisfies Schema<'EndSignInsRequest'>),
  // End a lock and the person's sign-ins. The reason and how they were confirmed go to the trail.
  unlock: (userId: string, identityConfirmedBy: string, reason: string, suspectedCompromise = false) =>
    api.post(`/users/${encodeURIComponent(userId)}/unlock`, {
      identity_confirmed_by: identityConfirmedBy as Schema<'UnlockRequest'>['identity_confirmed_by'],
      reason,
      suspected_compromise: suspectedCompromise,
    } satisfies Schema<'UnlockRequest'>),
  // Recovery: a reset link (emailed, or copied once) and a reset of two-step sign-in.
  resetLink: (userId: string) => api.get<Schema<'ResetLinkState'>>(`/users/${encodeURIComponent(userId)}/reset-link`),
  issueResetLink: (userId: string, body: Schema<'ResetLinkRequest'>) =>
    api.post<Schema<'ResetLinkIssued'>>(`/users/${encodeURIComponent(userId)}/reset-link`, body),
  revokeResetLink: (userId: string) => api.delete(`/users/${encodeURIComponent(userId)}/reset-link`),
  resetMfa: (userId: string, body: Schema<'MfaResetRequest'>) =>
    api.post<Schema<'MfaResetResult'>>(`/users/${encodeURIComponent(userId)}/mfa/reset`, body),
  // The whole install, the caller's own sign-in included.
  endEveryone: (reason: string) =>
    api.post<Schema<'EndedSignIns'>>('/users/sign-ins/end-all', {
      reason,
    } satisfies Schema<'EndSignInsRequest'>),
}

// Current people, for the owner and assignee pickers: a person sign-in with cases.assign or cases.write.
export const peopleApi = {
  list: () => api.get<Schema<'Person'>[]>('/users/people'),
}

// The session policy: how long a sign-in lasts. A save needs the version from the read.
export type SessionPolicy = Schema<'PolicyOut'>
export type SessionPolicyBody = Schema<'SessionPolicy'>
export const sessionPolicyApi = {
  get: () => api.get<SessionPolicy>('/session-policy'),
  put: (body: SessionPolicyBody, version: number) =>
    api.put<SessionPolicy>('/session-policy', body, { headers: { 'If-Match': `"${version}"` } }),
  // The server's own answer to whether saving this would loosen the policy; saves nothing.
  loosens: (body: SessionPolicyBody, version: number) =>
    api.put<Schema<'LooseningOut'>>('/session-policy', body, {
      params: { dry_run: true },
      headers: { 'If-Match': `"${version}"` },
    }),
}

// Single sign-on settings. The client secret is sent on a save and never comes back.
export type SsoSettings = Schema<'SsoSettingsOut'> & {
  sync_enabled?: boolean
  directory_id_claim?: string
}
export type SsoSettingsBody = Schema<'SsoSettingsIn'>
export const ssoApi = {
  get: () => api.get<SsoSettings>('/auth/sso/settings'),
  put: (body: SsoSettingsBody, version: number) =>
    api.put<SsoSettings>('/auth/sso/settings', body, { headers: { 'If-Match': `"${version}"` } }),
}

/** Directory sync status. `token` is present only in the response that minted it. */
export type DirectorySync = {
  sync_enabled: boolean
  directory_id_claim: string
  last_push: string | null
  token_expires_at: string | null
  /** while sync is off: when its token's first unused-token reminder would come */
  first_reminder_at?: string | null
  failed_authentications: number
  last_manager_refusals: string[]
  skipped_joins: number
  /** pushes refused for a username or email in use, waiting for a link on Team & access */
  pending_links: number
  broken_lines: { external_id: string; on: string }[]
  mapping_note: string | null
  role_refusals: string[]
  scim_path: string
  token?: string | null
}
export const directorySyncApi = {
  get: () => api.get<DirectorySync>('/auth/sso/sync'),
  save: (directory_id_claim: string, mint = false) =>
    api.post<DirectorySync>('/auth/sso/sync', { directory_id_claim, mint }),
  mapping: () => api.get<DirectoryMapping>('/auth/sso/mapping'),
  saveMapping: (
    body: { group_roles: { group: string; role_id: string }[]; team_lines: TeamLine[] },
    version: number,
    dryRun = false,
  ) =>
    api.post<MappingEffect>('/auth/sso/mapping', body, {
      params: dryRun ? { dry_run: true } : undefined,
      headers: { 'If-Match': `"${version}"` },
    }),
}

export type PushedGroup = { id: string; external_id: string; display_name: string }
export type TeamLine = { group: string; team_id: string }
export type DirectoryMapping = {
  group_roles: { group: string; role_id: string }[]
  team_lines: TeamLine[]
  groups: PushedGroup[]
  version: number
  mapping_author: string | null
}
export type MappingEffect = {
  roles_rise: number
  roles_fall: number
  roles_default: number
  memberships_added: number
  memberships_removed: number
  applied: boolean
  version: number
}

// The shipped breached-password list and what an administrator has imported onto it.
export type BreachedListStatus = Schema<'ListStatus'>
export type BreachedListImport = Schema<'ImportResult'>
export const breachedListApi = {
  get: () => api.get<BreachedListStatus>('/session-policy/breached-list'),
  import: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return api.post<BreachedListImport>('/session-policy/breached-list', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0,
    })
  },
}

// Vigil's known-exploited catalogs: CISA's KEV (#5914), those added beside it (#7366) and This site (#7368).
export type KevStatus = Schema<'KevStatus'>
export type KevCatalog = Schema<'KevCatalog'>
// What each catalog is worth at this site (#7370): counts only.
export type KevPerCatalog = Schema<'KevPerCatalog'>
// One CVE's add on This site's list, with its removal if any (core.kev._site_view).
export type KevSiteEntry = {
  cve: string
  added_by: string | null
  added_by_kind: 'person' | 'agent'
  run_id?: string | null
  agent_id?: string | null
  added_at: string
  reason: string
  source: { kind: string; id?: string; text?: string }
  removed: { by: string | null; at: string; why: string } | null
}
export type KevSiteSourceKind = Schema<'SiteAdd'>['source_kind']
// One CVE's state (core.reporting.kev_cve.state); host names only with findings.read.
export type KevCveSource = {
  source: string
  label: string
  unverified?: string
  not_checked?: string
  read_at?: string
  hosts?: number
  set_aside?: number
  host_names?: string[]
  set_aside_hosts?: { host: string; state: string }[]
}
export type KevCveState = {
  cve: string
  listed: 'acting' | 'held' | 'not listed'
  catalogs: { name: string; date?: string | null; status: string }[]
  this_site: Omit<KevSiteEntry, 'cve'> | null
  sources: KevCveSource[]
  no_source: string | null
  rule: { named: boolean | null; not_checked?: string }
  hunt: {
    not_checked?: string
    by_reason?: Record<string, number>
    hosts?: { host: string; state: string; result?: { outcome: string; link: string | null } | null }[]
  }
  host_names: boolean
  needs?: string
}
const multipart = { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 0 }
const fileForm = (file: File) => {
  const form = new FormData()
  form.append('file', file)
  return form
}
const catalog = (name: string) => `/kev/catalogs/${encodeURIComponent(name)}`
export const kevApi = {
  get: () => api.get<KevStatus>('/kev'),
  upload: (file: File) => api.post<KevStatus>('/kev', fileForm(file), multipart),
  returnToShipped: () => api.delete<KevStatus>('/kev'),
  setDownload: (enabled: boolean) => api.put<KevStatus>('/kev/download', { enabled }),
  setAddress: (url: string) => api.put<KevStatus>('/kev/address', { url }),
  resetAddress: () => api.delete<KevStatus>('/kev/address'),
  addCatalog: (name: string, file: File | null, url: string) => {
    const form = file ? fileForm(file) : new FormData()
    form.append('name', name)
    if (url) form.append('url', url)
    return api.post<KevStatus>('/kev/catalogs', form, multipart)
  },
  replaceCatalog: (name: string, file: File) => api.put<KevStatus>(`${catalog(name)}/file`, fileForm(file), multipart),
  setCatalogAddress: (name: string, url: string) => api.put<KevStatus>(`${catalog(name)}/address`, { url }),
  setCatalogDownload: (name: string, enabled: boolean) => api.put<KevStatus>(`${catalog(name)}/download`, { enabled }),
  removeCatalog: (name: string) => api.delete<KevStatus>(catalog(name)),
  site: () => api.get<KevSiteEntry[]>('/kev/site'),
  siteAdd: (body: Schema<'SiteAdd'>) => api.post('/kev/site', body),
  siteRemove: (cve: string, why: string) => api.delete(`/kev/site/${encodeURIComponent(cve)}`, { data: { why } }),
  cve: (cve: string) => api.get<KevCveState>(`/kev/cves/${encodeURIComponent(cve)}`),
  perCatalog: () => api.get<KevPerCatalog>('/kev/per-catalog'),
}

/** The Deployment Survey Vigil keeps for the Day 1 Report's Deployment Hardening section. */
export type DeploymentSurveyStatus = Schema<'SurveyStatus'>
export const deploymentSurveyApi = {
  get: () => api.get<DeploymentSurveyStatus>('/deployment-survey'),
  upload: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return api.post<DeploymentSurveyStatus>('/deployment-survey', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0,
    })
  },
}

/** The factor of a method change: a current code, or a security key's assertion and the challenge it signed. */
export type Factor = { code?: string; assertion?: Record<string, unknown>; challenge?: string }
// The first half of a method-change check: the password, or for a person who signs in only
// through SSO the proof from confirming at the provider.
export type Answer = { password?: string; sso_proof?: string }

// Self-service two-step sign-in (TOTP + recovery codes + security keys) for the signed-in user.
export const mfaApi = {
  setup: () => api.post<Schema<'MFASetupResponse'>>('/auth/mfa/setup'),
  // the first method sends the answer alone; adding the app beside a key also sends that key
  verify: (code: string, answer: Answer, factor: Factor = {}) =>
    api.post<Schema<'RecoveryCodesResponse'>>('/auth/mfa/verify', {
      code,
      ...answer,
      ...factor,
    } satisfies Schema<'MFAVerifyRequest'>),
  regenerateRecoveryCodes: (answer: Answer, factor: Factor) =>
    api.post<Schema<'RecoveryCodesResponse'>>('/auth/mfa/recovery-codes', {
      ...answer,
      ...factor,
    } satisfies Schema<'MFAVerifyRequest'>),
  // axios sends a DELETE body only through `data`
  disable: (answer: Answer, factor: Factor) =>
    api.delete<{ message: string }>('/auth/mfa', {
      data: { ...answer, ...factor } satisfies Schema<'MFAVerifyRequest'>,
    }),
  methods: () => api.get<Schema<'MfaMethod'>[]>('/auth/mfa-methods'),
  // Another person's, read-only, for managers (users.write over the account).
  ofUser: (userId: string) => api.get<Schema<'MfaMethod'>[]>(`/users/${encodeURIComponent(userId)}/mfa-methods`),
}

// Security keys: the browser options for a registration or a check, then the key itself.
export const keysApi = {
  registrationOptions: () => api.post<Schema<'WebAuthnOptions'>>('/auth/mfa/keys/options'),
  assertionOptions: () => api.post<Schema<'WebAuthnOptions'>>('/auth/mfa/keys/assertion-options'),
  // a person with no MFA yet sends the answer alone; the first key then returns recovery codes
  add: (body: Schema<'RegisterKeyRequest'>) => api.post<Schema<'SecurityKeyAdded'>>('/auth/mfa/keys', body),
  remove: (keyId: string, answer: Answer, factor: Factor) =>
    api.delete<{ message: string }>(`/auth/mfa/keys/${encodeURIComponent(keyId)}`, {
      data: { ...answer, ...factor } satisfies Schema<'MFAVerifyRequest'>,
    }),
}

export default api

// An app's request to connect (#4788): what the consent page shows, and the answer.
export interface OAuthRequest {
  client_id: string
  client_name: string | null
  redirect_host: string
  client_id_host: string | null
  loopback_only: boolean
  resource: string
  expires_at: string
}

export const oauthApi = {
  read: (requestId: string) => api.get<OAuthRequest>(`/oauth/authorizations/${encodeURIComponent(requestId)}`),
  // Approve asks "Confirm it's you" first; the answer is the client's redirect, to follow.
  decide: (requestId: string, decision: 'approve' | 'deny') =>
    api.post<{ redirect_to: string }>(`/oauth/authorizations/${encodeURIComponent(requestId)}`, { decision }),
}
