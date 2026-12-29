/* A run's steps, as Watch run and the Ask Vigil dock both draw them: the step model read off the
   run's record, and the cards that show one step each. */
import { useEffect, useState } from 'react'
import { workflowApi } from '../../services/api'
import { Cost } from '../../shared/cost'
import { Icon } from '../../shared/icons'
import { type FailureOwner, type RunKind as AgentRunKind } from '../../shared/sharedFacts.generated'
import { kindWords, ownerWords } from '../../shared/failureWords'
import { runEnding } from '../../shared/runEnding'
import { UtcTime } from '../../shared/UtcTime'
import {
  callFailure, callLine, callOwner, countOf, exitCodeOf, fmtDuration, moveWord, recordOf, shownStatus,
  type CallFailure, type FrameInput, type HuntView, type InvestigateDecisionView, type ModelAttempt, type ModelRow, type RecordedCall, type RootCauseEntry, type WfRunDetail,
} from './runRead'
import { Prose } from './WatchPanels'

/** What each kind of run is reduced to: one row per decision. `calls` is null when
 *  the record cannot say which calls followed (an older agent service). */
export interface Step {
  key: string
  /** The ledger iteration the panels read as of; an investigate step is its own number. */
  iteration: number
  /** The number the player shows, in the unit the run's step limit counts; its position when absent. */
  number?: number
  action: string
  worker: string | null
  at: string | null
  cost: number | null
  thoughtMs: number | null
  /** The model calls before the step, every role's, one row each; empty where the record has none. */
  models: ModelRow[]
  rationale: string
  calls: CallRow[] | null
  /** A root-cause entry draws its own body in place of the call trace and the model text. */
  entry?: RootCauseEntry
}
export interface CallRow {
  tool: string
  length: number | null
  rows?: number
  durationMs: number | null
  failure: CallFailure | null
  /** Whose the failure is, only where the ledger recorded it: null shows no attribution. */
  owner: FailureOwner | null
  /** The record says neither that the call failed nor that it did not: never shown as done. */
  unrecorded?: boolean
  /** The exit code a shell tool's command reported, when the journaled result says one: the
   *  call succeeded, the command it ran may still have failed. Null when the record says none. */
  exitCode: number | null
}
export type Mark = 'done' | 'failed' | 'running' | 'warn' | 'caution' | 'paused' | 'stopped' | 'pending'
/** Why the run is not working right now, though its steps may be on screen. */
export interface Halt { kind: 'needs_you' | 'paused' | 'failed' | 'cancelled' | 'rejected'; reason: string }
export const HUNT_LIKE_RUN_KINDS = ['hunt', 'adjudicate']

/** What the run is stopped on, if it is. A person's question outranks a pause; a dead run outranks both. */
export function haltOf(d: WfRunDetail): Halt | null {
  const ending = runEnding(d.status, recordOf(d), d)
  const cause = ending?.cause ?? null
  if (shownStatus(d) === 'rejected') return { kind: 'rejected', reason: d.error || d.reason || '' }
  // The record's ending outranks a row that says completed: a run its record stopped or failed is halted, not done.
  const recorded = ending?.from === 'record' && d.status === 'completed' && (ending.kind === 'stop' || ending.kind === 'fault')
    ? (ending.kind === 'stop' ? 'cancelled' : 'failed') : null
  const dead = d.status === 'failed' || d.status === 'cancelled' ? d.status : recorded
  if (dead) return { kind: dead, reason: cause ? cause.badge : d.error || d.hunt?.reason || d.reason || '' }
  if (d.hunt?.open_checkpoint) return { kind: 'needs_you', reason: '' }
  if (d.status === 'paused' || d.hunt?.status === 'parked') return { kind: 'paused', reason: d.hunt?.reason || d.reason || '' }
  return null
}
export const haltCaption = (h: Halt) =>
  h.kind === 'needs_you' ? 'Stopped · needs you'
    : h.kind === 'paused' ? (h.reason ? `Paused · ${h.reason}` : 'Paused')
    : h.kind === 'rejected' ? h.reason || 'A person rejected a step.'
    : h.kind === 'failed' ? `Failed${h.reason ? ` · ${h.reason}` : ''}`
    : `Stopped · ${h.reason || h.kind}`
export const HALT_MARK: Record<Halt['kind'], Mark> = { needs_you: 'warn', paused: 'paused', failed: 'failed', cancelled: 'stopped', rejected: 'stopped' }

/** Ledger order: the projection sends moves newest-first. */
export function huntSteps(hunt: HuntView): Step[] {
  const calls = hunt.calls ?? []
  // calls only carry an iteration once the agent service stamps it
  const tied = calls.length === 0 || calls.some((c) => c.iteration !== undefined)
  return [...(hunt.moves ?? [])].reverse().map((m) => ({
    key: m.decision_id,
    iteration: m.iteration,
    // a hunt's step is a turn of its lead, which is what Limits counts against max_iterations
    number: m.iteration,
    action: m.action,
    worker: m.worker_agent_id ?? null,
    at: m.created_at ?? null,
    cost: m.cost_usd ?? null,
    thoughtMs: m.duration_ms ?? null,
    models: m.models ?? [],
    rationale: m.rationale,
    calls: tied
      ? calls.filter((c) => c.iteration === m.iteration)
          .map((c) => ({ tool: c.tool, length: c.result_length, durationMs: c.duration_ms ?? null, failure: c.failed ?? null, owner: callOwner(c), unrecorded: c.failed === undefined, exitCode: c.exit_code ?? null, ...(c.rows === undefined ? {} : { rows: c.rows }) }))
      : null,
  }))
}

export function investigateSteps(decisions: InvestigateDecisionView[]): Step[] {
  return decisions.map((d) => ({
    key: String(d.iteration),
    iteration: d.iteration,
    action: d.action,
    worker: d.worker ?? null,
    at: d.at ?? null,
    cost: d.cost_usd,
    thoughtMs: d.duration_ms ?? null,
    models: d.models ?? [],
    rationale: d.rationale,
    calls: d.calls.map((call) => {
      const rec = (typeof call === 'object' && call !== null ? call : {}) as { result?: unknown; duration_ms?: unknown }
      const failure = callFailure(call)
      const rows = countOf(call)
      return {
        tool: callLine(call).tool,
        length: typeof rec.result === 'string' ? rec.result.length : null,
        durationMs: typeof rec.duration_ms === 'number' ? rec.duration_ms : null,
        failure: failure ?? null,
        owner: callOwner(call),
        unrecorded: failure === undefined,
        exitCode: exitCodeOf(call),
        ...(rows === undefined ? {} : { rows }),
      }
    }),
  }))
}

/** What a step's model calls cost, where any was priced. */
const pricedSum = (models: ModelRow[]): number | null => {
  const priced = models.map((m) => m.cost_usd).filter((c): c is number => c !== null)
  return priced.length === 0 ? null : priced.reduce((sum, c) => sum + c, 0)
}

/** One step per ledger entry. A failed search carries its failure on its one call, so markOf marks it. */
export function rootCauseSteps(entries: RootCauseEntry[]): Step[] {
  return entries.map((entry, i) => ({
    key: String(i),
    iteration: i,
    action: entry.kind === 'step' ? 'record' : entry.kind,
    worker: null,
    at: entry.recorded_at || null,
    cost: pricedSum(entry.models ?? []),
    thoughtMs: null,
    models: entry.models ?? [],
    rationale: '',
    // a failed search with no kind recorded: nothing typed it, so it is undetermined (a possible gap)
    calls: entry.kind === 'search'
      ? [{ tool: entry.tool, length: null, rows: entry.rows, durationMs: null, failure: entry.failed ? (entry.failure ?? 'undetermined') : null, owner: null, exitCode: null }]
      : [],
    entry,
  }))
}

/** The step's own mark, the worst of its calls: a call that failed fails the step; a call that
 *  timed out, or ran a command that reported failure, only cautions it. A step whose record says
 *  which calls followed but none of them failed is done, whatever kind of run drew it. */
export function stepMark(step: Step): Mark {
  if (step.calls === null) return 'done'
  // a root-cause search is its one call, so any failure of it, a timeout too, fails the step
  if (step.entry && step.calls.some((c) => c.failure !== null)) return 'failed'
  let caution = false
  for (const call of step.calls) {
    if (call.failure !== null && call.failure !== 'timeout') return 'failed'
    // a call whose record does not say how it went is never done
    if (call.unrecorded || call.failure === 'timeout' || (call.failure === null && call.exitCode !== null && call.exitCode !== 0)) caution = true
  }
  return caution ? 'caution' : 'done'
}

/** No status is stored per decision, so the mark comes from where the cursor is. A run that
 *  has stopped marks its newest step, and that wins; a live newest step is still running.
 *  Otherwise the step's mark is the aggregate of its calls (#5711). */
export function markOf(i: number, cursor: number, step: Step, newest: boolean, live: boolean, halt: Halt | null): Mark {
  if (i > cursor) return 'pending'
  if (newest && halt) return HALT_MARK[halt.kind]
  if (live && newest) return 'running'
  return stepMark(step)
}

const MARK_LABEL: Record<Mark, string> = { done: 'Done', failed: 'Failed', running: 'Working on it', warn: 'Needs you', caution: 'Some calls had trouble', paused: 'Paused', stopped: 'Stopped', pending: 'Not started' }

export function StepMark({ mark }: { mark: Mark }) {
  return (
    <span role="img" aria-label={MARK_LABEL[mark]} title={MARK_LABEL[mark]} className="inline-flex shrink-0 w-[18px] h-[18px] pt-px">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true" className="block">
        {mark === 'pending' && <circle cx="12" cy="12" r="9" stroke="var(--tx3)" strokeWidth="2" strokeDasharray="2.6 3.4" />}
        {mark === 'running' && (
          <>
            <circle cx="12" cy="12" r="9" stroke="var(--ln2)" strokeWidth="2" />
            <circle
              cx="12" cy="12" r="9" stroke="var(--ac)" strokeWidth="2.2" strokeLinecap="round" strokeDasharray="36 60"
              style={{ transformBox: 'fill-box', transformOrigin: 'center', animation: 'vg-spin 1.1s linear infinite' }}
            />
          </>
        )}
        {mark === 'done' && (
          <>
            <circle cx="12" cy="12" r="9" fill="var(--good)" fillOpacity="0.14" stroke="var(--good)" strokeWidth="2" />
            <path d="M7.8 12.4l2.9 2.9 5.6-5.8" stroke="var(--good)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )}
        {(mark === 'warn' || mark === 'caution') && (
          <>
            <circle cx="12" cy="12" r="9" fill="var(--fair)" fillOpacity="0.14" stroke="var(--fair)" strokeWidth="2" />
            <path d="M12 7.6v5.4M12 16.3v.1" stroke="var(--fair)" strokeWidth="2.4" strokeLinecap="round" />
          </>
        )}
        {mark === 'paused' && (
          <>
            <circle cx="12" cy="12" r="9" fill="var(--fair)" fillOpacity="0.14" stroke="var(--fair)" strokeWidth="2" />
            <path d="M10 8.6v6.8M14 8.6v6.8" stroke="var(--fair)" strokeWidth="2.2" strokeLinecap="round" />
          </>
        )}
        {mark === 'stopped' && (
          <>
            <circle cx="12" cy="12" r="9" fill="var(--tx3)" fillOpacity="0.14" stroke="var(--tx3)" strokeWidth="2" />
            <rect x="9" y="9" width="6" height="6" rx="1" fill="var(--tx3)" />
          </>
        )}
        {mark === 'failed' && (
          <>
            <circle cx="12" cy="12" r="9" fill="var(--poor)" fillOpacity="0.14" stroke="var(--poor)" strokeWidth="2" />
            <path d="M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6" stroke="var(--poor)" strokeWidth="2.2" strokeLinecap="round" />
          </>
        )}
      </svg>
    </span>
  )
}

export function CallLine({ call }: { call: CallRow }) {
  // a timeout is a gap in what could be answered, not a defect in the call; a command the
  // tool ran that reported failure is the same: the call itself is ok, only what it ran failed
  const command = call.failure === null && call.exitCode !== null && call.exitCode !== 0
  const unrecorded = call.unrecorded === true && call.failure === null
  const color = call.failure === null && !command && !unrecorded ? 'var(--good)' : call.failure === 'timeout' || command ? 'var(--fair)' : 'var(--poor)'
  const rows = call.rows === undefined || call.failure !== null ? null : `${call.rows.toLocaleString()} row${call.rows === 1 ? '' : 's'}`
  const meta = [rows, call.length === null ? null : `${call.length.toLocaleString()} chars`, call.durationMs === null ? null : fmtDuration(call.durationMs)]
  return (
    <span className="flex items-start gap-2 text-[12px] leading-[1.45] text-[var(--tx1)]">
      <span className="inline-flex shrink-0 pt-0.5" style={{ color }}><Icon name={command || unrecorded ? 'alert' : call.failure === null ? 'check' : 'close'} size={12} /></span>
      <span className="min-w-0 break-words">
        <span className="font-mono">{call.tool}</span>
        {meta.filter(Boolean).map((m) => <span key={m} className="text-[var(--tx2)]"> · {m}</span>)}
        {/* a timeout is no answer in time, not a failure of the call; the owner only where recorded */}
        {call.failure !== null && <span style={{ color }}> · {[call.failure === 'timeout' ? null : 'failed', kindWords(call.failure, call.durationMs), ownerWords(call.owner)].filter(Boolean).join(' · ')}</span>}
        {command && <span style={{ color }}> · exit {call.exitCode}</span>}
        {unrecorded && <span style={{ color }}> · not recorded</span>}
      </span>
    </span>
  )
}

const attemptWord = (a: ModelAttempt) => a.outcome === 'ok' ? 'ok' : a.outcome === 'empty' ? 'empty reply' : a.status !== undefined ? String(a.status) : 'failed'

const PART_CHARS = 280
const PART_LINES = 4

/** One labelled part of a call's input, mono and as sent; a long one shows its first lines until opened. */
function InputPart({ label, text }: { label: string; text: string }) {
  const [open, setOpen] = useState(false)
  const long = text.length > PART_CHARS || text.split('\n').length > PART_LINES
  return (
    <div className="flex flex-col gap-0.5 min-w-0">
      <span className="text-[11px] uppercase tracking-[0.06em] text-[var(--tx2)]">{label}</span>
      <div className={`p-2 rounded-[10px] bg-[var(--bg2)] ${long && open ? 'max-h-[360px] overflow-y-auto' : ''}`}>
        <pre className={`m-0 font-mono text-[11px] leading-[1.45] text-[var(--tx1)] whitespace-pre-wrap break-words ${long && !open ? 'line-clamp-4' : ''}`}>{text}</pre>
      </div>
      {long && (
        <button
          type="button" aria-expanded={open} onClick={() => setOpen(!open)}
          className="self-start p-0 bg-transparent text-[11px] font-semibold text-[var(--ac)] cursor-pointer"
        >{open ? 'Show less' : 'Show all'}</button>
      )}
    </div>
  )
}

/** What the model was given on one frame, read when opened: its parts, or the reason none are shown. */
function FrameParts({ runId, model }: { runId: string; model: ModelRow }) {
  const [frame, setFrame] = useState<FrameInput | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    let cancelled = false
    workflowApi.getFrame(runId, model.frame_seq as number, model.ledger)
      .then((res) => !cancelled && setFrame(res.data as FrameInput))
      .catch((e) => !cancelled && setError(e?.response?.data?.detail || 'Could not read this input'))
    return () => { cancelled = true }
  }, [runId, model.frame_seq, model.ledger])
  const note = error ?? (frame === null ? 'Loading input…'
    : frame.state === 'recorded_before_masking' ? 'Input recorded before masking; not shown.'
    : frame.state === 'not_held' ? 'Input not held.'
    : null)
  return (
    <div className="flex flex-col gap-1.5 min-w-0 pl-5">
      {note !== null && <span className="text-[12px] text-[var(--tx2)]">{note}</span>}
      {frame?.state === 'shown' && frame.parts?.map((part) => <InputPart key={part.key} label={part.label} text={part.text} />)}
    </div>
  )
}

/** One model call above the tool rows, in CallLine's look: its role and model, how it ended, its time,
 *  tokens (or that none were reported), each request when it took more than one, and the provider's
 *  words when it failed. The cost only where `cost` is set: Watch run, never the chat dock. `runId`
 *  opens the call's input from its row, Watch run's alone: a chat's input is its owner's. */
export function ModelLine({ model, cost = false, runId }: { model: ModelRow; cost?: boolean; runId?: string }) {
  const [open, setOpen] = useState(false)
  const opens = runId !== undefined && model.frame_seq !== undefined
  const toggle = opens && (
    <button
      type="button" aria-expanded={open} onClick={() => setOpen(!open)}
      className="ml-1.5 p-0 bg-transparent text-[11px] font-semibold text-[var(--ac)] cursor-pointer align-baseline"
    >{open ? 'Hide input' : 'Input'}</button>
  )
  return (
    <span className="flex flex-col gap-1.5 min-w-0">
      <ModelFacts model={model} cost={cost} after={toggle} />
      {opens && open && <FrameParts runId={runId} model={model} />}
    </span>
  )
}

function ModelFacts({ model, cost, after }: { model: ModelRow; cost: boolean; after: React.ReactNode }) {
  const who = (
    <>
      <span className="font-semibold">{model.role}</span><span className="font-mono text-[var(--tx2)]"> · {model.model_id}</span>
      {model.fallback_from && (
        <span className="text-[var(--fair)]" title="The gateway fell back to the assignment's fallback model">
          {' '}via {model.served_via} · fallback for <span className="font-mono">{model.fallback_from}</span>
        </span>
      )}
    </>
  )
  if (model.outcome === 'unrecorded' || model.outcome === 'no_outcome') {
    const cut = model.outcome === 'no_outcome'
    return (
      <span className="flex items-start gap-2 text-[12px] leading-[1.45] text-[var(--tx1)]">
        <span className="inline-flex shrink-0 pt-0.5" style={{ color: cut ? 'var(--fair)' : 'var(--tx3)' }}><Icon name="alert" size={12} /></span>
        <span className="min-w-0 break-words">
          {who}
          <span style={{ color: cut ? 'var(--fair)' : 'var(--tx2)' }}> · {cut ? 'no outcome recorded' : 'no model status recorded'}</span>
          {after}
        </span>
      </span>
    )
  }
  const failed = model.outcome === 'failed'
  const color = failed ? 'var(--poor)' : 'var(--good)'
  const tokens = model.tokens === null ? 'tokens not reported' : `${model.tokens.input.toLocaleString()} in · ${model.tokens.output.toLocaleString()} out tokens`
  const meta = [model.duration_ms === undefined ? null : fmtDuration(model.duration_ms), tokens]
  const attempts = model.attempts ?? []
  return (
    <span className="flex items-start gap-2 text-[12px] leading-[1.45] text-[var(--tx1)]">
      <span className="inline-flex shrink-0 pt-0.5" style={{ color }}><Icon name={failed ? 'close' : 'check'} size={12} /></span>
      <span className="min-w-0 break-words">
        {who}
        <span style={{ color }}> · {failed ? 'failed' : 'ok'}</span>
        {meta.filter(Boolean).map((m) => <span key={m} className="text-[var(--tx2)]"> · {m}</span>)}
        {cost && (
          <span className="text-[var(--tx2)]"> · {model.tokens === null ? 'cost unknown' : <Cost usd={model.cost_usd} digits={4} />}</span>
        )}
        {model.retries > 0 && (
          <span className="text-[var(--fair)]"> · {attempts.length} attempts <span className="font-mono">({attempts.map(attemptWord).join(' → ')})</span></span>
        )}
        {after}
        {failed && model.error && <span className="block font-mono text-[11px]" style={{ color }}>{model.error}</span>}
      </span>
    </span>
  )
}

// The agent's run kinds (RUN_KINDS in services/agent/contracts/facts.json: a kind added there fails the
// typecheck until it has a label), then the router's callers, which are not run kinds.
const RUN_KIND_LABEL: Record<AgentRunKind, string> = {
  investigate: 'Investigations', hunt: 'Hunts', chat: 'Chat', compose: 'Compose', root_cause: 'Root cause',
  adjudicate: 'Adjudication', wide_hunt: 'Wide hunts', tally: 'Tally', subagent: 'Sub-agents',
}
export const CALLER_LABEL: Record<string, string> = {
  ...RUN_KIND_LABEL,
  triage: 'Triage', ai_insights: 'AI insights', condense: 'Condense', hunt_claim: 'Hunt claims',
  skill_test: 'Skill tests', detection_drafting: 'Detection drafting', agent_generator: 'Agent generator',
  workflow_generator: 'Workflow generator', skill_generator: 'Skill generator', integration_generator: 'Integration generator',
  replay: 'Investigation replay', use_case_check: 'Use case check', not_recorded: 'Not recorded',
}
export const callerLabel = (c: string) => CALLER_LABEL[c] ?? c

/** A recorded call in ModelLine's shape: who made it, its model, its requests, its error. Tokens
 *  are null when the provider reported no usage, as ModelLine reads them. */
export function modelRow(c: RecordedCall): ModelRow {
  const timed = c.attempts.filter((a) => typeof a.duration_ms === 'number')
  return {
    role: callerLabel(c.caller),
    model_id: c.model,
    outcome: c.outcome === 'ok' ? 'ok' : c.outcome === 'not_recorded' ? 'unrecorded' : 'failed',
    duration_ms: timed.length ? timed.reduce((n, a) => n + (a.duration_ms ?? 0), 0) : undefined,
    tokens: c.usage_reported === false ? null : { input: c.input_tokens, output: c.output_tokens },
    cost_usd: c.cost_usd,
    retries: Math.max(0, c.attempts.length - 1),
    attempts: c.attempts,
    error: c.outcome === 'stopped' ? `stopped before an answer${c.error ? ` · ${c.error}` : ''}` : c.error ?? undefined,
  }
}

/** What a root-cause entry says for itself. Nothing here is a rationale: the trace journals none. */
export function EntryBody({ entry, call }: { entry: RootCauseEntry; call: CallRow | undefined }) {
  const prose = 'text-[12px] leading-[1.4] text-[var(--tx1)]'
  switch (entry.kind) {
    case 'search':
      return (
        <>
          {call && <CallLine call={call} />}
          {entry.args !== '' && <Prose text={entry.args} className={`font-mono ${prose}`} />}
        </>
      )
    case 'step':
      return (
        <>
          <Prose text={`Recorded ${entry.step_id} · ${entry.event}`} className={prose} />
          {entry.who !== '' && <span className="text-[11px] text-[var(--tx2)] break-words">{entry.who}</span>}
          {entry.cause_id !== null && <span className="text-[11px] text-[var(--tx2)] break-words">caused by {entry.cause_id}</span>}
        </>
      )
    case 'notice':
      return <Prose text={entry.text} className={prose} />
    default: {
      const never: never = entry
      return never
    }
  }
}

/** What the collapsed card says about the calls, when they were not all ok: which share failed,
 *  with timeouts and failed commands named as what they are. Null when the record says none,
 *  or every call was ok. */
export function callSummary(calls: CallRow[]): string | null {
  const failed = calls.filter((c) => c.failure !== null && c.failure !== 'timeout').length
  const timeouts = calls.filter((c) => c.failure === 'timeout').length
  const commands = calls.filter((c) => c.failure === null && c.exitCode !== null && c.exitCode !== 0).length
  const unrecorded = calls.filter((c) => c.unrecorded && c.failure === null).length
  const parts = [
    failed > 0 ? `${failed} of ${calls.length} call${calls.length === 1 ? '' : 's'} failed` : null,
    timeouts > 0 ? `${timeouts} timed out` : null,
    commands > 0 ? `${commands} failed command${commands === 1 ? '' : 's'}` : null,
    unrecorded > 0 ? `${unrecorded} not recorded` : null,
  ].filter(Boolean)
  return parts.length > 0 ? parts.join(' · ') : null
}

export function Trace({ step, open, onToggle, cost = false, runId }: { step: Step; open: boolean; onToggle: () => void; cost?: boolean; runId?: string }) {
  const n = step.calls?.length ?? 0
  // "Thought for Ns" when the record has the lead's time, else the call count; a step whose
  // calls were not all ok says so here, collapsed, rather than only in the call rows (#5711);
  // a step with only its model call still opens: the call that failed before any tool ran
  const summary = step.calls === null ? null : callSummary(step.calls)
  const label = step.thoughtMs !== null ? `Thought for ${fmtDuration(step.thoughtMs)}` : n > 0 ? `${n} call${n === 1 ? '' : 's'}` : step.models.length > 1 ? `${step.models.length} model calls` : step.models.length === 1 ? 'Model call' : null
  if (label === null) return null
  return (
    <>
      <button
        type="button" aria-expanded={open} onClick={onToggle} title={summary ? `${label} · ${summary}` : undefined}
        className="self-start max-w-full inline-flex items-center gap-1.5 h-[22px] pr-1 rounded-md text-[12px] font-semibold text-[var(--tx2)] hover:text-[var(--tx0)] bg-transparent cursor-pointer"
      >
        <span className="inline-flex shrink-0 text-[var(--tx3)]"><Icon name="sparkle" size={12} /></span>
        <span className="min-w-0 truncate">{label}</span>
        {summary && <span className="min-w-0 shrink-[9] truncate">· {summary}</span>}
        <span className="inline-flex shrink-0 transition-transform" style={{ transform: open ? 'rotate(90deg)' : 'none' }}><Icon name="chevR" size={12} /></span>
      </button>
      {open && (
        <div className="flex flex-col gap-1.5 ml-1.5 py-0.5 pl-3 border-l border-[var(--ln1)]">
          {step.models.map((m, at) => <ModelLine key={at} model={m} cost={cost} runId={runId} />)}
          {step.calls === null && <span className="text-[12px] text-[var(--tx2)]">Which calls followed isn’t recorded for this run.</span>}
          {step.calls?.length === 0 && <span className="text-[12px] text-[var(--tx2)]">No calls followed.</span>}
          {step.calls?.map((call, at) => <CallLine key={at} call={call} />)}
        </div>
      )}
    </>
  )
}

export function Words({ label, text }: { label: string; text: string }) {
  return <Prose label={label} text={text} className="text-[12px] leading-[1.4] text-[var(--tx1)]" />
}

/** `cost` shows dollar figures, Watch run's alone: no case surface, the chat dock included, shows one (#3287). */
export function StepCard({ step, i, mark, error, selected, open, onPick, onToggle, cardRef, cost = false, runId }: {
  step: Step; i: number; mark: Mark; error: string | null; selected: boolean; open: boolean
  onPick: () => void; onToggle: () => void; cardRef: (el: HTMLDivElement | null) => void; cost?: boolean; runId?: string
}) {
  const shown = mark !== 'pending'
  return (
    <div
      ref={cardRef}
      className="flex gap-2.5 items-start px-3 py-2.5 rounded-[12px] border transition-colors"
      style={{ borderColor: selected ? 'var(--ac)' : 'var(--ln0)', background: selected ? 'var(--ac-bg)' : 'var(--bg1)' }}
    >
      <StepMark mark={mark} />
      <div className="flex flex-col gap-[5px] min-w-0 grow">
        <button
          type="button" onClick={onPick} title={`Go to step ${step.number ?? i + 1}`}
          className="flex items-baseline gap-2 w-full p-0 bg-transparent text-left cursor-pointer"
          style={{ opacity: mark === 'pending' ? 0.5 : 1 }}
        >
          <span className="text-[12px] font-bold text-[var(--tx0)] shrink-0">{moveWord(step.action)}</span>
          {step.worker && <span className="font-mono text-[11px] text-[var(--tx2)] truncate min-w-0">{step.worker}</span>}
          <span className="ml-auto flex items-baseline gap-2 shrink-0 text-[11px] text-[var(--tx3)]">
            {cost && step.cost !== null && <Cost usd={step.cost} digits={3} />}
            {step.at && <UtcTime className="font-mono" at={step.at} fallback="" utc />}
          </span>
        </button>
        {shown && step.entry && <EntryBody entry={step.entry} call={step.calls?.[0]} />}
        {shown && step.entry && step.models.map((m, at) => <ModelLine key={at} model={m} cost={cost} runId={runId} />)}
        {shown && !step.entry && mark === 'running' && step.calls?.length === 0 && (
          <span className="text-[12px] font-semibold text-[var(--tx2)]">Working on it…</span>
        )}
        {shown && !step.entry && <Trace step={step} open={open} onToggle={onToggle} cost={cost} runId={runId} />}
        {shown && !step.entry && (
          <>
            {/* the run's error can stand in for the rationale; it is never the model's words */}
            {/* a step whose model said nothing before acting shows no empty label */}
            {step.rationale !== '' && !(error && step.rationale === error) && <Words label="model text" text={step.rationale} />}
            {error && <Words label="error" text={error} />}
          </>
        )}
      </div>
    </div>
  )
}

export type RunKind = 'hunt' | 'investigate' | 'root_cause' | 'wide_hunt' | 'playbook'

/** The kind the definition declared, which the run row records at start, before any projection exists. */
export function runKindOf(d: WfRunDetail): RunKind {
  const recorded = d.trigger_context?.run_kind ?? (d.projection as { run_kind?: unknown } | null | undefined)?.run_kind
  return typeof recorded === 'string' && HUNT_LIKE_RUN_KINDS.includes(recorded) ? 'hunt'
    : recorded === 'investigate' ? 'investigate' : recorded === 'root_cause' ? 'root_cause' : recorded === 'wide_hunt' ? 'wide_hunt' : d.hunt ? 'hunt' : 'playbook'
}
