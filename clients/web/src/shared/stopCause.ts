/* Why a run stopped, and the one thing to do next. The agent layer names the cause where a model
   call failed, a hunt had nothing left to hunt or a run was stopped; every surface reads the words and the action from this table. */

import { isStopCause, type StopCause } from './sharedFacts.generated'

const NEW_RUN = { label: 'Start a new run', to: '/workflows' }

interface StopEntry {
  /** The outcome badge's word. */
  badge: string
  sentence: string
  action: { label: string; to: string }
}

/** One entry per cause in services/agent/contracts/facts.json: a cause added there fails the typecheck until it has one. */
const STOP_CAUSES: Record<StopCause, StopEntry> = {
  rate_limited: {
    badge: 'rate limited',
    sentence: 'The model provider rate limited this run, so it stopped.',
    action: NEW_RUN,
  },
  provider_auth_refused: {
    badge: 'key refused',
    sentence: 'The model provider refused the API key this run used.',
    action: { label: 'Check provider keys', to: '/settings?section=ai-config&tab=keys' },
  },
  model_unavailable: {
    badge: 'model unavailable',
    sentence: 'The model this run uses did not answer or is not available.',
    action: NEW_RUN,
  },
  gateway_budget_refused: {
    badge: 'gateway budget',
    sentence: 'The AI gateway refused the call because its spending limit is used up.',
    action: { label: 'Review the spending limit', to: '/settings?section=ai-config&tab=budgets' },
  },
  output_truncated: {
    badge: 'output cut off',
    sentence: 'The model reached its output limit before it finished answering, so what it wrote is incomplete.',
    action: { label: 'Review the model for this agent', to: '/settings?section=ai-config&tab=assignment' },
  },
  content_filtered: {
    badge: 'content filtered',
    sentence: 'The model provider’s content filter cut the answer off before the model finished it, so it is incomplete.',
    action: { label: 'Review the model for this agent', to: '/settings?section=ai-config&tab=assignment' },
  },
  nothing_left_to_hunt: {
    badge: 'nothing to hunt',
    sentence: 'Every subject this hunt was given was refused, and it had no hypotheses of its own, so it did no hunting.',
    action: { label: 'Fix or remove the subjects', to: '/workflows' },
  },
  operator_stop: {
    badge: 'operator stop',
    sentence: 'A person or the system stopped this run before it finished.',
    action: NEW_RUN,
  },
  containment: {
    badge: 'contained',
    sentence: 'This run was ended at once because keys were rotated in an emergency or a backup was restored.',
    action: NEW_RUN,
  },
  no_worker: {
    badge: 'no worker',
    sentence: 'No worker took this run in time, though workers were running, so it was ended.',
    action: { label: 'Check the agent service', to: '/health' },
  },
  runtime_backstop: {
    badge: 'runtime limit',
    sentence: 'This run kept going past its runtime limit and its worker did not stop it, so it was ended.',
    action: { label: 'Check the agent service', to: '/health' },
  },
  parent_ended: {
    badge: 'parent ended',
    sentence: 'The run that started this one ended first, so this one was ended with it and never finished.',
    action: NEW_RUN,
  },
  unknown: {
    badge: 'model error',
    sentence: 'A model call failed and Vigil could not tell why.',
    action: NEW_RUN,
  },
}

/** A raw word from the record, cut at 40 for display. */
export const shortRaw = (raw: string) => (raw.length > 40 ? `${raw.slice(0, 40)}…` : raw)

/** A stop cause as read: the table's entry, or an unrecognised one carrying its raw word. */
export interface StopRead extends StopEntry {
  /** What the record said. */
  raw: string
  /** False for a word this build has no entry for, from a newer agent. */
  known: boolean
}

/** Null reads as today: a run a model call did not stop, or one that ended before causes were recorded.
 *  A word this build has no entry for is shown as unrecognised with its raw value, never as a model
 *  error: `unknown` is a cause the agent named, and this is not that. */
export function stopCauseOf(raw: unknown): StopRead | null {
  if (typeof raw !== 'string' || raw === '') return null
  if (isStopCause(raw)) return { ...STOP_CAUSES[raw], raw, known: true }
  const shown = shortRaw(raw)
  return {
    badge: 'unrecognised',
    sentence: `“${shown}” is a stop cause this version of Vigil does not recognise.`,
    action: NEW_RUN,
    raw,
    known: false,
  }
}
