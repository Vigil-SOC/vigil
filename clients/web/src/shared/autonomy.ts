import type { AgreementTally, Ceiling, ModelAgreement, WorkflowAgreement } from '../services/api'

/** One workflow's stored entry in the ceiling (core/response/ceiling.py workflow_entry). */
export interface WorkflowTier {
  tier: 'act' | 'assist'
  floor: number | null
  /** 0–1: a dismissal or containment scoring under it, or unscored, waits for a person. Absent or null: no bar. */
  bar?: number | null
  /** A case above it, or unrated, is not closed or contained alone (#5770). Absent or null: no cap. */
  max_priority?: 'low' | 'medium' | 'high' | 'critical' | null
  evidence: {
    agreed: number
    disagreed: number
    agreement_rate: number | null
    /** Absent on an entry stored before the range was kept. */
    agreement_wilson_low?: number | null
    agreement_wilson_high?: number | null
    window_end: string
    false_close_rate: number | null
    answered: number
    wilson_low: number | null
    wilson_high: number | null
    /** Absent on an entry stored before these were kept. */
    agreed_unchecked?: number
    agreed_unknown?: number
    draws?: number
    not_checked_yet?: number
  } | null
  /** a principal id, or "system" when Vigil lowered it */
  by: string
  /** that principal's name, read at request time; null when blank or erased */
  by_label: string | null
  at: string
  /** the model the tier was earned (or lost) on; absent when it was not resolved */
  model?: string
  /** set when Vigil lowered it on a model change: the model it was on before */
  from_model?: string
  /** the model-change judgement's reason, naming both models */
  reason?: string
  /** "not_sent" when Vigil lowered it and the notice to the SOC leads could not be sent */
  notice?: 'not_sent'
}

export function workflowTier(ceiling: Ceiling | null | undefined, id: string | null | undefined): WorkflowTier | undefined {
  return ceiling && id ? (ceiling.workflows[id] as unknown as WorkflowTier | undefined) : undefined
}

/** Whether runs of a workflow act on their own: its own tier, else the fleet's; stop and the lock beat both. */
export function actsByDefault(ceiling: Ceiling | null | undefined, id: string | null | undefined): boolean {
  if (!ceiling || !id || ceiling.stopped || ceiling.environment_locked) return false
  const entry = workflowTier(ceiling, id)
  return entry ? entry.tier === 'act' : ceiling.act_reversible
}

/** The header chip's Act: the fleet (either act flag), or any one workflow, may act and nothing is stopped or locked. */
export function anyActs(ceiling: Ceiling): boolean {
  if (ceiling.stopped || ceiling.environment_locked) return false
  return ceiling.act_reversible || ceiling.act_irreversible || Object.values(ceiling.workflows).some((e) => (e as Partial<WorkflowTier>).tier === 'act')
}

/** "N reviews · X% agree" for a workflow with scored closures; null when nothing was scored. */
export function agreementText(row: Pick<WorkflowAgreement, 'agreed' | 'disagreed' | 'agreement_rate'> | null | undefined): { text: string; pct: number } | null {
  const scored = row ? row.agreed + row.disagreed : 0
  if (!row || !scored || row.agreement_rate == null) return null
  const pct = Math.round(row.agreement_rate * 100)
  return { text: `${scored} ${scored === 1 ? 'review' : 'reviews'} · ${pct}% agree`, pct }
}

const asPct = (rate: number) => Math.round(rate * 100)

/** "30 days · 4% false close · 25 answered · 1–9%". Null when the rate is absent. */
export function falseCloseText(
  row: Pick<AgreementTally, 'false_close_rate' | 'answered' | 'wilson_low' | 'wilson_high'> | null | undefined,
): string | null {
  if (!row || row.false_close_rate == null) return null
  const range =
    row.wilson_low != null && row.wilson_high != null
      ? ` · ${asPct(row.wilson_low)}–${asPct(row.wilson_high)}%`
      : ''
  return `30 days · ${asPct(row.false_close_rate)}% false close · ${row.answered} answered${range}`
}

/** The two figures of `uncheckedText`, each the words its list opens. Null when none. */
export function uncheckedParts(
  row: Pick<WorkflowAgreement, 'agreed' | 'agreed_unchecked' | 'agreed_unknown'> | null | undefined,
): { share: string; unknown: string | null } | null {
  const unchecked = row?.agreed_unchecked ?? 0
  const unknown = row?.agreed_unknown ?? 0
  const total = (row?.agreed ?? 0) + unchecked + unknown
  if (!row || total === 0) return null
  return {
    share: `${asPct(unchecked / total)}% agreed without the evidence`,
    unknown: unknown ? `${unknown} not known whether it was opened` : null,
  }
}

/** Agreements given without opening the evidence, over all agreements counted; Vigil's don't-know number beside it. Null when none. */
export function uncheckedText(row: Parameters<typeof uncheckedParts>[0]): string | null {
  const parts = uncheckedParts(row)
  return parts && (parts.unknown ? `${parts.share} · ${parts.unknown}` : parts.share)
}

/** Draws no person has answered yet, on an open case or a closed one. Null when none. It is not a wait for a decision. */
export function notCheckedText(row: Pick<AgreementTally, 'not_checked_yet'> | null | undefined): string | null {
  const n = row?.not_checked_yet ?? 0
  return n ? `${n} not checked yet` : null
}

/** The three figures of `sampleText`, each the words its list opens. Null with no draws. */
export function sampleParts(row: Pick<AgreementTally, 'draws' | 'answered' | 'false_closes'> | null | undefined): { errors: string; answered: string; drawn: string } | null {
  if (!row || !row.draws) return null
  return {
    errors: `${row.false_closes} ${row.false_closes === 1 ? 'error' : 'errors'} found`,
    answered: `${row.answered} answered`,
    drawn: `${row.draws} drawn`,
  }
}

/** The dates a week either side of a close, for what else went the same way. */
export function weekEitherSide(closedAt: string): { since: string; until: string } {
  const day = (offset: number) => new Date(Date.parse(closedAt) + offset * 86_400_000).toISOString().slice(0, 10)
  return { since: day(-7), until: day(7) }
}

/** An agent close's Cases list of the closes that went the same way: its workflow and model, a week either side. */
export function sameWayHref(caseId: string, closedAt: string): string {
  return `/cases?${new URLSearchParams({ figure: 'same_way', like: caseId, period: 'dates', ...weekEitherSide(closedAt) })}`
}

/** The cases a figure counted: Cases, on that figure's list over the panel's 30 days, scoped to a workflow and model. */
export function figureHref(figure: string, scope: { workflow?: string; model?: string } = {}): string {
  const query = new URLSearchParams({ figure, period: '30d' })
  if (scope.workflow) query.set('workflow', scope.workflow)
  if (scope.model) query.set('model', scope.model)
  return `/cases?${query}`
}

/** A workflow's per-model tallies, the model its tier is on first, then by most scored closes. */
export function modelsInOrder(row: WorkflowAgreement | undefined, inForce: string | undefined): ModelAgreement[] {
  const scored = (m: ModelAgreement) => m.agreed + m.disagreed
  return [...(row?.by_model ?? [])].sort(
    (a, b) => Number(b.model === inForce) - Number(a.model === inForce) || scored(b) - scored(a),
  )
}

/** Why a model change dropped a workflow: the bracketed tail of the judgement's reason, else the whole reason. */
export function dropWhy(reason: string | null | undefined): string | undefined {
  return reason?.match(/\(([^()]*)\)$/)?.[1] ?? reason ?? undefined
}
