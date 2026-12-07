import type { IconName } from '../shared/icons'

export interface Workflow {
  id: string
  icon: IconName
  name: string
  desc: string
  agents: string[]
  cmds: string[]
  /** "file" (built-in, read-only) or "custom" (DB-backed, editable/deletable) */
  source: string
  useCase: string
  /** "hunt" runs the hypothesis loop and is bounded by turns; the rest walk phases. */
  runKind: string
  /** Whether runKind drives the hypothesis loop — "hunt" and "root_cause" both do.
   *  Derived by the backend from its own set, so this stays true of a kind added
   *  there without a change here. What the Run dialog gates its hunt fields on. */
  huntLike: boolean
  /** Runs started in the last 7 days, running ones included. */
  runs7d: number
  /** Runs a person stopped at an approval, counted apart from the success rate. */
  rejected7d?: number
  /** Completed over finished runs in those 7 days, 0..1. Null when none has finished. */
  successRate: number | null
  successLevel: 'good' | 'fair' | 'poor' | null
  /** What starts it: "alerts", "schedule", "shadow". Empty means a person does;
   *  absent means the backend did not say. */
  triggers?: string[]
  /** Agent ids the workflow needs that are turned off, so Run would be refused.
   *  Absent (older backend) reads as none. */
  blockedBy?: string[]
  /** Mean cost of those 7 days' finished runs. Null when none have finished. */
  meanCostUsd: number | null
  /** Custom workflows only; file workflows omit it. */
  updatedAt?: string
  /** Whether the workflow is on. Off means nothing starts it, not even a person. */
  enabled: boolean
  /** False for a workflow that is always on (the alert fallback, the hunt). */
  canDisable: boolean
  /** Why it cannot be turned off; null when it can. Worded by the backend. */
  alwaysOnReason: string | null
}

// AGENT_META was mirrored here until #482 moved it to GET /agents, so built-in
// colors/labels can't drift from the backend. prettyHandle is the fallback.

/** "mitre_mapping" → "MITRE Mapping" */
export function prettyHandle(handle: string): string {
  return handle
    .replace(/[._-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .replace(/\bMitre\b/g, 'MITRE')
    .trim()
}

export type ToolChange = 'read_only' | 'asks_first' | 'on_its_own'

export interface AgentTemplate {
  name: string
  handle: string
  ini: string
  color: string
  /** what the agent does: its description */
  does: string
  /** every agent runs on the investigation assignment */
  model: string | null
  modelSource: 'assignment' | 'default' | null
  skills: number
  changes: 'read_only' | 'asks_first' | 'on_its_own' | null
  /** the mark of each tool the agent holds */
  toolChanges: Record<string, ToolChange>
  /** null when the stats query failed server-side */
  runs7d: number | null
  /** percent 0..100, null with no runs or a failed stats query */
  successPct: number | null
  successLevel: 'good' | 'fair' | 'poor' | null
  enabled: boolean
  /** true for operator agents, stored as manifests (handle starts with "custom-") */
  custom: boolean
}

export interface Skill {
  id: string
  name: string
  desc: string
  /** path of the skill file when the API provides it */
  source?: string
  /** true when the directory is under the bundled library */
  bundled: boolean
  /** files in the skill folder, SKILL.md included */
  fileCount: number
  /** reads of the skill body in the last 7 days (#1560) */
  reads7d: number
  /** distinct agents that read it in the last 7 days */
  agents7d: number
  /** true while its content scan keeps it from agents */
  held: boolean
  /** the repo it was installed from and how many skills came with it; null when not from a repo */
  library: { label: string; ref: string | null; path: string; commit: string; skills: number } | null
  /** the declared directory the operator root sits in, and its revision; null when Vigil writes skills */
  managed: { directory: string; revision: string } | null
}

/** The usage line the card and the drawer subtitle share (#1560). */
export function skillUsageText(reads: number, agents: number): string {
  if (reads <= 0) return 'Not used in 7 days'
  const times = reads === 1 ? '1 time' : `${reads} times`
  if (agents <= 0) return `Used ${times} in 7 days`
  const by = agents === 1 ? '1 agent' : `${agents} agents`
  return `Used ${times} in 7 days · by ${by}`
}
