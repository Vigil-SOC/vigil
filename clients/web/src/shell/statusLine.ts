/** One level and one sentence from the reads the shell polls. */

import type { IntegrationHealthSource } from '../services/api'
import type { Schema } from '../services/apiTypes'

type StatusLevel = 'good' | 'fair' | 'poor'

export interface StatusFold {
  level: StatusLevel
  sentence: string
}

export interface HealthRead {
  status?: string
  version?: string
  auth_bypassed?: boolean
  storage?: { database_available?: boolean; demo_mode?: boolean }
  schema?: { state?: string }
}

/** The build flag is frozen into the bundle and DEV_MODE is the backend's at
 * runtime, so either one turns auth off. A failed read (null) claims nothing. */
export function authBypassed(health: HealthRead | null): boolean {
  return import.meta.env.VITE_DEV_MODE === 'true' || health?.auth_bypassed === true
}

export type ProcessesRead = Schema<'ProcessStates'>

export interface McpRead {
  statuses?: { name?: string; status?: string; enabled?: boolean; setup?: string; setup_action?: string }[]
}

export interface RoutabilityRead {
  providers?: Record<string, boolean>
}

/** A successful Integration Health read, or a failed one. Forbidden reads are left out (null). */
export type IntegrationHealthFold =
  | { sources: Pick<IntegrationHealthSource, 'source_id' | 'switched_on' | 'state'>[] }
  | { failed: true }

export interface StatusReads {
  /** null: the call failed or was forbidden, so it is left out of the fold */
  health: HealthRead | null
  /** null: forbidden, so it is left out. `{ failed: true }` is a failed read and is itself a fact. */
  integrationHealth: IntegrationHealthFold | null
  mcp: McpRead | null
  routability: RoutabilityRead | null
  processes: ProcessesRead | null
  /** the orchestrator's switch; null when the read failed */
  autoOps?: { enabled?: boolean } | null
}

/** Not running, and not down either: waiting for its first call, for the
 * install to set it up (security-detections before its rules are fetched),
 * or for the settings it needs (switched on, nothing saved yet). */
export const WAITING_MCP_STATUSES = new Set(['on_demand', 'not_set_up', 'not_configured'])

/** An enabled MCP server that should be running and is not. */
export function stoppedMcpServer(read: McpRead | null) {
  return read?.statuses?.find(
    (server) => server.enabled && server.status !== 'running' && !WAITING_MCP_STATUSES.has(server.status ?? ''),
  )
}

interface Fact {
  level: 'poor' | 'fair'
  sentence: string
}

/** Each one stops chat and workflow runs. */
const AGENT_LAYER_FACT: Partial<Record<ProcessesRead['agent_layer'], string>> = {
  no_token: 'Agent layer has no internal token.',
  not_running: 'Agent layer is not running.',
  unhealthy: 'Agent layer is not ready.',
}

/** Medic's states that add a fact; running and off add none. */
const MEDIC_FACT: Partial<Record<ProcessesRead['medic'], Fact>> = {
  down: { level: 'poor', sentence: 'Medic is down.' },
  blind: { level: 'poor', sentence: "Medic can't see part of Vigil." },
  not_recording: { level: 'poor', sentence: 'Medic is not recording.' },
  crash_looping: { level: 'poor', sentence: 'Medic keeps crashing.' },
  degraded: { level: 'fair', sentence: 'Medic is degraded.' },
  starting: { level: 'fair', sentence: 'Medic is starting.' },
  unknown: { level: 'fair', sentence: "Vigil can't tell if Medic is running." },
}

/** Worst fact wins. Poor outranks Fair; within a level, earlier checks outrank later ones. */
export function foldStatus(reads: StatusReads): StatusFold {
  const facts: Fact[] = []
  const health = reads.health
  if (health) {
    // Demo mode runs without a database by design; it is not a fault there.
    const databaseDown = health.storage?.database_available === false && !health.storage.demo_mode
    if (databaseDown) {
      facts.push({ level: 'poor', sentence: 'Database is unavailable.' })
    }
    // a degraded status the database already explains would only repeat it
    if (health.status && health.status !== 'healthy' && !databaseDown) {
      facts.push({ level: 'poor', sentence: `Health is ${health.status}.` })
    }
    const state = health.schema?.state
    if (state === 'drifted' || state === 'empty') {
      facts.push({ level: 'poor', sentence: `Schema is ${state}.` })
    }
  }

  const agentLayer = reads.processes && AGENT_LAYER_FACT[reads.processes.agent_layer]
  if (agentLayer) facts.push({ level: 'fair', sentence: agentLayer })
  // Not running is the foreground default (#902), not a fault; the setup checks say it.
  if (reads.processes?.daemon === 'unhealthy') {
    facts.push({ level: 'fair', sentence: 'SOC daemon reports a stopped component.' })
  }

  // An older backend sends no medic field, which adds no fact.
  const medic = reads.processes?.medic && MEDIC_FACT[reads.processes.medic]
  if (medic) facts.push(medic)

  const integrationHealth = reads.integrationHealth
  if (integrationHealth && 'failed' in integrationHealth) {
    facts.push({ level: 'poor', sentence: 'Could not read integration health.' })
  } else if (integrationHealth) {
    const on = integrationHealth.sources.filter((source) => source.switched_on)
    const unhealthy = on.find((source) => source.state === 'unhealthy')
    if (unhealthy) {
      facts.push({ level: 'poor', sentence: `Integration ${unhealthy.source_id} is unhealthy.` })
    }
    const once = on.find((source) => source.state === 'failing_once')
    if (once) {
      facts.push({ level: 'fair', sentence: `Integration ${once.source_id} failed its last attempt.` })
    }
  }

  const down = stoppedMcpServer(reads.mcp)
  if (down) {
    facts.push({
      level: 'fair',
      sentence: `MCP server ${down.name ?? 'unknown'} is ${down.status ?? 'not running'}.`,
    })
  }

  if (reads.routability) {
    const providers = reads.routability.providers ?? {}
    if (!Object.values(providers).some(Boolean)) {
      facts.push({ level: 'fair', sentence: 'No routable provider.' })
    }
  }

  if (reads.autoOps?.enabled === false) {
    facts.push({ level: 'fair', sentence: 'AutoOps is off; alerts are not picked up.' })
  }

  const worst = facts.find((fact) => fact.level === 'poor') ?? facts[0]
  if (!worst) return { level: 'good', sentence: 'No problems reported.' }
  return worst
}
