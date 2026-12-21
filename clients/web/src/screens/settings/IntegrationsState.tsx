import { createContext, useContext, useMemo, useRef, type ReactNode } from 'react'
import { buildRows, keepConnected, loglmSeen, needsAttention, withLoglm, type ServerRow } from './integrationHealth'
import { isServerless } from './integrationsData'
import { useIntegrationHealth, useIntegrationsConfig, useLoglmStatus, useMcpServers, type Phase, type ToggleResult } from './useSettings'

interface IntegrationsState {
  mcp: ReturnType<typeof useMcpServers>
  /** ready once the server lists and the health read have settled */
  phase: Phase
  int: ReturnType<typeof useIntegrationsConfig>
  health: ReturnType<typeof useIntegrationHealth>
  rows: ServerRow[]
  /** the Need attention tile, the banner and the Settings nav badge */
  attention: ServerRow[]
  /** LogLM's one status, read by Integrations, Alert collection and the LogLM card */
  loglm: ReturnType<typeof useLoglmStatus>
  /** LogLM's one switch: intake (the loglm row's enabled), then its agent tools when set up */
  setLoglm: (want: boolean) => Promise<ToggleResult>
}

const Ctx = createContext<IntegrationsState | null>(null)

/** One fetch of MCP status and integration config, shared by the Integrations
 * section and the Settings nav badge (which shows while another section is open). */
export function IntegrationsStateProvider({ children }: { children: ReactNode }) {
  const mcp = useMcpServers()
  const int = useIntegrationsConfig()
  const health = useIntegrationHealth()
  const loglm = useLoglmStatus()
  const { servers, statuses, enabled, errors, missingCredentials, setups, signsIn } = mcp
  const { config } = int
  const kept = useRef(new Set<string>())
  const phase: Phase =
    mcp.phase === 'error'
      ? 'error'
      : mcp.phase === 'ready' && int.phase === 'ready' && health.phase !== 'loading'
        ? 'ready'
        : 'loading'
  const rows = useMemo(
    () =>
      phase !== 'ready' ? [] : keepConnected(withLoglm(buildRows({
        // an integration that launches no server has a row of its own for each saved config
        servers: [
          ...servers,
          ...Object.keys(config.integrations).filter((id) => isServerless(id, config.instances) && !servers.includes(id)),
          // LogLM seen with no tool server listed still gets its row
          ...(loglmSeen(loglm.status) && !servers.includes('loglm') ? ['loglm'] : []),
        ],
        statuses,
        enabled,
        errors,
        missingCredentials,
        setups,
        signsIn,
        enabledIntegrations: config.enabled_integrations,
        integrations: config.integrations,
        instances: config.instances,
        health: health.failed ? null : health.sources,
      }), loglm.status), kept.current),
    [phase, servers, statuses, enabled, errors, missingCredentials, setups, signsIn, config, health.failed, health.sources, loglm.status],
  )
  // only Connected rows, so the Need attention tile is one of the tiles Connected adds up from
  const attention = useMemo(() => rows.filter((r) => r.connected && needsAttention(r)), [rows])
  const setLoglm = async (want: boolean): Promise<ToggleResult> => {
    // the save re-posts every saved row: never from a config not yet (or not) read
    if (int.phase !== 'ready') throw new Error('integration settings are not loaded')
    // intake first: it is what the switch promises; agent tools follow only when set up
    await int.setIntegrationEnabled('loglm', want, true)
    // tools not set up are left alone both ways, so off then on restores what was there
    const tools = servers.includes('loglm') && loglm.status?.mcp.configured
    const res = tools ? await mcp.setServerEnabled('loglm', want) : { ok: true }
    loglm.reload()
    health.reload()
    return res
  }
  return <Ctx.Provider value={{ mcp, int, health, phase, rows, attention, loglm, setLoglm }}>{children}</Ctx.Provider>
}

export function useIntegrationsState(): IntegrationsState {
  const v = useContext(Ctx)
  if (!v) throw new Error('useIntegrationsState needs an IntegrationsStateProvider')
  return v
}
