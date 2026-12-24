import { useCallback, useEffect, useState } from 'react'
import { Icon } from '../../shared/icons'
import { OverlayPortal } from '../../shared/ui'
import { agentsApi } from '../../services/api'
import { errMsg } from './runRead'
import { readRefused } from './refused'

/** A built-in, read only: what it is and the tools it may use. */
function BuiltIn({ agentId }: { agentId: string }) {
  const [agent, setAgent] = useState<{ name?: string; description?: string; manifest?: string; recommended_tools?: string[] } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    agentsApi.getAgent(agentId).then((r) => setAgent(r.data)).catch((e) => {
      const no = readRefused(e, 'agents')
      setErr(no ? `This agent is not shown. ${no}` : `Couldn’t load agent: ${errMsg(e)}`)
    })
  }, [agentId])
  if (!agent) return err ? <div className="vg-side-err">{err}</div> : <p className="text-[13px] text-tx-3">Loading agent…</p>
  return (
    <>
      {agent.description && <p className="text-[13px] leading-[1.5] text-tx-1">{agent.description}</p>}
      <div className="vg-side-field">
        <span className="vg-side-label">Manifest (YAML)</span>
        <pre className="vg-side-pre">{agent.manifest}</pre>
      </div>
      <div className="flex flex-col gap-2">
        <span className="vg-side-title">Tools it may use</span>
        {(agent.recommended_tools ?? []).length === 0 && <span className="vg-side-hint">No tools.</span>}
        {(agent.recommended_tools ?? []).map((t) => <div key={t} className="vg-side-tool"><span className="vg-side-tool-name">{t}</span></div>)}
      </div>
    </>
  )
}

/** The drawer over the Agents tab for a built-in agent, read only. Custom agents open in the AgentBuilder. */
export function AgentDrawer({ agentId, onClose, onAsk }: {
  agentId: string
  onClose: () => void
  /** opens Ask Vigil under this agent; absent while the agent is off */
  onAsk?: () => void
}) {
  const close = useCallback(() => onClose(), [onClose])
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') close() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [close])

  return (
    <OverlayPortal>
      <div className="vg-side-scrim" onMouseDown={close}>
        <aside className="vg-side-panel" role="dialog" aria-label="Built-in agent" onMouseDown={(event) => event.stopPropagation()}>
          <div className="flex items-start gap-3">
            <span className="flex flex-col gap-[3px] grow min-w-0">
              <span className="text-[20px] font-bold leading-[1.25] tracking-[-0.2px] text-tx break-words">Agent · {agentId}</span>
              <span className="vg-side-hint">Built in, and read only. To build your own, start a new agent from the investigation agent.</span>
            </span>
            {onAsk && (
              <button type="button" className="vg-side-btn small line shrink-0" title="Start a conversation that runs under this agent" onClick={onAsk}>
                <Icon name="sparkle" size={14} /> Ask Vigil
              </button>
            )}
            <button type="button" className="vg-side-close" aria-label="Close" onClick={close}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />
              </svg>
            </button>
          </div>
          <BuiltIn agentId={agentId} />
        </aside>
      </div>
    </OverlayPortal>
  )
}
