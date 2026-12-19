/* ============================================================
   Settings · AI models — the overview (providers, data residency, model for
   each agent), then Keys, Spending limit and Advanced as cards on the page,
   with the Bifrost model catalogue collapsed at the end.

   Keys and the spending limit read and write the Bifrost gateway's own config
   store through the backend passthrough, so what this page shows is what
   actually routes. Which model each component uses is Vigil's own concept and
   lives in the overview; Advanced holds Vigil runtime knobs.
   ============================================================ */
import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { PageHead } from '../../shared/PageHead'
import { NumberInput, SettingsCard, ToggleRow } from '../../shared/ui'
import { useAlignOnSettle } from '../../shared/useAlignOnSettle'
import AiProvidersPanel, { KEYS_CARD_ID } from './AiProvidersPanel'
import AiModelsPanel from './AiModelsPanel'
import AiBudgetsPanel, { SPENDING_CARD_ID } from './AiBudgetsPanel'
import AiSpendPanel, { SPEND_CARD_ID } from './AiSpendPanel'
import AiModelsOverview, { AGENT_MODEL_TABLE_ID } from './AiModelsOverview'
import RouteProfilesCard from './RouteProfilesCard'
import {
  AI_OPS_DEFAULTS,
  useAiOperations,
  type AIOperationsSettings,
} from './useSettings'
import { AI_CONFIG_DESC } from '../../config/aiComponents'
import type { SectionProps } from './types'

const SCROLLS_TO: Record<string, string | undefined> = {
  assignment: AGENT_MODEL_TABLE_ID,
  keys: KEYS_CARD_ID,
  budgets: SPENDING_CARD_ID,
  spend: SPEND_CARD_ID,
}

// ?tab=assignment scrolls to the per-agent table (Home links there), and keys and budgets to
// their cards (a stopped run links there), and spend to the Spend card (its window and
// failed calls ride along, AiSpendPanel); ?tab=catalogue opens the Model catalogue card.
// Any other value is ignored.
export default function AiConfigSection({ notify }: SectionProps) {
  const [searchParams] = useSearchParams()
  const query = searchParams.get('tab')
  const [catalogue, setCatalogue] = useState(query === 'catalogue')

  const page = useRef<HTMLDivElement>(null)
  useAlignOnSettle((query && SCROLLS_TO[query]) || null, page)

  useEffect(() => {
    if (query === 'catalogue') setCatalogue(true)
  }, [query])

  // The Keys panel owns the add-provider dialog; the head asks it to open once.
  const [addProvider, setAddProvider] = useState(false)
  const opened = useCallback(() => setAddProvider(false), [])
  // A card's gear asks the same panel for that provider's keys, once.
  const [manageKeys, setManageKeys] = useState<string | null>(null)
  const keysOpened = useCallback(() => setManageKeys(null), [])

  return (
    <>
      <PageHead
        title="AI models"
        description={AI_CONFIG_DESC}
        actions={<button className="btn primary" onClick={() => setAddProvider(true)}><Icon name="plus" /> Add provider</button>}
      />
      <div ref={page} className="settings-content-inner flex flex-col gap-4">
        <AiModelsOverview notify={notify} onManageKeys={setManageKeys} />
        <RouteProfilesCard notify={notify} />
        <AiProvidersPanel
          notify={notify}
          addProviderRequested={addProvider}
          onAddProviderOpened={opened}
          manageKeysRequested={manageKeys}
          onManageKeysOpened={keysOpened}
        />
        <AiBudgetsPanel notify={notify} />
        <AiSpendPanel />
        <AdvancedPanel notify={notify} />
        <AiModelsPanel open={catalogue} onToggle={() => setCatalogue((c) => !c)} />
      </div>
    </>
  )
}

function AdvancedPanel({ notify }: SectionProps) {
  const { settings, setSettings, retryBounds, phase, save } = useAiOperations()
  const lastSaved = useRef<AIOperationsSettings>(AI_OPS_DEFAULTS)

  useEffect(() => {
    if (phase === 'ready') lastSaved.current = settings
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase])

  if (phase === 'loading') {
    return <div className="text-sm text-tx-3 py-8 text-center">Loading AI operations…</div>
  }

  const persist = async (next: AIOperationsSettings) => {
    try {
      await save(next)
      lastSaved.current = next
      notify('ok', 'AI operations settings saved.')
    } catch (e) {
      notify('err', (e as { message?: string })?.message || 'Failed to save AI operations config.')
    }
  }

  const apply = (next: AIOperationsSettings) => { setSettings(next); persist(next) }

  return (
    <SettingsCard
      wide
      title="Advanced"
      desc="Performance settings. They apply without a restart."
      actions={
        <button className="btn ghost" onClick={() => apply(AI_OPS_DEFAULTS)}>
          <Icon name="refresh" /> Reset to defaults
        </button>
      }
    >
      <ToggleRow
        label="Retry a local model that stops responding"
        hint="When a local Ollama request loses the Bifrost connection, retry it in the background. Cloud providers are never retried here."
        checked={settings.local_ollama_recovery_enabled}
        onChange={(v) => apply({ ...settings, local_ollama_recovery_enabled: v })}
      />
      {settings.local_ollama_recovery_enabled && (
        <>
          <ToggleRow
            label="Restart the local gateway first"
            hint="If Bifrost is unhealthy, restart the local gateway before retrying. Off retries only when the gateway is already healthy."
            checked={settings.local_ollama_recovery_restart_gateway}
            onChange={(v) => apply({ ...settings, local_ollama_recovery_restart_gateway: v })}
          />
          <div className="toggle-row">
            <div className="toggle-row-text">
              <span className="toggle-row-label">Retry attempts</span>
              <span className="toggle-row-hint">Retries after the first failed request. 0 disables retries.</span>
            </div>
            <div style={{ width: 96 }}>
              <NumberInput
                aria-label="Retry attempts"
                value={settings.local_ollama_recovery_retry_limit}
                min={retryBounds?.min}
                max={retryBounds?.max}
                step={retryBounds?.step}
                onChange={(e) => {
                  const n = Number(e.target.value) || 0
                  setSettings({
                    ...settings,
                    local_ollama_recovery_retry_limit: retryBounds ? Math.max(retryBounds.min, Math.min(retryBounds.max, n)) : n,
                  })
                }}
                onBlur={() => {
                  if (settings.local_ollama_recovery_retry_limit !== lastSaved.current.local_ollama_recovery_retry_limit) persist(settings)
                }}
              />
            </div>
          </div>
        </>
      )}
    </SettingsCard>
  )
}
