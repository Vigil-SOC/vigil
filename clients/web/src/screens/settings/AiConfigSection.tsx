/* ============================================================
   Settings · AI models — the overview (providers, data residency, model for
   each agent), then Keys and Spending limit as cards on the page,
   with the Bifrost model catalogue collapsed at the end.

   Keys and the spending limit read and write the Bifrost gateway's own config
   store through the backend passthrough, so what this page shows is what
   actually routes. Which model each component uses is Vigil's own concept and
   lives in the overview.
   ============================================================ */
import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { PageHead } from '../../shared/PageHead'
import { useAlignOnSettle } from '../../shared/useAlignOnSettle'
import AiProvidersPanel, { KEYS_CARD_ID } from './AiProvidersPanel'
import AiModelsPanel from './AiModelsPanel'
import AiBudgetsPanel, { SPENDING_CARD_ID } from './AiBudgetsPanel'
import AiSpendPanel, { SPEND_CARD_ID } from './AiSpendPanel'
import AiModelsOverview, { AGENT_MODEL_TABLE_ID } from './AiModelsOverview'
import RouteProfilesCard from './RouteProfilesCard'
import PersonalDataCard from './PersonalDataCard'
import { AI_CONFIG_DESC } from '../../config/aiComponents'
import { useAuth } from '../../contexts/AuthContext'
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
  const { can } = useAuth()
  // Keys, spending limits and the catalogue all go through the gateway, which answers only to the write.
  const manage = can('post /api/llm/providers')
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
        actions={manage ? <button className="btn primary" onClick={() => setAddProvider(true)}><Icon name="plus" /> Add provider</button> : undefined}
      />
      <div ref={page} className="settings-content-inner flex flex-col gap-4">
        <AiModelsOverview notify={notify} onManageKeys={setManageKeys} />
        <RouteProfilesCard notify={notify} />
        <PersonalDataCard notify={notify} />
        {manage && (
          <>
            <AiProvidersPanel
              notify={notify}
              addProviderRequested={addProvider}
              onAddProviderOpened={opened}
              manageKeysRequested={manageKeys}
              onManageKeysOpened={keysOpened}
            />
            <AiBudgetsPanel notify={notify} />
          </>
        )}
        <AiSpendPanel />
        {manage && <AiModelsPanel open={catalogue} onToggle={() => setCatalogue((c) => !c)} />}
      </div>
    </>
  )
}
