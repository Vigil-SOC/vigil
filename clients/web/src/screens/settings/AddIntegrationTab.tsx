import { useMemo, useState } from 'react'
import { Icon } from '../../shared/icons'
import { EmptyState } from '../../shared/ui'
import type { IntegrationMetadata } from '../../config/integrationSchema'
import { categoryLabels, type CatalogEntry } from './integrationCatalog'
import { IntegrationFilterBar } from './IntegrationFilters'
import { NO_FILTERS, matchesIntegration } from './integrationFilter'
import IntegrationMark from './IntegrationMark'

/** Local copy. Not the integration-health line, which is a different fact. */
const NOT_RUNNING_REASON =
  'Vigil does not start saved custom integrations, so its tools do not reach chat or agents.'

interface Props {
  entries: CatalogEntry[]
  busy: string | null
  /** absent: the person can't save an integration's settings, so no Connect or Set up */
  onConnect?: (integration: IntegrationMetadata) => void
  /** a server with no setup fields has nothing to configure: it is only switched on. Absent: the person can't switch it */
  onTurnOn?: (server: string) => void
  /** a server that signs in with OAuth: open its details drawer (sign-in + switch), changing nothing */
  onSetUp: (server: string) => void
  /** an entry already connected: open it where it is managed */
  onManage: (entry: CatalogEntry) => void
  /** absent: the person can't build one */
  onBuild?: () => void
}

/** Catalog: one filter bar over a card grid of what the console offers. No health summary: that is management's. */
export default function AddIntegrationTab({ entries, busy, onConnect, onTurnOn, onSetUp, onManage, onBuild }: Props) {
  const [filters, setFilters] = useState(NO_FILTERS)
  const labels = useMemo(() => categoryLabels(entries), [entries])
  // a category that vanished (its integrations were all removed) reads as All
  const applied = labels.includes(filters.category) ? filters : { ...filters, category: '' }
  const shown = entries.filter((e) => matchesIntegration(applied, e))
  const q = applied.search.trim()

  return (
    <>
      <IntegrationFilterBar value={applied} onChange={setFilters} categories={labels} />

      {onBuild && (
        <div className="int-custom-cta">
          <span className="min-w-0">
            <b>Can’t find your integration?</b>
            <span className="int-sub">Build a custom connection to a tool that isn’t listed.</span>
          </span>
          <button className="btn ghost" onClick={onBuild}><Icon name="sparkle" /> Build custom integration</button>
        </div>
      )}

      {entries.length === 0 && (
        <EmptyState compact icon="link" title="Nothing to add" body="This console offers no integrations." />
      )}
      {entries.length > 0 && shown.length === 0 && (
        <EmptyState
          compact
          icon="filter"
          title="No integrations match"
          body={q ? `Nothing in ${applied.category || 'the catalog'} matches “${q}”.` : undefined}
          primary={{ label: 'Clear filters', onClick: () => setFilters(NO_FILTERS), icon: 'close' }}
        />
      )}
      {shown.length > 0 && (
        <div className="int-grid">
          {shown.map((e) => {
            // not running stays off Connect; connected is untouched
            const state = e.notRunning ? 'Not running' : !e.connected ? '' : e.awaitsSignIn ? 'Not connected' : 'Connected'
            // credentials still have a drawer; the label is not Connect
            const offerSetup = e.notRunning && !e.connected && !!e.integration
            const offerConnect = !e.notRunning && !e.connected
            // an OAuth server is set up in its drawer first, not switched on blind (#6741)
            const offerSignIn = offerConnect && !e.integration && !!e.signsIn
            const action = offerSetup || offerSignIn ? 'Set up' : offerConnect ? (e.integration ? 'Connect' : 'Turn on') : 'Manage'
            // the person may take this action: Manage and an OAuth Set up only open a drawer
            const allowed = action === 'Manage' || offerSignIn || (e.integration ? !!onConnect : !!onTurnOn)
            return (
              <div key={e.key} className="int-card">
                <div className="int-card-head">
                  <IntegrationMark logo={e.logo} category={e.category} />
                  <span className="int-card-name" title={e.name}>{e.name}</span>
                </div>
                <p className="int-card-line" title={e.description}>{e.description}</p>
                {e.notRunning && <p className="int-card-reason">{NOT_RUNNING_REASON}</p>}
                <div className="int-card-foot">
                  <span className="int-card-cat">
                    <span title={e.category}>{e.category}</span>
                    {state && <span className={`int-card-state${e.notRunning || e.awaitsSignIn ? ' stopped' : ' on'}`}>{state}</span>}
                  </span>
                  {allowed && (
                    <button
                      className="btn int-act"
                      disabled={busy === e.server}
                      aria-label={`${action} ${e.name}`}
                      onClick={() =>
                        action === 'Manage' ? onManage(e)
                          : e.integration ? onConnect?.(e.integration)
                          : offerSignIn ? onSetUp(e.server)
                          : onTurnOn?.(e.server)
                      }
                    >
                      {action}
                    </button>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </>
  )
}
