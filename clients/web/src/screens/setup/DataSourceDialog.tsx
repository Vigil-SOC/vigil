import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { IntegrationMetadata } from '../../config/integrationSchema'
import { useIntegrations } from '../../shared/useIntegrations'
import { categoryRank, serverForIntegration } from '../settings/integrationsData'
import { sourceOf } from '../../config/sourceBadges'
import { DATA_SOURCE_CATEGORIES } from './setupSteps'
import { configApi, mcpApi } from '../../services/api'
import { Icon, type IconName } from '../../shared/icons'
import { TextInput } from '../../shared/ui'
import ChoiceCard from './ChoiceCard'
import ConnectSource, { type ConnectResult } from './ConnectSource'
import { fieldsOf, type ConnectConfig } from './connectConfig'
import { DemoSource, UploadSource } from './FileAndDemoSources'
import { HistoryImportCard, SampleAlertsCard } from '../settings/DataIngestion'
import { LOOK_AROUND, WATCH_VIGIL_WORK } from '../settings/example'
import { useToast } from '../../shell/toast'
import { refusalOf } from '../../shared/decisionOffer'
import type { SetupOffers } from './setupOffers'

interface IntegrationsConfig {
  enabled_integrations: string[]
  integrations: Record<string, ConnectConfig>
  // per integration, which password fields already have a stored value (booleans only)
  secrets_set: Record<string, Record<string, boolean>>
}

// the board's tile icons, from the shared set (no vendor logos)
const CATEGORY_ICON: Record<string, IconName> = {
  SIEM: 'chart',
  'SIEM / Data Lake': 'chart',
  'EDR/XDR': 'shield',
  'EDR / XDR': 'shield',
  'Cloud Security': 'lock',
  'Network Security': 'graph',
  'Data Pipeline': 'flow',
  'Detection & AI': 'brain',
}
const TILE_COUNT = 6

// optional, and apart from the step's pass: closed tickets go to agent memory, not to triage
const HISTORY_DESC =
  'Optional. Brings your closed tickets and how your team decided them into agent memory, so agents recall past dispositions. ' +
  'Unlike “Upload a file”, which imports findings to triage, nothing here is triaged: no findings or cases are created.'

type Pick = string | null | undefined

const DataSourceDialog = ({ offers, onAdvance }: { offers: SetupOffers; onAdvance: () => void }) => {
  // undefined = the first source, null = nothing (after "Connect another")
  const [picked, setPicked] = useState<Pick>(undefined)
  const [searching, setSearching] = useState(false)
  const [query, setQuery] = useState('')
  const [availableServers, setAvailableServers] = useState<Set<string> | null>(null)
  const [serversError, setServersError] = useState<'refused' | 'failed' | null>(null)
  const [cfgReady, setCfgReady] = useState(false)
  // a save merges into what was read, so without the read nothing is saved
  const [cfgError, setCfgError] = useState<'refused' | 'failed' | null>(null)
  const { notify } = useToast()
  // /setup is outside the console shell: this loads the served definitions itself
  const catalog = useIntegrations()
  const canImportHistory = offers.history
  // bumped when a source connects here, so the history card re-reads which can pull history
  const [connects, setConnects] = useState(0)
  // loaded once, so the save merges instead of clobbering other integrations
  const cfg = useRef<IntegrationsConfig>({ enabled_integrations: [], integrations: {}, secrets_set: {} })

  // a fetch failure is kept distinct from "no servers", so it can't masquerade
  // as an empty picker
  const loadServers = useCallback(() => {
    setServersError(null)
    setAvailableServers(null)
    mcpApi
      .listServers()
      .then(({ data }) => setAvailableServers(new Set(data?.servers ?? [])))
      .catch((e) => setServersError(refusalOf(e) === 'permission' ? 'refused' : 'failed'))
  }, [])

  // sources are read only for someone who may connect one
  useEffect(() => {
    if (!offers.connect) return
    let alive = true
    configApi
      .getIntegrations()
      .then(({ data }) => {
        if (!alive || !data) return
        cfg.current = {
          enabled_integrations: data.enabled_integrations || [],
          integrations: data.integrations || {},
          secrets_set: data.secrets_set || {},
        }
      })
      .catch((e) => alive && setCfgError(refusalOf(e) === 'permission' ? 'refused' : 'failed'))
      .finally(() => alive && setCfgReady(true))
    return () => {
      alive = false
    }
  }, [offers.connect])

  useEffect(() => {
    if (offers.connect) loadServers()
  }, [loadServers, offers.connect])

  // only sources with a live MCP server behind them and a form to fill; the rest are dead ends.
  // Served definitions merge after the static list, so order explicitly to keep them on the first tiles.
  const dataSources = useMemo(() => {
    if (!availableServers || !offers.connect) return []
    const rank = (i: IntegrationMetadata) => categoryRank(serverForIntegration(i.id))
    return catalog
      .filter((i) => i.fields.length > 0 && DATA_SOURCE_CATEGORIES.has(i.category) && availableServers.has(serverForIntegration(i.id)))
      // alert sources (Vigil collects their findings) take the first tiles, then card-group order
      .sort((a, b) => Number(!sourceOf(a)) - Number(!sourceOf(b)) || rank(a) - rank(b))
  }, [availableServers, catalog, offers.connect])

  const found = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return dataSources
    return dataSources.filter(
      (i) => i.name.toLowerCase().includes(q) || i.category.toLowerCase().includes(q),
    )
  }, [dataSources, query])

  // saves run one at a time: each reads and rewrites the shared config
  const saving = useRef<Promise<unknown>>(Promise.resolve())
  const handleSave = (integration: IntegrationMetadata, config: ConnectConfig) => {
    const run = saving.current.then(() => save(integration, config)).then((r) => {
      if (r.connected !== false) setConnects((n) => n + 1)
      return r
    })
    saving.current = run.catch(() => {})
    return run
  }

  const save = async (integration: IntegrationMetadata, config: ConnectConfig): Promise<ConnectResult> => {
    const { id } = integration
    const cur = cfg.current
    const integrations = { ...cur.integrations, [id]: config }
    const alreadyEnabled = cur.enabled_integrations.includes(id)
    const enabled = alreadyEnabled ? cur.enabled_integrations : [...cur.enabled_integrations, id]
    await configApi.setIntegrations({ enabled_integrations: enabled, integrations })
    // keep the saved form for "Test again", but not the secrets: only that they are set
    const kept = { ...config }
    const secrets = { ...cur.secrets_set[id] }
    for (const f of fieldsOf(integration))
      if (f.type === 'password') {
        if (kept[f.name]) secrets[f.name] = true
        delete kept[f.name]
      }
    cfg.current = {
      enabled_integrations: enabled,
      integrations: { ...cur.integrations, [id]: kept },
      secrets_set: { ...cur.secrets_set, [id]: secrets },
    }

    const serverName = serverForIntegration(id)
    const { data } = await mcpApi.setServerEnabled(serverName, true)
    // success:true only means the enabled bit persisted; `connected` is the real
    // result. null = MCP subsystem down, not a cred failure, so it is let through.
    const connected = data?.connected ?? null
    if (connected === false) {
      mcpApi.setServerEnabled(serverName, false).catch(() => {})
      // the checklist keys off enabled_integrations, so a source that never
      // connected must not count. Only when we just added it.
      if (!alreadyEnabled) {
        cfg.current.enabled_integrations = cur.enabled_integrations
        configApi
          .setIntegrations({ enabled_integrations: cur.enabled_integrations, integrations })
          .catch(() => {})
      }
    }
    return { connected, error: data?.error, missing_credentials: data?.missing_credentials }
  }

  // the first source, else the first of upload, demo and the example this person may use
  const firstPick = offers.connect ? dataSources[0]?.id : offers.upload ? 'upload' : offers.demo ? 'demo' : 'example'
  const selectedId = picked === undefined ? firstPick : picked
  const selected = dataSources.find((i) => i.id === selectedId)
  // a source picked from the search takes the last source tile, so the selection stays visible
  // the extra practice tiles take source tiles, so the grid stays at two rows of four
  const tileCount = Math.min(TILE_COUNT, TILE_COUNT + 2 - [offers.upload, offers.demo, offers.example].filter(Boolean).length)
  const tiles = dataSources.slice(0, tileCount)
  if (selected && !tiles.includes(selected)) tiles[tiles.length - 1] = selected
  const pick = (id: string) => {
    setPicked(id)
    setSearching(false)
    setQuery('')
  }
  const tile = (i: IntegrationMetadata) => (
    <ChoiceCard
      key={i.id}
      title={i.name}
      body={i.category}
      icon={<Icon name={CATEGORY_ICON[i.category] ?? 'grid'} />}
      selected={selectedId === i.id}
      onSelect={() => pick(i.id)}
    />
  )

  return (
    <>
      <div role="group" aria-label="Data source" className="su-choices">
        {tiles.map(tile)}
        {offers.upload && (
          <ChoiceCard
            title="Upload a file"
            body="An export from any tool"
            icon={<Icon name="upload" />}
            selected={selectedId === 'upload'}
            onSelect={() => pick('upload')}
          />
        )}
        {offers.demo && (
          <ChoiceCard
            title={LOOK_AROUND}
            body="Demo data on every screen; Vigil does no work on it"
            icon={<Icon name="sparkle" />}
            chip="No setup"
            chipTone="vio"
            selected={selectedId === 'demo'}
            onSelect={() => pick('demo')}
          />
        )}
        {offers.example && (
          <ChoiceCard
            title={WATCH_VIGIL_WORK}
            body="Example alerts that Vigil triages"
            icon={<Icon name="play" />}
            chip="No setup"
            chipTone="vio"
            selected={selectedId === 'example'}
            onSelect={() => pick('example')}
          />
        )}
      </div>
      {!offers.connect ? (
        <p className="su-note">Connecting a data source needs access to change integrations.</p>
      ) : serversError === 'refused' ? (
        <p className="su-note">Available sources not shown: your role can&apos;t read integrations.</p>
      ) : serversError ? (
        <p className="su-note">
          Couldn&apos;t load available sources.{' '}
          <button className="text-accent-2 hover:underline" onClick={loadServers}>
            Retry
          </button>
        </p>
      ) : availableServers === null ? (
        <p className="su-note">Loading available sources…</p>
      ) : (
        <>
          {dataSources.length === 0 && <p className="su-note">No connectable data sources found.</p>}
          {dataSources.length > tileCount && (
            <button
              type="button"
              className="su-more"
              aria-expanded={searching}
              onClick={() => setSearching((s) => !s)}
            >
              More sources
            </button>
          )}
        </>
      )}
      {searching && (
        <div className="flex flex-col gap-3">
          <TextInput
            value={query}
            placeholder="Search data sources (Splunk, CrowdStrike, Elastic…)"
            aria-label="Search data sources"
            onChange={(e) => setQuery(e.target.value)}
          />
          {found.length === 0 ? (
            <p className="su-note">No data sources match “{query.trim()}”.</p>
          ) : (
            <div className="su-choices">{found.map(tile)}</div>
          )}
        </div>
      )}
      {selectedId === 'upload' && offers.upload ? (
        <UploadSource />
      ) : selectedId === 'demo' && offers.demo ? (
        <DemoSource />
      ) : selectedId === 'example' && offers.example ? (
        <SampleAlertsCard notify={notify} />
      ) : selected && cfgError ? (
        <p className="su-note">
          {cfgError === 'refused'
            ? 'Saved sources not shown: your role can’t read integrations, so a source can’t be connected here.'
            : 'Couldn’t read the saved sources, so a source can’t be connected here. Reload the page to try again.'}
        </p>
      ) : selected ? (
        cfgReady && (
          <ConnectSource
            key={selected.id}
            integration={selected}
            existingConfig={cfg.current.integrations[selected.id] ?? {}}
            secretsSet={cfg.current.secrets_set[selected.id] ?? {}}
            sourceId={selected.polled === false ? undefined : sourceOf(selected)}
            onTest={(config) => handleSave(selected, config)}
            onAdvance={onAdvance}
            onAnother={() => setPicked(null)}
          />
        )
      ) : (
        offers.connect && <p className="su-note">Pick a source above to connect it.</p>
      )}
      {canImportHistory && (
        <HistoryImportCard key={connects} notify={notify} title="Bring your ticket history" desc={HISTORY_DESC} leadConnected />
      )}
    </>
  )
}

export default DataSourceDialog
