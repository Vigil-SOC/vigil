import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { InfoTip } from '../../shared/InfoTip'
import { PageHead } from '../../shared/PageHead'
import { LevelBadge } from '../../shared/LevelBadge'
import { ConfirmDialog, EmptyState, Toggle } from '../../shared/ui'
import { extractApiError } from '../../shared/formKit'
import { useExtensions } from '../../extensions/ExtensionProvider'
import { useIntegrations } from '../../shared/useIntegrations'
import { configApi, detectionRulesApi, mcpApi, type DeclaredIntegrations } from '../../services/api'
import {
  baseServerOf,
  categoryOf,
  categoryRank,
  isServerless,
  logoForServer,
  serverDescription,
  serverForIntegration,
  serverTitle,
  INTEGRATIONS_DESC,
  tabFromQuery,
  type IntegrationsTab,
} from './integrationsData'
import { attentionNote, needsAttention, loglmReceiving, rowPhrase, tileState, type ServerRow, type TileState } from './integrationHealth'
import { useIntegrationsState } from './IntegrationsState'
import AddIntegrationTab from './AddIntegrationTab'
import { buildCatalog, categoryLabels, savedCustomWithoutServer, type CatalogEntry } from './integrationCatalog'
import CustomIntegrationBuilder from './CustomIntegrationBuilder'
import DeclaredIntegrationsCard from './DeclaredIntegrationsCard'
import DeclaredSourcesCard from './DeclaredSourcesCard'
import IntegrationMark from './IntegrationMark'
import type { LinearChecks } from './LinearSettings'
import IntegrationWizard from './IntegrationWizard'
import IntegrationDetails from './IntegrationDetails'
import OAuthSignIn, { type OAuthOutcome } from './OAuthSignIn'
import { IntegrationFilterBar } from './IntegrationFilters'
import { NO_FILTERS, STATUS_LABELS, STATUS_ORDER, matchesIntegration } from './integrationFilter'
import RowMenu, { type RowItem } from './RowMenu'
import type { IntegrationMetadata } from '../../config/integrationSchema'
import type { InstanceCreated } from './useSettings'
import type { SectionProps } from './types'
import { useAuth } from '../../contexts/AuthContext'
import { AccessNote, needs, useWriteFailure } from './access'

const SWITCH_REFUSED = 'Your role can no longer switch integrations on or off.'

const canConfigure = (r: ServerRow) => !!r.integration?.fields?.length
/** security-detections' one setup action: fetch its rule repositories */
const FETCH_RULES = 'fetch_detection_rules'

/** What a new instance's save copied from its base, for the notice. */
const copiedPhrase = (c?: InstanceCreated) =>
  !c
    ? ''
    : c.not_copied
      ? ` Its tool classes were not copied, because ${c.not_copied}; its tools ask first.`
      : ` Copied ${c.classes} tool class${c.classes === 1 ? '' : 'es'} and ${c.bindings} binding${c.bindings === 1 ? '' : 's'} from its integration.`

export default function IntegrationsSection({ notify }: SectionProps) {
  const [searchParams, setSearchParams] = useSearchParams()
  // the OAuth callback's return (#6679): ?mcp_oauth=connected|failed&server=&reason=, shown once on that server's block
  const [oauthOutcome, setOauthOutcome] = useState<OAuthOutcome | null>(() => {
    const result = searchParams.get('mcp_oauth')
    const server = searchParams.get('server')
    return result && server ? { server, ok: result === 'connected', reason: searchParams.get('reason') } : null
  })
  // ?server=<id> (#6212): a blind spot's link lands on that source's row on Your integrations
  const wanted = searchParams.get('server')
  const asked = wanted ? { tab: 'mine' as const } : tabFromQuery(searchParams.get('tab'))
  // null until a tab is asked for or picked: then the section lands on one from what is configured
  const [chosen, setChosen] = useState<IntegrationsTab | null>(asked?.tab ?? null)
  // the custom builder, shown in place of the catalog grid; mounted throughout so a draft survives
  const [building, setBuilding] = useState(!!asked?.build)
  const [advanced, setAdvanced] = useState(false)
  // management's filters; the status counts set its Status filter
  const [mineFilters, setMineFilters] = useState(NO_FILTERS)
  const advancedRef = useRef<HTMLElement>(null)
  // a head or banner button brings its content into view; a tab click does not
  const panelRef = useRef<HTMLDivElement>(null)
  const [reveal, setReveal] = useState<{ n: number; to: 'panel' | 'advanced' }>({ n: 0, to: 'panel' })
  const openTab = (t: IntegrationsTab, build = false) => {
    setChosen(t)
    setBuilding(build)
    setReveal((r) => ({ n: r.n + 1, to: 'panel' }))
  }
  const openAdvanced = () => {
    setAdvanced(true)
    setReveal((r) => ({ n: r.n + 1, to: 'advanced' }))
  }
  useEffect(() => {
    if (!reveal.n) return
    const el = reveal.to === 'advanced' ? advancedRef.current : panelRef.current
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    el?.focus({ preventScroll: true })
  }, [reveal])
  const { mcp, int, health, phase, rows, setLoglm } = useIntegrationsState()
  const { can, refreshUser } = useAuth()
  const writeFailure = useWriteFailure()
  // each control on the route it calls
  const may = {
    server: can('put /api/mcp/servers/{server_name}/enabled'),
    // saving settings, and a server-less integration's or LogLM's own switch
    config: can('post /api/config/integrations'),
    remove: can('delete /api/config/integrations/{integration_id}'),
    fetchRules: can('post /api/detection-rules/update-all'),
    reloadServers: can('post /api/mcp/servers/reload'),
    build: can('post /api/custom-integrations/generate') && can('post /api/custom-integrations/save'),
  }
  const { reload: reloadExtensions } = useExtensions()
  const [busy, setBusy] = useState<string | null>(null)
  const [reloadingServers, setReloadingServers] = useState(false)
  const [linearChecks, setLinearChecks] = useState<LinearChecks>({})
  const [wizardFor, setWizardFor] = useState<IntegrationMetadata | null>(null)
  // the drawer adds another instance of wizardFor instead of editing it
  const [addingInstance, setAddingInstance] = useState(false)
  // the row being removed (its server name) and the saved integration or instance it removes
  const [removing, setRemoving] = useState<{ name: string; id: string } | null>(null)
  const { error, reload: reloadMcp, setServerEnabled } = mcp
  const { config: intCfg, reloadCustom, reload: reloadInt, saveIntegration, setIntegrationEnabled } = int
  const linear = intCfg.integrations.linear
  const ticketingState = !intCfg.enabled_integrations.includes('linear') || !linear?.ticketing ? 'Off'
    : !intCfg.secrets_set.linear?.api_key || !linear.team_id || !linear.workspace_id ? 'Setup incomplete'
    : !linearChecks.ticketing ? 'Configured' : linearChecks.ticketing.ok ? 'Read verified' : 'Read failed'
  const { instances, instances_allowed: instancesAllowed } = intCfg
  // an instance's row borrows its base's mark, category and description, under its own name
  const displayName = (name: string) => serverTitle(name, instances)
  const base = (name: string) => baseServerOf(name, instances)
  const openWizard = (i: IntegrationMetadata, adding = false) => {
    setAddingInstance(adding)
    setWizardFor(i)
  }

  // integrations/<id>.md (#5812): which rows a file manages, and the card's view
  const [declared, setDeclared] = useState<DeclaredIntegrations | null>(null)
  const [declaredKey, setDeclaredKey] = useState(0)
  // remote MCP sources waiting on a person (#5304): their card is under Advanced, so the count shows on both tabs
  const [pendingSources, setPendingSources] = useState(0)
  // why Fetch rules (update-all) is refused on this deployment, said before a click
  const [rulesRefused, setRulesRefused] = useState<string | null>(null)
  useEffect(() => {
    if (!may.fetchRules) return
    let live = true
    detectionRulesApi.listSources().then(
      (r) => live && setRulesRefused(r.data?.writes_refused || null),
      () => {}, // a fetch refused after all says why itself
    )
    return () => {
      live = false
    }
  }, [may.fetchRules])
  useEffect(() => {
    let live = true
    configApi.getDeclaredIntegrations().then(
      (r) => live && setDeclared(r.data),
      () => live && setDeclared(null),
    )
    configApi.getSources().then(
      (r) => live && setPendingSources(r.data.sources.filter((x) => x.status === 'pending').length),
      () => live && setPendingSources(0),
    )
    return () => {
      live = false
    }
  }, [declaredKey])
  const managedBy = useMemo(() => {
    const out = new Map<string, DeclaredIntegrations['integrations'][number]>()
    for (const d of declared?.declared ? declared.integrations : []) {
      out.set(d.id, d)
      for (const s of d.servers) out.set(s, d)
    }
    return out
  }, [declared])

  // state lives above the section, so a visit does not refetch: Refresh does
  const reload = () => {
    reloadMcp()
    reloadInt()
    health.reload()
    setDeclaredKey((k) => k + 1)
  }

  // Refresh only re-reads; this asks the backend to rebuild the server catalog
  // (the descriptors' mcp_servers) and apply it: changed servers reconnect, removed or disabled ones stop
  const onReloadServers = async () => {
    setReloadingServers(true)
    try {
      const { data } = await mcpApi.reloadServers()
      const n = data?.total_servers
      const failed = Object.entries(data?.failed ?? {})
      const parts = [typeof n === 'number' ? `${n} server${n === 1 ? '' : 's'} configured.` : '']
      if (data?.reconnected?.length) parts.push(`Reconnected ${data.reconnected.map(displayName).join(', ')}.`)
      if (data?.disconnected?.length) parts.push(`Stopped ${data.disconnected.map(displayName).join(', ')}.`)
      if (failed.length) {
        const why = failed.map(([name, err]) => `${displayName(name)}${err ? ` (${err})` : ''}`).join(', ')
        notify('err', ['Tool servers reloaded, but not every server came back.', ...parts, `Failed: ${why}.`].filter(Boolean).join(' '))
      } else {
        notify('ok', ['Tool servers reloaded.', ...parts].filter(Boolean).join(' '))
      }
    } catch (e) {
      const err = e as { response?: { data?: { detail?: unknown } }; message?: string }
      const detail = err.response?.data?.detail
      notify('err', writeFailure(e, 'Your role can no longer reload tool servers.', () => `Could not reload tool servers: ${typeof detail === 'string' ? detail : err.message || 'unknown error'}.`).text)
    } finally {
      setReloadingServers(false)
      // sessions may have changed even when some failed; a 4xx changed nothing, and the re-read is cheap
      reload()
    }
  }

  // a link followed while the section is open (the old ?tab= names included)
  const askedTab = asked?.tab ?? null
  const askedBuild = !!asked?.build
  useEffect(() => {
    if (askedTab) setChosen(askedTab)
    if (askedBuild) setBuilding(true)
    // a row asked for is never hidden by a filter
    if (wanted) setMineFilters(NO_FILTERS)
  }, [askedTab, askedBuild, wanted])

  // by category, keeping the server list's order; an instance sorts right after its base
  const connected = useMemo(() => {
    const order = new Map(rows.map((r, i) => [r.name, i]))
    const key = (name: string) => {
      const b = baseServerOf(name, instances)
      return [categoryRank(b), order.get(b) ?? order.get(name)!, b === name ? 0 : 1, order.get(name)!]
    }
    return rows
      .filter((r) => r.connected)
      .sort((a, b) => {
        const [x, y] = [key(a.name), key(b.name)]
        return x[0] - y[0] || x[1] - y[1] || x[2] - y[2] || x[3] - y[3]
      })
  }, [rows, instances])
  const catalog = useIntegrations()
  const connectedIds = useMemo(
    () => new Set([...intCfg.enabled_integrations, ...connected.flatMap((r) => (r.integration ? [r.integration.id] : []))]),
    [intCfg.enabled_integrations, connected],
  )
  const entries = useMemo(() => buildCatalog(catalog, rows, connectedIds), [catalog, rows, connectedIds])
  // each configured row counts in exactly one status
  const byState = useMemo(() => {
    const n: Record<TileState, number> = { attention: 0, healthy: 0, off: 0, unconfirmed: 0 }
    for (const r of connected) n[tileState(r)]++
    return n
  }, [connected])

  // gate M: MCP server on/off (agent tools)
  const onToggleMcp = async (name: string, want: boolean) => {
    setBusy(name)
    const res = await setServerEnabled(name, want)
    if (name === 'linear') {
      setLinearChecks(previous => ({ ticketing: previous.ticketing }))
      health.reload()
      reloadInt()
    }
    setBusy(null)
    if (res.ok) notify('ok', `${displayName(name)} ${want ? 'enabled' : 'disabled'}.`)
    else if (res.refused) refusedSwitch()
    else notify('err', `Could not start ${displayName(name)}${res.error ? `: ${res.error.replace(/\.$/, '')}` : ''}.`)
  }
  // a switch refused for a missing permission: re-read the person, so the switches show as values
  const refusedSwitch = () => {
    void refreshUser()
    notify('err', SWITCH_REFUSED)
  }

  // a server waiting on setup: the fetch restarts it once its rules are on disk
  const onFetchRules = async (name: string) => {
    setBusy(name)
    try {
      const res = await detectionRulesApi.updateAll()
      const results = ((res.data as { results?: { success?: boolean }[] })?.results ?? [])
      const ok = results.filter((r) => r.success).length
      notify(ok && ok === results.length ? 'ok' : 'err', `Fetched ${ok} of ${results.length} detection rule sources.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer fetch detection rules.', () => `Could not fetch detection rules: ${(e as { message?: string })?.message || 'request failed'}.`).text)
    } finally {
      setBusy(null)
      reloadMcp()
    }
  }

  const onRemove = async () => {
    if (!removing) return
    const { name, id } = removing
    setBusy(name)
    try {
      await configApi.deleteIntegration(id)
      if (id === 'linear') setLinearChecks({})
      notify('ok', !instances[name]
        ? `${displayName(name)} removed: its settings and stored credentials were deleted, and its server switched off.`
        : isServerless(name, instances)
        ? `${displayName(name)} removed: its settings, stored credentials, on/off state and health record were deleted.`
        : `${displayName(name)} removed: its settings, stored credentials, on/off state and tool classes were deleted, and its server stopped.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer remove integrations.', () => `Could not remove ${displayName(name)}: ${extractApiError(e, 'request failed')}.`).text)
    } finally {
      setBusy(null)
      setRemoving(null)
      reload()
    }
  }

  // a server-less integration's one switch is its own on/off: there is no tool server behind it
  const onToggleIntegration = async (name: string, id: string, want: boolean) => {
    setBusy(name)
    try {
      await setIntegrationEnabled(id, want)
      health.reload()
      notify('ok', `${displayName(name)} ${want ? 'enabled' : 'disabled'}.`)
    } catch (e) {
      notify('err', writeFailure(e, SWITCH_REFUSED, () => `Could not ${want ? 'enable' : 'disable'} ${displayName(name)}.`).text)
    }
    setBusy(null)
  }

  // master: one switch over both gates. An alert source's integration gate is its
  // collection; switching on never enables collection for a source with no saved settings.
  const onToggleMaster = async (name: string, id: string, want: boolean, collects = false, saved = true) => {
    setBusy(name)
    // on: the integration gate first, or the server's connect reads its settings as hidden
    if (want && saved) await setIntegrationEnabled(id, true).catch(() => undefined)
    const res = await setServerEnabled(name, want)
    try {
      if (!want) await setIntegrationEnabled(id, false)
      reloadExtensions()
      health.reload()
    } catch (e) {
      notify('err', writeFailure(e, SWITCH_REFUSED, () => `Could not ${want ? 'enable' : 'disable'} ${collects ? `alert collection from ${displayName(name)}` : `the ${id} panel`}.`).text)
    }
    setBusy(null)
    if (res.ok) notify('ok', `${displayName(name)} ${want ? 'enabled' : 'disabled'}.`)
    else if (res.refused) refusedSwitch()
    else notify('err', `Could not start ${displayName(name)}${res.error ? `: ${res.error.replace(/\.$/, '')}` : ''}.`)
  }

  // LogLM's one switch (#6089): finding intake
  const onToggleLoglm = async (want: boolean) => {
    setBusy('loglm')
    try {
      await setLoglm(want)
      reloadExtensions()
      notify('ok', want ? 'LogLM switched on: its findings are accepted again.' : 'LogLM switched off: its findings are refused and held by the sender until you switch it on.')
    } catch (e) {
      notify('err', writeFailure(e, SWITCH_REFUSED, () => `Could not switch LogLM ${want ? 'on' : 'off'}.`).text)
    }
    setBusy(null)
  }

  // the row the drawer belongs to: a connected one first (Splunk has two servers)
  const wizardRow = wizardFor
    ? (rows.find((r) => r.integration?.id === wizardFor.id && r.connected) ?? rows.find((r) => r.integration?.id === wizardFor.id))
    : undefined
  const ready = phase === 'ready'
  // the callback's outcome: said once, then dropped from the URL so a reload does not repeat it
  const oauthSaid = useRef(false)
  useEffect(() => {
    if (!oauthOutcome || oauthSaid.current) return
    oauthSaid.current = true
    const { server, ok, reason } = oauthOutcome
    notify(ok ? 'ok' : 'err', ok ? `${server}: signed in.` : `${server}: the sign-in did not complete${reason ? `: ${reason}` : ''}.`)
    setSearchParams((p) => {
      for (const k of ['mcp_oauth', 'server', 'reason']) p.delete(k)
      return p
    }, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  // ...and opens that server's details, or Advanced for a source with no row
  const oauthLanded = useRef(false)
  useEffect(() => {
    if (!oauthOutcome || !ready || oauthLanded.current) return
    oauthLanded.current = true
    const row = rows.find((r) => r.name === oauthOutcome.server)
    // a server still off lands on its drawer too, so the outcome and the switch are seen
    if (row && (row.connected || row.signsIn)) openDetails(row.name, !row.connected)
    else openAdvanced()
  }, [oauthOutcome, ready, rows])
  // with no tab asked for, a ready workspace with nothing configured lands on Catalog, once
  useEffect(() => {
    if (ready && chosen === null) setChosen(connected.length ? 'mine' : 'catalog')
  }, [ready, chosen, connected.length])
  const tab: IntegrationsTab = chosen ?? 'mine'
  // a reload from Advanced unmounts the table while it loads; bring Advanced back into view after
  const backToAdvanced = useRef<'off' | 'armed' | 'loading'>('off')
  useEffect(() => {
    if (!ready && backToAdvanced.current === 'armed') backToAdvanced.current = 'loading'
    else if (ready && backToAdvanced.current === 'loading') {
      backToAdvanced.current = 'off'
      advancedRef.current?.scrollIntoView({ block: 'start' })
    }
  }, [ready])

  // the details drawer's row, by server name, so it reads live state after a toggle
  const [detailsFor, setDetailsFor] = useState<string | null>(null)
  // a server the Catalog (or an OAuth return) opened before it is connected: its drawer resolves from every row
  const [detailsUnconnected, setDetailsUnconnected] = useState<string | null>(null)
  const openDetails = (name: string, unconnected = false) => {
    setDetailsUnconnected(unconnected ? name : null)
    setDetailsFor(name)
  }
  // while a reload has the rows empty (Fetch rules, a toggle), the drawer keeps the row it last read
  const lastDetails = useRef<ServerRow | undefined>(undefined)
  const detailsRow = detailsFor
    ? (connected.find((r) => r.name === detailsFor) ??
      (detailsUnconnected === detailsFor ? rows.find((r) => r.name === detailsFor) : undefined) ??
      (ready ? undefined : lastDetails.current))
    : undefined
  lastDetails.current = detailsRow

  // management: one filter bar over the configured rows
  const describe = (r: ServerRow) =>
    serverDescription(base(r.name)) ||
    r.integration?.description ||
    (r.judgement?.kind === 'mcp_source' ? 'Remote MCP source: its settings are under Advanced, in Declared sources.' : 'Custom MCP integration.')
  const mineCategories = categoryLabels(connected.map((r) => ({ category: categoryOf(base(r.name)) })))
  const mineApplied = mineCategories.includes(mineFilters.category) ? mineFilters : { ...mineFilters, category: '' }
  const shownRows = connected.filter((r) =>
    matchesIntegration(mineApplied, { name: displayName(r.name), description: describe(r), category: categoryOf(base(r.name)), status: tileState(r) }),
  )

  // once per server asked for: its row in view and focused, its note what the person reads first
  const landed = useRef<string | null>(null)
  useEffect(() => {
    if (!wanted || !ready || tab !== 'mine' || landed.current === wanted) return
    const row = panelRef.current?.querySelector<HTMLElement>(`tr[data-server="${CSS.escape(wanted)}"]`)
    if (!row) return
    landed.current = wanted
    row.scrollIntoView({ block: 'center' })
    row.focus({ preventScroll: true })
  }, [wanted, ready, tab, rows])

  // a pending change from the declared directory waits for a person in a card under Advanced
  const pendingCount = (declared?.declared ? declared.integrations.filter((d) => d.status === 'pending').length : 0) + pendingSources

  const tabs: [IntegrationsTab, string][] = [
    ['mine', 'Your integrations'],
    ['catalog', 'Catalog'],
  ]

  const removable = (r: ServerRow) => may.remove && !!(instances[r.name] || (r.saved && r.integration))
  // configuring saves the integration's settings
  const configurable = (r: ServerRow) => may.config && canConfigure(r)
  const askRemove = (r: ServerRow) => {
    setDetailsFor(null)
    setRemoving({ name: r.name, id: instances[r.name] ? r.name : r.integration!.id })
  }
  const configure = (r: ServerRow) => {
    setDetailsFor(null)
    openWizard(r.integration!)
  }
  const toggleFor = (r: ServerRow) => (
    <RowToggle row={r} busy={busy} may={may} onMcp={onToggleMcp} onMaster={onToggleMaster} onIntegration={onToggleIntegration} onLoglm={onToggleLoglm} />
  )
  // the row's one inline action: a setup it waits on, or the fix it needs
  const inlineAction = (r: ServerRow) =>
    r.setupAction === FETCH_RULES ? (
      may.fetchRules && <button className="btn primary int-act" disabled={busy === r.name || !!rulesRefused} title={rulesRefused || undefined} onClick={() => void onFetchRules(r.name)}>
        {busy === r.name ? 'Fetching…' : 'Fetch rules'}
      </button>
    ) : needsAttention(r) && configurable(r) ? (
      <button className="btn primary int-act" onClick={() => configure(r)}>Fix</button>
    ) : null
  const menuItems = (r: ServerRow): RowItem[] => [
    { label: 'Details', icon: 'info', onSelect: () => setDetailsFor(r.name) },
    ...(configurable(r) && !needsAttention(r) ? [{ label: 'Configure', icon: 'gear' as const, onSelect: () => configure(r) }] : []),
    ...(removable(r) ? [{ label: 'Remove', icon: 'trash' as const, onSelect: () => askRemove(r) }] : []),
  ]
  // a click anywhere on a row opens its details, except on its own controls (portaled menus bubble here too)
  const onRowClick = (e: ReactMouseEvent, name: string) => {
    if ((e.target as Element).closest('button, a, input, [role="menu"]')) return
    setDetailsFor(name)
  }
  const onRowKey = (e: ReactKeyboardEvent, name: string) => {
    if (e.target !== e.currentTarget || (e.key !== 'Enter' && e.key !== ' ')) return
    e.preventDefault()
    setDetailsFor(name)
  }
  // a connected catalog entry: its row's details, else its setup drawer, else the management view
  const onManage = (e: CatalogEntry) => {
    const row = connected.find((r) => r.name === e.server) ?? connected.find((r) => r.integration && r.integration.id === e.integration?.id)
    if (row) setDetailsFor(row.name)
    else if (e.integration && may.config) openWizard(e.integration)
    else openTab('mine')
  }

  const counts: [TileState | '', string][] = [
    ['', `${connected.length} configured`],
    ...STATUS_ORDER.map((s): [TileState, string] => [
      s,
      `${byState[s]} ${s === 'attention' ? (byState[s] === 1 ? 'needs attention' : 'need attention') : STATUS_LABELS[s].toLowerCase()}`,
    ]),
  ]

  return (
    <>
    <PageHead
      title="Integrations"
      description={INTEGRATIONS_DESC}
      actions={
        <>
          <button className="btn ghost" aria-expanded={advanced} aria-controls="int-advanced" onClick={() => (advanced ? setAdvanced(false) : openAdvanced())}>
            <Icon name="gear" /> Advanced
          </button>
          {may.build && <button className="btn ghost" onClick={() => openTab('catalog', true)}><Icon name="sparkle" /> Build custom</button>}
          {(may.config || may.server) && <button className="btn primary" onClick={() => openTab('catalog')}><Icon name="plus" /> Add integration</button>}
        </>
      }
    />
    <div className="settings-content-inner flex flex-col gap-4">
      <div className="wf-tabs int-tabs" role="tablist" aria-label="Integrations views">
        {tabs.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} className="wf-tab" onClick={() => { setChosen(k); setBuilding(false) }}>
            {label}
          </button>
        ))}
      </div>

      {pendingCount > 0 && (
        <div className="int-banner wait" role="status">
          <Icon name="clock" size={17} />
          <span className="int-banner-text">
            <b>{pendingCount} pending configuration change{pendingCount === 1 ? '' : 's'}.</b> Declared in Git, it waits for a person to review it.
          </span>
          <button className="btn int-act" onClick={openAdvanced}>Review changes</button>
        </div>
      )}

      <div ref={panelRef} tabIndex={-1} role="tabpanel" aria-label={tabs.find(([k]) => k === tab)?.[1]} className="int-panel flex flex-col gap-4">
      {phase === 'loading' && <EmptyState loading icon="link" title="Loading integrations…" />}
      {phase === 'error' && mcp.refused && <p className="text-sm text-tx-3">Integrations are not shown: your role can’t read them.</p>}
      {phase === 'error' && !mcp.refused && (
        <EmptyState error icon="alert" title="Couldn’t load MCP servers" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
      )}
      {ready && (!may.config || !may.server || !may.build) && (
        <AccessNote>
          {needs([
            (!may.config || !may.server) && 'Connecting, configuring or switching an integration takes access to change integrations',
            !may.build && 'building a custom integration takes access to install integrations',
          ])}
        </AccessNote>
      )}

      {tab === 'mine' && ready && connected.length === 0 && (
        <EmptyState
          compact
          icon="link"
          title="Nothing is connected yet"
          body="Connect a tool so agents can read from it and act through it."
          primary={may.config || may.server ? { label: 'Add integration', onClick: () => openTab('catalog'), icon: 'plus' } : undefined}
        />
      )}
      {tab === 'mine' && ready && connected.length > 0 && (
        <>
          <div className="int-counts" role="group" aria-label="Filter by status">
            {counts.map(([s, label]) => (
              <button
                key={s || 'all'}
                type="button"
                className="int-count"
                aria-pressed={mineApplied.status === s}
                onClick={() => setMineFilters({ ...mineFilters, status: s && mineApplied.status === s ? '' : s })}
              >
                {label}
              </button>
            ))}
          </div>
          <IntegrationFilterBar value={mineApplied} onChange={setMineFilters} categories={mineCategories} statusCounts={byState} />
        </>
      )}
      {tab === 'mine' && ready && connected.length > 0 && shownRows.length === 0 && (
        <EmptyState
          compact
          icon="filter"
          title="No integrations match"
          primary={{ label: 'Clear filters', onClick: () => setMineFilters(NO_FILTERS), icon: 'close' }}
        />
      )}
      {tab === 'mine' && ready && shownRows.length > 0 && (
        <div className="int-table-wrap">
        <table className="int-table">
          <thead>
            <tr>
              <th>
                Integration
                <span className="col-low-note">Last verified is hidden while Ask Vigil is open</span>
              </th>
              <th>Health</th>
              <th className="col-low">
                Last verified
                <InfoTip
                  label="About Last verified"
                  align="start"
                  source="Integration Health for this integration, from GET /api/integration-health."
                  calculation="When it was last confirmed working. Any other state is the server's own wording, in Health and in the row's details."
                  limit="No record, or not healthy, shows —. A failed read shows Could not read in Health, never Good."
                />
              </th>
              <th>On</th>
              <th className="col-act"><span className="sr-only">Action</span></th>
            </tr>
          </thead>
          <tbody>
            {shownRows.map((r) => {
              const phrase = rowPhrase(r)
              // a refused fact Vigil needs is a fault on a Good row too: its text stays in the row
              const fix = needsAttention(r)
              const healthy = r.judgement?.state === 'healthy' && !!r.judgement.since
              return (
              <tr
                key={r.name}
                data-server={r.name}
                tabIndex={0}
                aria-label={`${displayName(r.name)}: open details`}
                data-wanted={r.name === wanted || undefined}
                className="int-row"
                onClick={(e) => onRowClick(e, r.name)}
                onKeyDown={(e) => onRowKey(e, r.name)}
              >
                <td>
                  <div className="int-ident">
                    <IntegrationMark logo={logoForServer(base(r.name))} category={categoryOf(base(r.name))} />
                    <div className="min-w-0">
                      <span className="int-name">{displayName(r.name)}</span>
                      <span className="int-sub">{categoryOf(base(r.name))}</span>
                    </div>
                  </div>
                </td>
                <td>
                  {r.name === 'linear' && <span className="int-sub">Ticketing · {ticketingState}</span>}
                  {r.name === 'linear' && <span>Agent tools · </span>}
                  {r.level ? <LevelBadge level={r.level} variant="pill" /> : <span className="int-neutral"><Clamp text={phrase || r.word || '—'} /></span>}
                  {fix && <span className="int-sub int-note poor"><Clamp text={attentionNote(r)} /></span>}
                  {r.setupAction === FETCH_RULES && may.fetchRules && rulesRefused && <span className="int-sub int-note"><Clamp text={rulesRefused} /></span>}
                </td>
                <td className="col-low">
                  {healthy ? (
                    <time dateTime={r.judgement!.since!} title={r.judgement!.since!}><Clamp text={phrase} /></time>
                  ) : (
                    <span>—</span>
                  )}
                </td>
                <td>{toggleFor(r)}{r.name === 'linear' && <span className="int-sub">Agents</span>}</td>
                <td className="col-act">
                  <div className="int-acts">
                    {inlineAction(r)}
                    <RowMenu label={`More actions for ${displayName(r.name)}`} items={menuItems(r)} />
                  </div>
                </td>
              </tr>
              )
            })}
          </tbody>
        </table>
        </div>
      )}

      {tab === 'catalog' && ready && !building && (
        <AddIntegrationTab
          entries={entries}
          busy={busy}
          onConnect={may.config ? (i) => openWizard(i) : undefined}
          onTurnOn={may.server ? (name) => onToggleMcp(name, true) : undefined}
          onSetUp={(name) => openDetails(name, true)}
          onManage={onManage}
          onBuild={may.build ? () => setBuilding(true) : undefined}
        />
      )}

      {/* mounted on every view so a draft survives a visit elsewhere */}
      {/* no display class on this div: one would override hidden */}
      <div hidden={!(tab === 'catalog' && building && may.build)}>
        <button className="btn ghost mb-3" onClick={() => setBuilding(false)}><Icon name="chevL" /> Back to catalog</button>
        <CustomIntegrationBuilder
          notify={notify}
          onWrote={reloadCustom}
          onSaved={reload}
        />
      </div>
      </div>

      {/* Refresh, Reload servers and the declared directory: out of the routine view, one entry point */}
      {advanced && (
        <section id="int-advanced" ref={advancedRef} tabIndex={-1} className="int-advanced flex flex-col gap-4" aria-label="Advanced">
          <div className="int-advanced-head">
            <span className="min-w-0">
              <h3 className="int-advanced-title">Advanced</h3>
              <span className="int-sub">
                Server reloads and settings declared in Git. The audit feed to a SIEM is in <Link to="/settings?section=audit">Settings › Audit</Link>.
              </span>
            </span>
            <span className="flex flex-wrap gap-2 justify-end">
              <button className="btn ghost" onClick={() => { backToAdvanced.current = 'armed'; reload() }} title="Re-reads the status shown here. Changes nothing on the server.">
                <Icon name="refresh" /> Refresh
              </button>
              {may.reloadServers && <button
                className="btn ghost"
                onClick={() => { backToAdvanced.current = 'armed'; void onReloadServers() }}
                disabled={reloadingServers}
                aria-busy={reloadingServers}
                title="Re-reads tool server settings and applies them without restarting Vigil: new servers appear, changed ones reconnect, and removed or disabled ones stop. Unchanged servers keep their session."
              >
                <Icon name="gear" /> {reloadingServers ? 'Reloading…' : 'Reload servers'}
              </button>}
              <button className="btn ghost icon" aria-label="Close Advanced" title="Close" onClick={() => setAdvanced(false)}>
                <Icon name="close" />
              </button>
            </span>
          </div>
          {ready && (
            <DeclaredSourcesCard
              notify={notify}
              health={health.sources ?? []}
              healthFailed={health.failed}
              saveCredentials={saveIntegration}
              onChanged={reload}
              oauthOutcome={oauthOutcome}
            />
          )}
          {ready && declared?.declared && <DeclaredIntegrationsCard notify={notify} view={declared} onChanged={reload} />}
        </section>
      )}

      {detailsRow && (
        <IntegrationDetails
          row={detailsRow}
          title={displayName(detailsRow.name)}
          category={categoryOf(base(detailsRow.name))}
          description={describe(detailsRow)}
          managedBy={(() => {
            const d = managedBy.get(detailsRow.name)
            return d && { file: d.file, pending: d.status === 'pending' }
          })()}
          loglm={detailsRow.loglm && <LoglmLines row={detailsRow} />}
          linearTicketing={detailsRow.name === 'linear' ? ticketingState : undefined}
          toggle={toggleFor(detailsRow)}
          notice={detailsRow.setupAction === FETCH_RULES && may.fetchRules ? rulesRefused : null}
          signIn={detailsRow.signsIn && (
            <OAuthSignIn
              server={detailsRow.name}
              notify={notify}
              onChanged={() => {
                if (detailsRow.name === 'linear') setLinearChecks(prev => ({ ticketing: prev.ticketing }))
                reload()
              }}
              outcome={oauthOutcome?.server === detailsRow.name ? oauthOutcome : null}
            />
          )}
          onClose={() => {
            setDetailsFor(null)
            setOauthOutcome(null)
          }}
          actions={
            <>
              {removable(detailsRow) && (
                <button type="button" className="vg-side-btn" disabled={busy === detailsRow.name} onClick={() => askRemove(detailsRow)}>
                  Remove
                </button>
              )}
              {detailsRow.setupAction === FETCH_RULES ? (
                may.fetchRules && <button type="button" className="vg-side-btn primary" disabled={busy === detailsRow.name || !!rulesRefused} title={rulesRefused || undefined} onClick={() => void onFetchRules(detailsRow.name)}>
                  {busy === detailsRow.name ? 'Fetching…' : 'Fetch rules'}
                </button>
              ) : configurable(detailsRow) ? (
                <button type="button" className="vg-side-btn primary" onClick={() => configure(detailsRow)}>
                  {needsAttention(detailsRow) ? 'Fix' : 'Configure'}
                </button>
              ) : null}
            </>
          }
        />
      )}

      <ConfirmDialog
        open={!!removing}
        title={`Remove ${removing ? displayName(removing.name) : ''}?`}
        confirmLabel="Remove"
        busy={!!removing && busy === removing.name}
        onClose={() => setRemoving(null)}
        onConfirm={() => void onRemove()}
        body={
          removing && !instances[removing.name] ? (
            'Deletes its settings, stored credentials and health record, and switches its server off. Its tool classes are kept for when you connect it again. This cannot be undone.'
          ) : (
            <>
              {isServerless(removing?.name ?? '', instances)
                ? 'Deletes its settings, stored credentials, on/off state and health record, and stops reading it.'
                : <>Deletes its settings, stored credentials, on/off state and <span className="mono">{removing?.name}_</span> tool classes, and stops its server.</>}
              {' '}The integration it is an instance of is not changed. This cannot be undone.
            </>
          )
        }
      />

      {wizardFor && (
        <IntegrationWizard
          key={`${wizardFor.id}:${addingInstance}`}
          integration={wizardFor}
          linearChecks={linearChecks}
          onLinearCheck={result => {
            setLinearChecks(prev => ({ ...prev, ...result }))
            if (result.agent) {
              health.reload()
              reloadMcp()
            }
          }}
          newInstance={addingInstance}
          savedIds={Object.keys(intCfg.integrations)}
          existingConfig={addingInstance ? {} : intCfg.integrations[wizardFor.id] || {}}
          secretsSet={addingInstance ? {} : intCfg.secrets_set[wizardFor.id] || {}}
          lastTest={addingInstance ? undefined : intCfg.last_test[wizardFor.id]}
          health={addingInstance ? undefined : wizardRow?.level}
          // a server-less integration not saved yet has no row: its own id places it
          category={categoryOf(addingInstance || !wizardRow ? serverForIntegration(wizardFor.id) : base(wizardRow.name))}
          // a saved integration's own drawer offers another instance, or says why it can't
          managedBy={addingInstance ? undefined : (managedBy.get(wizardFor.id) ?? managedBy.get(wizardRow?.name ?? ''))?.file}
          instancesAllowed={!addingInstance && !instances[wizardFor.id] && intCfg.integrations[wizardFor.id] ? instancesAllowed[wizardFor.id] : undefined}
          onAddAnother={() => openWizard(wizardFor, true)}
          onTested={() => {
            reloadInt()
            health.reload()
          }}
          onClose={() => setWizardFor(null)}
          onSave={async (id, cfg) => {
            const alreadyAdded = intCfg.enabled_integrations.includes(id)
            const created = (await saveIntegration(id, cfg))?.[id]
            const title = addingInstance ? serverTitle(id, { [id]: wizardFor.id }) : wizardFor.name
            health.reload()
            if (id === 'linear') {
              setLinearChecks(prev => ({ agent: prev.agent }))
              notify('ok', cfg.api_key && !cfg.team_id ? 'Key saved. Load teams and choose a destination.' : 'Linear settings saved. Run the relevant read checks.')
              return
            }
            // the save that created an instance (a later save from the same drawer only edits it)
            if (created) {
              if (isServerless(wizardFor.id)) {
                notify('ok', `${title} added. Vigil starts reading it within a minute.`)
                return
              }
              // load its server now rather than on the next sources pass
              await mcpApi.reloadServers().catch(() => undefined)
              reloadMcp()
              notify('ok', `${title} added.${copiedPhrase(created)} Turn it on with its switch to give agents its tools.`)
              return
            }
            // refresh the registry so a URL edit re-reads; saving alone doesn't enable
            const isExtension = wizardFor.fields?.some((f) => f.name === 'connectorUrl')
            if (isExtension) reloadExtensions()
            // no server row, so there is no toggle to point at
            const notRunning = savedCustomWithoutServer(wizardFor, rows) || isServerless(wizardFor.id, instances)
            // first save of a catalog server: adding it turns its tools on, as setup's dialog does (#6552)
            if (!alreadyAdded && !isExtension && !notRunning) {
              const res = await setServerEnabled(serverForIntegration(id), true)
              notify(
                res.ok ? 'ok' : 'err',
                res.ok
                  ? `${title} added and turned on.`
                  : `${title} configured, but could not start${res.error ? `: ${res.error.replace(/\.$/, '')}` : ''}. Turn it on with its switch once it is reachable.`,
              )
              return
            }
            notify(
              'ok',
              isExtension
                ? `${title} connected. Turn it on with the toggle to enable it.`
                : notRunning
                  ? `${title} configured.`
                  : `${title} configured. Enable it with the toggle if it isn’t already.`,
            )
          }}
        />
      )}
    </div>
    </>
  )
}

/** What LogLM's one switch covers: finding intake. */
function LoglmLines({ row }: { row: ServerRow }) {
  const s = row.loglm!
  return (
    <span className="int-sub">
      Finding intake: {s.intake_enabled ? `on · ${loglmReceiving(s)}` : `off · ${s.rejected_while_off ?? '—'} refused`}
    </span>
  )
}

/** Prose in a table cell: wraps, stops at two lines, full text on hover, while the row holds keyboard focus, and on a deep-linked row. */
function Clamp({ text }: { text: string }) {
  return text ? <span className="int-clamp" title={text}>{text}</span> : null
}

/** On/off. A connector-backed integration is one master switch over two gates:
 * the extension (gate D) and the MCP server / agent tools (gate M). A built-in alert
 * source's switch is the same over its collection and its agent tools. */
function RowToggle({ row, busy, may, onMcp, onMaster, onIntegration, onLoglm }: {
  row: ServerRow
  busy: string | null
  /** which switches the person may use: the server's, and the integration's own settings */
  may: { server: boolean; config: boolean }
  onMcp: (name: string, want: boolean) => void
  onMaster: (name: string, id: string, want: boolean, collects?: boolean, saved?: boolean) => void
  onIntegration: (name: string, id: string, want: boolean) => void
  onLoglm: (want: boolean) => void
}) {
  const { name, integration, isEnabled, masterOn, masterMixed, extConfigured, collects, saved } = row
  // a switch the person can't use reads as its value
  const value = (on: boolean, mixed?: boolean) => <span className="int-neutral">{mixed ? 'Partly on' : on ? 'On' : 'Off'}</span>
  const master = !!integration && (collects || row.isExtension) && !row.loglm && !row.serverless
  if ((row.loglm || (row.serverless && integration)) && !may.config) return value(masterOn)
  if (master && !(may.config && may.server)) return value(masterOn, masterMixed)
  if (!row.loglm && !(row.serverless && integration) && !master && !may.server) return value(isEnabled)
  // LogLM's switch is its finding intake, so it works with no row saved
  if (row.loglm) {
    return <Toggle checked={masterOn} label="Toggle LogLM" disabled={busy === name} onChange={onLoglm} />
  }
  if (row.serverless && integration) {
    return <Toggle checked={masterOn} label={`Toggle ${name}`} disabled={busy === name} onChange={(v) => onIntegration(name, integration.id, v)} />
  }
  if (collects && integration) {
    return (
      <Toggle
        checked={masterOn}
        mixed={masterMixed}
        label={`Toggle ${name}`}
        title={masterMixed ? 'Partly on — switch off to stop alert collection and agent tools' : undefined}
        disabled={busy === name}
        onChange={(v) => onMaster(name, integration.id, v, true, saved)}
      />
    )
  }
  if (row.isExtension && integration) {
    return (
      <Toggle
        checked={masterOn}
        mixed={masterMixed}
        label={`Toggle ${name}`}
        title={
          !extConfigured
            ? 'Configure the connector first'
            : masterMixed
              ? 'Partially enabled — toggle again to retry'
              : undefined
        }
        disabled={busy === name || !extConfigured}
        onChange={(v) => onMaster(name, integration.id, v)}
      />
    )
  }
  return <Toggle checked={isEnabled} label={`Toggle ${name}`} disabled={busy === name} onChange={(v) => onMcp(name, v)} />
}
