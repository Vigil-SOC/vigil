import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { isCancel } from 'axios'
import ipaddr from 'ipaddr.js'
import { useSearchParams } from 'react-router-dom'
import './timeline.css'
import { Icon } from '../../shared/icons'
import './attackSummary.css'
import { useFindings, useDashboardKpis } from './useFindings'
import { refreshOpenCases, useOpenCases } from '../../shared/openCases'
import type { Finding } from '../../data/data'
import { formatFindingScore } from '../../data/mappers'
import { useAttack, type LayerVerdict } from './useAttack'
import { EVENT_LIMIT, useTimeline } from './useTimeline'
import { EmptyState, FilterButton, FilterGroup } from '../../shared/ui'
import { DataTable, useTableSort, searchRows, sortRows, ColumnPicker } from '../../shared/DataTable'
import { pseudonymFilter } from '../../shared/pseudonymFilter'
import { baseFindingColumns, extraFindingColumns } from './findingsColumns'
import FindingPopup from './FindingPopup'
import ExclusionsSection from './ExclusionsSection'
import { findingsApi, timelineApi, type ExclusionView } from '../../services/api'
import { errorDetail } from '../cases/caseFormat'
import { saveText } from '../../shared/download'
import AttackTechniqueFindings from './AttackTechniqueFindings'
import { SEV_COLOR, TL_MONTHS, type TimelineEvent } from './attackData'
import type { ConsoleScreenProps } from '../../shared/types'
import { useToast } from '../../shell/toast'
import { useAuth } from '../../contexts/AuthContext'
import { ENTITIES_CLEAR } from '../../shell/landing'
import {
  isFindingsSeverityFilter,
  loadFindingsViewPreferences,
  saveFindingsViewPreferences,
} from './findingsPreferences'

type DashTab = 'findings' | 'attack' | 'timeline'

export default function DashboardScreen({ openChat, goSettings }: ConsoleScreenProps) {
  const [params, setParams] = useSearchParams()
  const { can } = useAuth()
  // a view whose read the server refuses this person is not offered (#6994)
  const tabs = ([
    ['findings', 'Findings', true],
    ['attack', 'ATT&CK', can('get /api/attack/techniques/rollup')],
    ['timeline', 'Timeline', can('get /api/timeline/range')],
  ] as [DashTab, string, boolean][]).filter(([, , ok]) => ok)
  const tab = tabs.find(([key]) => key === params.get('tab'))?.[0] ?? 'findings'
  const setTab = (key: DashTab) => {
    const next = new URLSearchParams(params)
    if (key === 'findings') next.delete('tab')
    else next.set('tab', key)
    setParams(next)
  }
  return (
    <>
      <div className="flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line tabbar">
        <div className="tabs" role="tablist" aria-label="Findings views">
          {tabs.map(([k, label]) => (
            <button
              key={k}
              role="tab"
              aria-selected={tab === k}
              className={`tab${tab === k ? ' active' : ''}`}
              onClick={() => setTab(k)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {tab === 'findings' && <FindingsTab openChat={openChat} goSettings={goSettings} />}
      {tab === 'attack' && <AttackTab />}
      {tab === 'timeline' && <TimelineTab />}
    </>
  )
}

const NDASH = '—'

function findingPrompt(f: Finding): string {
  const parts = [`${f.sev} severity`, `MITRE ${f.tech}${f.tactic !== NDASH ? ` (${f.tactic})` : ''}`, `source ${f.src}`]
  if (f.host !== NDASH) parts.push(`host ${f.host}`)
  if (f.user !== NDASH) parts.push(`user ${f.user}`)
  parts.push(`anomaly score ${formatFindingScore(f.score)}`)
  return `Investigate finding ${f.id} — ${parts.join(', ')}. What happened and what should I do next?`
}

const EXCLUSION_VIEWS: { value: ExclusionView; label: string }[] = [
  { value: 'hide', label: 'Hidden' },
  { value: 'include', label: 'Shown' },
  { value: 'only', label: 'Only excluded' },
]

function isExclusionView(value: string): value is ExclusionView {
  return EXCLUSION_VIEWS.some((v) => v.value === value)
}

function subnetFilter(value: string) {
  if (!value) return undefined
  if (!ipaddr.IPv4.isValidCIDRFourPartDecimal(value) && !ipaddr.IPv6.isValidCIDR(value)) return null
  const [network, bits] = ipaddr.parseCIDR(value)
  return (finding: Finding) => finding.ips?.some((ip) => {
    const address = ip.replace(/^\[|\]$/g, '')
    if (!ipaddr.isValid(address)) return false
    const parsed = ipaddr.parse(address)
    return parsed.kind() === network.kind() && parsed.match(network, bits)
  }) ?? false
}

function FindingsTab({ openChat, goSettings }: Pick<ConsoleScreenProps, 'openChat' | 'goSettings'>) {
  const { notify } = useToast()
  const { can, hasPermission } = useAuth()
  const clear = hasPermission(ENTITIES_CLEAR)
  // analyst-excluded IPs stay out of the queue unless asked for
  const [exView, setExView] = useState<ExclusionView>('hide')
  const [exclusionsKey, setExclusionsKey] = useState(0)
  const { rows, total, phase, error, refused, reload, staleAsOf } = useFindings(exView)
  const partial = phase === 'ready' && total > rows.length
  const { kpis, phase: kpiPhase, reload: reloadKpis } = useDashboardKpis()
  // the case count is its own read: it loads, fails and shows its notice apart from the findings figures
  const cases = useOpenCases()
  useEffect(() => { refreshOpenCases() }, [])
  const [initialPreferences] = useState(loadFindingsViewPreferences)
  const [query, setQuery] = useState('')
  const [range, setRange] = useState<DateRange>(EMPTY_RANGE)
  const { dateStart, dateEnd, validDateRange, hasDateFilter } = dateBounds(range)
  const [subnet, setSubnet] = useState('')
  const inSubnet = useMemo(() => subnetFilter(subnet.trim()), [subnet])
  const [sev, setSev] = useState(initialPreferences.severity)
  const [src, setSrc] = useState(initialPreferences.source)
  const [detailId, setDetailId] = useState<string | null>(null)
  const [pageSize, setPageSize] = useState(10)
  const [page, setPage] = useState(1)
  // null = untouched, so use each column's default visibility. An empty Set is
  // meaningfully different: the user unhid everything.
  const [hiddenCols, setHiddenCols] = useState<Set<string> | null>(
    initialPreferences.hiddenColumns ? new Set(initialPreferences.hiddenColumns) : null,
  )

  // derived from whatever entity keys the rows carry, so a new source needs no
  // code change here
  const allColumns = useMemo(() => {
    const base = baseFindingColumns(
      (f) => setDetailId(f.id),
      openChat && ((f) => openChat(findingPrompt(f))),
    )
    const extra = extraFindingColumns(rows)
    return [...base.slice(0, -1), ...extra, base[base.length - 1]]
  }, [rows, openChat])

  const defaultHidden = useMemo(
    () => new Set(allColumns.filter((c) => c.visible === false).map((c) => c.key)),
    [allColumns],
  )
  const effectiveHidden = hiddenCols ?? defaultHidden
  const columns = useMemo(
    () => allColumns.filter((c) => !effectiveHidden.has(c.key)),
    [allColumns, effectiveHidden],
  )

  const { sort, toggle: toggleSort } = useTableSort(allColumns, { key: 'time', dir: 'desc' })

  const srcOptions = useMemo(() => {
    const set = Array.from(new Set(rows.map((f) => f.src).filter((s) => s && s !== '—'))).sort()
    return [{ value: 'any', label: 'Any' }, ...set.map((s) => ({ value: s, label: s }))]
  }, [rows])

  useEffect(() => {
    if (phase === 'ready' && src !== 'any' && !srcOptions.some((option) => option.value === src)) {
      setSrc('any')
    }
  }, [phase, src, srcOptions])

  useEffect(() => {
    saveFindingsViewPreferences({
      severity: sev,
      source: src,
      hiddenColumns: hiddenCols ? [...hiddenCols].sort() : null,
    })
  }, [sev, src, hiddenCols])

  const matchesScope = useMemo(() => {
    const from = dateStart ? Date.parse(dateStart) : -Infinity
    const to = dateEnd ? Date.parse(dateEnd) : Infinity
    return (f: Finding) =>
      (!hasDateFilter || (f.ts !== undefined && f.ts >= from && f.ts <= to)) &&
      (!inSubnet || inSubnet(f))
  }, [dateStart, dateEnd, hasDateFilter, inSubnet])
  const invalidScope = !validDateRange || inSubnet === null
  // A role that hides identities filters the loaded rows by a typed pseudonym; a real value matches none (#7127).
  const findSearch = useCallback(
    (list: Finding[], q: string) => (clear ? searchRows(list, allColumns, q) : pseudonymFilter(list, q, (f) => [f.host, f.user, ...(f.ips ?? [])])),
    [clear, allColumns],
  )
  const filtered = useMemo(() => {
    if (invalidScope) return []
    const byFacet = rows.filter((f) => {
      if (!matchesScope(f)) return false
      if (sev !== 'any' && f.sev.toLowerCase() !== sev) return false
      if (src !== 'any' && f.src !== src) return false
      return true
    })
    // allColumns, not the visibility-filtered columns: search and sort must
    // still work on a field whose column the user hid (e.g. the active Time
    // sort key). The helpers only touch the column matching the query/sort key.
    return findSearch(byFacet, query)
  }, [rows, query, sev, src, invalidScope, matchesScope, findSearch])

  const sorted = useMemo(() => sortRows(filtered, allColumns, sort), [filtered, allColumns, sort])

  const [exporting, setExporting] = useState(false)
  // a holder's export has real values unless they ask for it hidden; anyone else's is always hidden
  const [hideIds, setHideIds] = useState(false)
  const exportControllerRef = useRef<AbortController | null>(null)
  useEffect(() => () => { exportControllerRef.current?.abort() }, [])
  // a search would confirm a real name, so a hidden export refuses it
  const searchRefused = (!clear || hideIds) && query.trim() !== ''

  const exportFindings = async () => {
    if (exporting || invalidScope) return
    if (searchRefused) {
      notify('err', 'Search isn’t available while identities are hidden. Clear the search or untick Hide identities.')
      return
    }
    const controller = new AbortController()
    exportControllerRef.current = controller
    setExporting(true)
    try {
      // The server builds the file with the same filters; sorting by a column it can't sort leaves the newest first.
      const sortBy = sort.key === 'time' ? 'timestamp' : sort.key === 'src' ? 'data_source' : undefined
      const { data } = await findingsApi.exportCsv({
        ...(sev !== 'any' ? { severity: sev } : {}),
        ...(src !== 'any' ? { data_source: src } : {}),
        exclusions: exView,
        ...(sortBy ? { sort_by: sortBy, sort_order: sort.dir } : {}),
        ...(hasDateFilter ? { start: dateStart, end: dateEnd } : {}),
        ...(subnet.trim() ? { subnet: subnet.trim() } : {}),
        ...(query.trim() ? { search: query.trim() } : {}),
      }, hideIds, controller.signal)
      if (controller.signal.aborted) return
      if (data.rows === 0) {
        notify('info', 'No matching findings to export.')
        return
      }
      saveText(`vigil-findings-${new Date().toISOString().slice(0, 10)}-identities-${data.identities}.csv`, data.content, 'text/csv')
      const rows = `${data.rows.toLocaleString()} finding${data.rows === 1 ? '' : 's'}`
      notify(
        data.truncated ? 'info' : 'ok',
        data.truncated
          ? `Exported the first ${rows} (the ${data.cap.toLocaleString()}-row cap); more match. Narrow the filters to export the rest. Identities ${data.identities}.`
          : `Exported ${rows} as CSV. Identities ${data.identities}.`,
      )
    } catch (error) {
      if (
        controller.signal.aborted
        || isCancel(error)
        || (error as { name?: string })?.name === 'AbortError'
      ) {
        return
      }
      notify('err', errorDetail(error, 'Failed to export findings.'))
    } finally {
      if (exportControllerRef.current === controller) {
        exportControllerRef.current = null
      }
      setExporting(false)
    }
  }

  // re-sorting keeps the same rows, so it doesn't reset the page
  useEffect(() => { setPage(1) }, [query, subnet, range, sev, src, pageSize, exView])

  const pageCount = Math.max(1, Math.ceil(sorted.length / pageSize))
  const safePage = Math.min(page, pageCount)
  const start = (safePage - 1) * pageSize
  const paged = sorted.slice(start, start + pageSize)
  const rangeLabel = sorted.length === 0
    ? '0 of 0'
    : `${start + 1}–${start + paged.length} of ${sorted.length}`

  const refresh = () => {
    reload()
    reloadKpis()
    refreshOpenCases()
  }

  const kpi = (n: number | undefined) => (n === undefined ? NDASH : String(n))
  const fk = kpis?.findings ?? undefined
  // what the case card says under its number; nothing for someone who can't read cases
  const caseNote = cases.noAccess
    ? 'You don’t have access to cases.'
    : cases.count === null
      ? ' '
      : [
          cases.limitedToTeams ? 'covers your teams' : 'not closed',
          cases.hidden > 0 ? `${cases.hidden.toLocaleString()} restricted not counted (any team or state)` : '',
        ].filter(Boolean).join(' · ')
  // a failed read names the figures it is about
  const notices = [
    kpiPhase === 'error' ? `Findings figures are ${kpis ? 'out of date' : 'unavailable'}.` : '',
    cases.failed && !cases.noAccess ? `The open cases figure is ${cases.count !== null ? 'out of date' : 'unavailable'}.` : '',
  ].filter(Boolean)

  return (
    <>
      {kpis?.findings === null && (
        <div className="exclusions-banner" role="status">
          <Icon name="lock" size={14} />
          Findings totals not shown: your role can’t read them.
        </div>
      )}
      {notices.length > 0 && (
        <div className="exclusions-banner" role="status">
          <Icon name="refresh" size={14} />
          {notices.join(' ')} Retrying automatically.
        </div>
      )}
      <div className="grid grid-cols-4 border-b border-line">
        <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0">
          <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Total Findings</span>
          <div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{kpi(fk?.total)}</span></div>
          <span className="text-xs text-tx-faint">{fk ? `${fk.critical} critical · ${fk.high} high` : ' '}</span>
        </div>
        <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0">
          <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Open cases</span>
          <div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{cases.count === null ? NDASH : cases.count.toLocaleString()}</span></div>
          <span className="text-xs text-tx-faint [overflow-wrap:anywhere]">{caseNote}</span>
        </div>
        <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0">
          <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Critical Alerts</span>
          <div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-crit">{kpi(fk?.critical)}</span></div>
          <span className="text-xs text-tx-faint">requires immediate attention</span>
        </div>
        <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0">
          <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">High Priority</span>
          <div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-high">{kpi(fk?.high)}</span></div>
          <span className="text-xs text-tx-faint">review within 24h</span>
        </div>
      </div>

      <div className="flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line">
        {/* A search by a real name or address would confirm it: off when identities are hidden (#6994). */}
        {clear && (
          <>
            <div className="search" style={{ maxWidth: 300 }}>
              <span><Icon name="search" /></span>
              <input aria-label="Search findings" placeholder="Search findings, hosts, techniques…" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            <div className="search" style={{ maxWidth: 240 }}>
              <input type="search" aria-label="Filter findings by subnet" placeholder="Subnet, e.g. 192.0.2.0/24"
                aria-invalid={inSubnet === null} value={subnet} onChange={(e) => setSubnet(e.target.value)} />
            </div>
          </>
        )}
        {!clear && (
          <div className="flex items-center gap-2 flex-wrap">
            <div className="search" style={{ maxWidth: 300 }}>
              <span><Icon name="search" /></span>
              <input aria-label="Filter findings by pseudonym" placeholder="Filter by pseudonym, e.g. HOST-91C2VW0E" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            <span className="pivot-note">Matches only the findings loaded on this page.</span>
          </div>
        )}
        <FilterButton
          activeCount={(sev !== 'any' ? 1 : 0) + (src !== 'any' ? 1 : 0) + (exView !== 'hide' ? 1 : 0) + (inSubnet ? 1 : 0) + (hasDateFilter ? 1 : 0)}
          onClearAll={() => { setSev('any'); setSrc('any'); setSubnet(''); setRange(EMPTY_RANGE); setExView('hide'); setHiddenCols(null) }}
        >
          <FilterGroup
            label="Severity"
            value={sev}
            onSelect={(value) => {
              if (isFindingsSeverityFilter(value)) setSev(value)
            }}
            options={[
              { value: 'any', label: 'Any' },
              { value: 'critical', label: 'Critical' },
              { value: 'high', label: 'High' },
              { value: 'medium', label: 'Medium' },
              { value: 'low', label: 'Low' },
            ]}
          />
          <FilterGroup label="Source" value={src} onSelect={setSrc} options={srcOptions} />
          <FilterGroup
            label="Excluded IPs"
            value={exView}
            onSelect={(value) => {
              if (isExclusionView(value)) setExView(value)
            }}
            options={EXCLUSION_VIEWS}
          />
          <ColumnPicker
            columns={allColumns}
            hidden={effectiveHidden}
            onToggle={(key) => setHiddenCols((h) => {
              const next = new Set(h ?? defaultHidden)
              if (next.has(key)) next.delete(key)
              else next.add(key)
              return next
            })}
          />
        </FilterButton>
        <div className="flex-1" />
        <button className="btn ghost icon" title="Refresh" onClick={refresh}><Icon name="refresh" /></button>
        {clear ? (
          <label className="flex items-center gap-2 text-[12px] text-tx2">
            <input type="checkbox" checked={hideIds} onChange={(e) => setHideIds(e.target.checked)} disabled={exporting} />
            Hide identities
          </label>
        ) : (
          <span className="text-xs text-tx-3">Identities hidden: the CSV reads pseudonyms made for it alone.</span>
        )}
        <button
          className="btn primary"
          disabled={exporting || invalidScope || searchRefused || (sorted.length === 0 && rows.length < 1000)}
          title={searchRefused
            ? 'Search isn’t available while identities are hidden. Clear the search or untick Hide identities.'
            : 'Export filtered findings as CSV, built on the server'}
          onClick={() => void exportFindings()}
        ><Icon name="download" /> {exporting ? 'Exporting…' : 'Export'}</button>
      </div>

      <div className="flex flex-wrap items-center gap-3 px-[22px] pb-3">
        <DateControls scope="Findings" range={range} changeRange={setRange} />
        {'days' in range && <span className="text-xs text-tx-3">Through {new Date(range.asOf).toLocaleString()} · Select the range again to refresh</span>}
      </div>
      {searchRefused && (
        <div className="exclusions-banner" role="status">
          <Icon name="lock" size={14} />
          Export is off while a search is set: a search would confirm a real name, and identities are hidden in this file. Clear the search{clear ? ' or untick Hide identities' : ''}.
        </div>
      )}
      {inSubnet === null && (
        <div className="exclusions-banner" role="alert">Enter an IPv4 or IPv6 subnet in CIDR notation, such as 192.0.2.0/24 or 2001:db8::/32.</div>
      )}
      {partial && (
        <div className="exclusions-banner" role="status">
          <Icon name="filter" size={14} />
          Search, filters and sorting apply to the {rows.length.toLocaleString()} loaded findings of {total.toLocaleString()} in this view.
          {(inSubnet || hasDateFilter || query.trim()) && ' Export reads every matching finding on the server, not only these.'}
        </div>
      )}
      {staleAsOf && (
        <div className="exclusions-banner" role="status">
          <Icon name="refresh" size={14} />
          Findings refresh failed. Showing results from {staleAsOf.toLocaleString()}. Retrying automatically.
        </div>
      )}
      {exView !== 'hide' && (
        <div className="exclusions-banner" role="status">
          <Icon name="eye" size={14} />
          {exView === 'only'
            ? 'Showing only findings that name an excluded IP. They stay out of the queue and KPIs.'
            : 'Showing excluded findings alongside the queue. Rows marked “excluded” name an excluded IP.'}
          <button className="btn ghost" onClick={() => setExView('hide')}>Hide them</button>
        </div>
      )}
      <div className="table-wrap list-scroll list-scroll-kpi">
        <DataTable
          columns={columns}
          rows={paged}
          rowKey={(f) => f.id}
          phase={phase}
          error={error}
          sort={sort}
          onSort={toggleSort}
          onRowClick={(f) => setDetailId(f.id)}
          onRetry={refused ? undefined : refresh}
          className="tbl findings-tbl"
          loadingMessage={<EmptyState loading table compact icon="search" title="Loading findings…" />}
          emptyMessage={
            invalidScope ? null : exView === 'only' && rows.length === 0 ? (
              <EmptyState
                table
                icon="filter"
                title="No findings name an excluded IP"
                body="Nothing is being hidden from the queue right now."
                primary={{ label: 'Back to the queue', onClick: () => setExView('hide'), icon: 'close' }}
              />
            ) : (
            <EmptyState
              table
              icon={rows.length === 0 ? 'shield' : 'filter'}
              title={partial ? 'No matches in loaded findings' : rows.length === 0 ? 'No findings yet' : 'No findings match this view'}
              body={partial ? 'Other findings may match. Clear search and filters to see the loaded rows.' : rows.length === 0 ? 'Ingest alerts or run a workflow to populate the findings queue.' : 'Clear search and filters to return to the full findings queue.'}
              primary={rows.length === 0 ? { label: 'Configure integrations', onClick: () => goSettings('integrations'), icon: 'link' } : { label: 'Clear filters', onClick: () => { setQuery(''); setSubnet(''); setRange(EMPTY_RANGE); setSev('any'); setSrc('any') }, icon: 'close' }}
            />
            )
          }
        />
      </div>
      <div className="pager">
        <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          Rows per page:
          <select
            className="pg-size"
            aria-label="Rows per page"
            value={pageSize}
            onChange={(e) => setPageSize(Number(e.target.value))}
          >
            {[10, 25, 50, 100].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </span>
        <span>{rangeLabel}</span>
        <span style={{ display: 'flex', gap: 6 }}>
          <button
            className="pg-btn"
            disabled={safePage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            title="Previous page"
          ><Icon name="chevL" size={14} /></button>
          <button
            className="pg-btn"
            disabled={safePage >= pageCount}
            onClick={() => setPage((p) => Math.min(pageCount, p + 1))}
            title="Next page"
          ><Icon name="chevR" size={14} /></button>
        </span>
      </div>
      {can('get /api/exclusions') && (
        <ExclusionsSection
          refreshKey={exclusionsKey}
          onChanged={refresh}
          onShowExcluded={() => setExView('only')}
        />
      )}
      <FindingPopup
        id={detailId}
        onClose={() => setDetailId(null)}
        onChanged={() => { reload(); reloadKpis(); setExclusionsKey((k) => k + 1) }}
      />
    </>
  )
}

function sevB(n: number, cls: string) {
  return n ? <span className={`scount ${cls}`}>{n}</span> : <span className="scount zero">·</span>
}

function verdictLabel(verdict: LayerVerdict): string {
  switch (verdict) {
    case 'rule':
      return 'rule'
    case 'loglm':
      return 'LogLM'
    case 'both':
      return 'both'
    case 'missed':
      return 'missed'
    default: {
      const _exhaustive: never = verdict
      return _exhaustive
    }
  }
}

function AttackTab() {
  const [range, setRange] = useState('All')
  const [conf, setConf] = useState(0)
  const [runDraft, setRunDraft] = useState('')
  const [runId, setRunId] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)
  const { data, phase, error, refused, reload } = useAttack(conf, range, runId)
  const toggle = (id: string) => setExpanded((cur) => (cur === id ? null : id))
  const [query, setQuery] = useState('')
  const [tactic, setTactic] = useState('')
  const resetTable = () => { setExpanded(null); setTactic(''); setQuery('') }
  const applyRun = () => {
    resetTable()
    setRunId(runDraft.trim())
  }

  const techniques = data?.techniques ?? []
  const coverage = Boolean(runId)
  const k = data?.kpis ?? { techniques: 0, detections: 0, critical: 0, high: 0 }
  const caught = techniques.filter((t) => t.verdict && t.verdict !== 'missed').length
  const missed = techniques.filter((t) => t.verdict === 'missed').length
  const ruleLayer = techniques.filter((t) => t.verdict === 'rule' || t.verdict === 'both').length
  const tacticDist = data?.tacticDist ?? []
  const maxTac = Math.max(1, ...tacticDist.map((t) => t[1]))
  const term = query.trim().toLowerCase()
  const visible = techniques.filter((t) => (!tactic || t.tactic === tactic) &&
    [t.id, t.name, t.tactic].some((field) => field?.toLowerCase().includes(term)))
  const sevList = data?.sevDist ?? []
  const sevTotal = sevList.reduce((a, s) => a + s[1], 0)
  const showSummary = phase !== 'error' && data?.runId === runId && !data.runError
  const ready = showSummary && phase === 'ready'
  const share = (n: number) => {
    if (!sevTotal) return '—'
    const pct = 100 * n / sevTotal
    return pct > 0 && pct < 0.1 ? '<0.1%' : pct < 100 && pct > 99.9 ? '>99.9%' : pct.toFixed(1) + '%'
  }
  const cols = coverage ? 6 : 9
  const excluded = coverage ? 0 : data?.excludedOccurrences ?? 0

  // refused: no tile or chart, so nothing reads as zero
  if (phase === 'error' && refused) return <EmptyState icon="lock" title="ATT&CK data not shown" body="Your role can’t read findings." />

  return (
    <>
      <div className="attack-tools flex items-center gap-3 flex-wrap px-[22px] py-[13px] border-b border-line">
        <span className="bar-cap">Run</span>
        <input
          className="field-input coverage-run-input"
          value={runDraft}
          placeholder="run id (optional)"
          aria-label="Coverage run id"
          onChange={(e) => setRunDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') applyRun() }}
        />
        <button className="btn ghost" disabled={!runDraft.trim()} onClick={applyRun}>Show coverage</button>
        {runId && (
          <button className="btn ghost" onClick={() => { setRunDraft(''); setRunId(''); resetTable() }}>Clear</button>
        )}
        <div className="flex-1" />
        {!coverage && (
          <>
            <div className="flex items-center flex-wrap gap-2">
              <span className="bar-cap">Time range</span>
              <div className="range-tabs">
                {['24h', '7d', '30d', 'All'].map((r) => (
                  <button key={r} className={range === r ? 'active' : ''} onClick={() => { setRange(r); setExpanded(null) }}>{r}</button>
                ))}
              </div>
            </div>
            <div className="conf-ctrl">
              <span className="bar-cap">Min confidence</span>
              <input type="range" min={0} max={0.99} step={0.01} value={conf} className="conf-range" aria-label="Minimum confidence threshold" onChange={(e) => { setConf(parseFloat(e.target.value)); setExpanded(null) }} />
              <span className="mono" style={{ color: 'var(--tx-2)', fontSize: '12.5px' }}>{conf.toFixed(2)}</span>
            </div>
          </>
        )}
        <button className="btn ghost icon" title="Refresh" aria-label="Refresh techniques" onClick={reload}><Icon name="refresh" /></button>
      </div>

      {showSummary && <div aria-busy={!ready} className="attack-kpis grid grid-cols-4 border-b border-line">
        {coverage ? (
          <>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Techniques</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{k.techniques.toLocaleString()}</span></div><span className="text-xs text-tx-faint">in this run</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Caught</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{caught}</span></div><span className="text-xs text-tx-faint">not missed</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Missed</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-crit">{missed}</span></div><span className="text-xs text-tx-faint">no correlated finding</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Rule layer</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{ruleLayer}</span></div><span className="text-xs text-tx-faint">rule or both</span></div>
          </>
        ) : (
          <>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Unique Techniques</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{k.techniques.toLocaleString()}</span></div><span className="text-xs text-tx-faint">observed across findings</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Total Detections</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1]">{k.detections.toLocaleString()}</span></div><span className="text-xs text-tx-faint">mapped to ATT&CK</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">Critical Severity</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-crit">{k.critical.toLocaleString()}</span></div><span className="text-xs text-tx-faint">detections by severity</span></div>
            <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0"><span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">High Severity</span><div className="flex items-baseline gap-2.5"><span className="text-[30px] font-semibold tracking-[-0.02em] leading-[1.1] text-high">{k.high.toLocaleString()}</span></div><span className="text-xs text-tx-faint">detections by severity</span></div>
          </>
        )}
      </div>}

      {showSummary && !coverage && techniques.length > 0 && (
        <div className="attack-summary" aria-busy={!ready}>
          <section>
            <h3>Detections by tactic</h3>
            <div className="attack-tactics" role="group" aria-label="Filter techniques by tactic">
              {tacticDist.map(([name, count]) => (
                <button key={name} type="button" aria-pressed={tactic === name} onClick={() => { setExpanded(null); setTactic(tactic === name ? '' : name) }}>
                  <span>{name}</span>
                  <strong>{count.toLocaleString()}</strong>
                  <span className="attack-track"><span style={{ width: `${100 * count / maxTac}%` }} /></span>
                </button>
              ))}
            </div>
          </section>
          <section>
            <h3>Severity split</h3>
            <div className="attack-split">
              <div className="attack-track" aria-hidden="true">
                {sevList.map(([name, count, color]) => <span key={name} style={{ flex: count, background: color }} />)}
              </div>
              {sevList.map(([name, count, color]) => (
                <div key={name} className="attack-severity">
                  <span style={{ background: color }} />{name}
                  <strong>{count.toLocaleString()}</strong>
                  <span>{share(count)}</span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      <div className="px-[22px] pb-6" style={coverage ? { paddingTop: 20 } : undefined}>
        <div className="bg-panel border border-line rounded-lg shadow-panel overflow-hidden">
          <div className="attack-filter flex flex-wrap items-center gap-2.5 px-[18px] py-[15px] border-b border-line-soft">
            <h3 className="text-[14.5px]">{coverage ? 'Techniques by layer' : 'Techniques by occurrence'}</h3>
            {ready && (techniques.length > 0 || tactic || query) && (
              <>
                <span className="text-xs text-tx-3" role="status">{visible.length} of {techniques.length}{tactic && ' · ' + tactic}</span>
                <input type="search" className="field-input" aria-label="Search techniques" placeholder="Technique ID, name or tactic" value={query} onChange={(e) => { setQuery(e.target.value); setExpanded(null) }} />
                {(tactic || query) && <button className="btn ghost" onClick={resetTable}>Clear filters</button>}
              </>
            )}
          </div>
          {ready && excluded > 0 && (
            <div className="px-[18px] py-2 border-b border-line-soft text-xs text-tx-3">
              {excluded} {excluded === 1 ? 'sighting' : 'sightings'} with no confidence not counted
            </div>
          )}
          <div className="table-wrap list-scroll list-scroll-attack">
            <table className="tbl attack-tbl">
              <thead>
                <tr>
                  {coverage ? (
                    <><th>ID</th><th>Name</th><th>Tactic</th><th>Verdict</th><th>Missed</th><th /></>
                  ) : (
                    <><th>ID</th><th>Name</th><th>Tactic</th>
                    <th>Total</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th /></>
                  )}
                </tr>
              </thead>
              <tbody>
                {phase === 'loading' && (
                  <tr><td colSpan={cols}><EmptyState loading table compact icon="graph" title="Loading techniques…" /></td></tr>
                )}
                {phase === 'error' && (
                  <tr><td colSpan={cols}><EmptyState error table icon="alert" title="Couldn’t load ATT&CK data" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} /></td></tr>
                )}
                {phase === 'ready' && data?.runId === runId && data.runError && (
                  <tr><td colSpan={cols}><EmptyState table icon="alert" title="Couldn’t read that run" body={data.runError} /></td></tr>
                )}
                {ready && techniques.length === 0 && (
                  <tr><td colSpan={cols}><EmptyState table icon="filter" title={coverage ? 'No techniques on this run' : 'No techniques at this confidence threshold'} body={coverage ? 'The run has no action-trace steps with a technique id.' : conf > 0 ? 'Techniques with no confidence are not counted above 0.' : 'Lower the confidence threshold or load findings with ATT&CK mappings.'} /></td></tr>
                )}
                {ready && techniques.length > 0 && !visible.length && (
                  <tr><td colSpan={cols}><EmptyState table icon="filter" title="No matching techniques" body="Clear filters to see all techniques in this view." /></td></tr>
                )}
                {ready && visible.map((t) => (
                  <Fragment key={t.id}>
                    <tr className={`clickable${expanded === t.id ? ' expanded' : ''}`} onClick={() => toggle(t.id)}>
                      <td><button className="id-cell" aria-expanded={expanded === t.id} onClick={(e) => { e.stopPropagation(); toggle(t.id) }}>{t.id}</button></td>
                      <td>{t.name}</td>
                      <td><span className="tactic-chip">{t.tactic}</span></td>
                      {coverage ? (
                        <>
                          <td>{t.verdict ? <span className={`coverage-verdict ${t.verdict}`}>{verdictLabel(t.verdict)}</span> : '—'}</td>
                          <td><span className="tot-badge">{t.missed?.length ?? 0}</span></td>
                        </>
                      ) : (
                        <>
                          <td><span className="tot-badge">{t.total}</span></td>
                          <td>{sevB(t.c, 'c')}</td><td>{sevB(t.h, 'h')}</td><td>{sevB(t.m, 'm')}</td><td>{sevB(t.l, 'l')}</td>
                        </>
                      )}
                      <td>
                        <span className="row-act">
                          <button aria-expanded={expanded === t.id} aria-label={`${expanded === t.id ? 'Hide' : 'Show'} ${coverage ? 'coverage' : 'findings'} for ${t.id}`} title={expanded === t.id ? (coverage ? 'Hide coverage' : 'Hide findings') : (coverage ? 'Show missed steps' : 'Show findings')} onClick={(e) => { e.stopPropagation(); toggle(t.id) }}>
                            <span className="caret" style={{ transform: expanded === t.id ? 'rotate(180deg)' : undefined }}><Icon name="chevD" size={14} /></span>
                          </button>
                        </span>
                      </td>
                    </tr>
                    {expanded === t.id && (
                      <tr className="tech-expand"><td colSpan={cols}><AttackTechniqueFindings techniqueId={t.id} coverage={coverage ? t : undefined} minConfidence={conf} timeRange={range.toLowerCase()} /></td></tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  )
}

const DAY = 86400000

function calendarDayIso(value: string, endOfDay = false): string | undefined {
  if (!value) return undefined
  const date = new Date(`${value}T${endOfDay ? '23:59:59.999' : '00:00:00'}`)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

interface TLBar {
  e: TimelineEvent
  left: number
  w: number
  top: number
  label: string
}
interface TLLayout {
  min: number
  max: number
  pxPerDay: number
  innerW: number
  plotH: number
  bars: TLBar[]
  ticks: { px: number; lab: string }[]
  grids: { px: number; h: number }[]
  dates: string
}

function computeLayout(events: TimelineEvent[], zoom: number, containerW: number): TLLayout {
  if (events.length === 0) {
    return { min: 0, max: 1, pxPerDay: 1, innerW: containerW || 800, plotH: 200, bars: [], ticks: [], grids: [], dates: '' }
  }
  const times = events.map((e) => e.t)
  const first = Math.min(...times)
  const last = Math.max(...times)
  const min = first - Math.max(1000, (last - first) * 0.025)
  const max = last + (first - min)
  const cw = Math.max(240, containerW)
  const w = Math.min(198, cw * 0.57)
  const innerW = cw * zoom
  // Leave room for the last label at Fit, even for a very short burst.
  const pxPerDay = (innerW - w - 32) * DAY / (max - min)
  const x = (t: number) => ((t - min) / DAY) * pxPerDay + 16

  const laneEnds: number[] = []
  const bars = events.map((e) => {
    const left = x(e.t)
    let lane = 0
    while (laneEnds[lane] !== undefined && laneEnds[lane] > left - 6) lane++
    laneEnds[lane] = left + w
    const d = new Date(e.t)
    const time = d.toTimeString().slice(0, 8)
    const date = `${d.getMonth() + 1}/${d.getDate()}`
    const label = max - min >= DAY
      ? `${date} ${time.slice(0, 5)} · ${e.sev}`
      : `${time} · ${e.sev} · ${e.tech || e.id.slice(-6)}`
    return { e, left, w, label, top: 56 + lane * 30 }
  })
  const plotH = 88 + laneEnds.length * 30
  const ticks: TLLayout['ticks'] = []
  const grids: TLLayout['grids'] = []
  const minStep = 96 * DAY / pxPerDay
  const step = [1000, 5000, 15000, 30000, 60000, 300000, 900000, 1800000, 3600000, 10800000, 21600000, 43200000]
    .find((ms) => ms >= minStep) ?? Math.ceil(minStep / DAY) * DAY
  const day = (d: Date) => `${TL_MONTHS[d.getMonth()]} ${d.getDate()}`
  const sameDay = new Date(min).toDateString() === new Date(max).toDateString()
  for (let t = Math.ceil(min / step) * step; t <= max; t += step) {
    const d = new Date(t)
    const px = x(t)
    const clock = d.toTimeString().slice(0, step < 60000 ? 8 : 5)
    const lab = step >= DAY ? day(d) : sameDay ? clock : `${day(d)} ${clock}`
    ticks.push({ px, lab })
    grids.push({ px, h: plotH - 66 })
  }
  const caption = (t: number) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
  const dates = caption(first) === caption(last) ? caption(first) : `${caption(first)} – ${caption(last)}`
  return { min, max, pxPerDay, innerW, plotH, bars, ticks, grids, dates }
}

type DateRange = { days: 1 | 7; asOf: number } | { from: string; to: string }

const EMPTY_RANGE: DateRange = { from: '', to: '' }

function dateBounds(range: DateRange) {
  const relative = 'days' in range
  const dateFrom = relative ? '' : range.from
  const dateTo = relative ? '' : range.to
  const dateStart = relative ? new Date(range.asOf - range.days * DAY).toISOString() : calendarDayIso(dateFrom)
  const dateEnd = relative ? new Date(range.asOf).toISOString() : calendarDayIso(dateTo, true)
  const validDateRange = !dateFrom || !dateTo || dateFrom <= dateTo
  const hasDateFilter = relative || Boolean(dateFrom || dateTo)
  return { dateFrom, dateTo, dateStart, dateEnd, validDateRange, hasDateFilter }
}

function DateControls({ scope, range, changeRange }: {
  scope: string
  range: DateRange
  changeRange: (next: DateRange) => void
}) {
  const relative = 'days' in range
  const { dateFrom, dateTo, validDateRange, hasDateFilter } = dateBounds(range)
  return (
    <div className="tl-date-filter" role="group" aria-label={scope + " date range"}>
      <div className="tl-toggle">
        {([1, 7] as const).map((days) => (
          <button key={days} type="button" aria-pressed={relative && range.days === days}
            className={relative && range.days === days ? 'active' : ''}
            onClick={() => changeRange({ days, asOf: Date.now() })}>
            {days === 1 ? 'Last 24h' : 'Last 7 days'}
          </button>
        ))}
      </div>
      <span className="tl-date-filter-title">Local dates</span>
      <label className="tl-date-field">
        <span>From</span>
        <input
          type="date"
          aria-label={scope + " start date"}
          aria-invalid={!validDateRange}
          max={dateTo || undefined}
          value={dateFrom}
          onChange={(e) => changeRange({ from: e.target.value, to: dateTo })}
        />
      </label>
      <label className="tl-date-field">
        <span>To</span>
        <input
          type="date"
          aria-label={scope + " end date"}
          aria-invalid={!validDateRange}
          min={dateFrom || undefined}
          value={dateTo}
          onChange={(e) => changeRange({ from: dateFrom, to: e.target.value })}
        />
      </label>
      {hasDateFilter && (
        <button type="button" className="tl-date-clear" onClick={() => changeRange(EMPTY_RANGE)}>Clear</button>
      )}
      {!validDateRange && (
        <span className="tl-date-error" role="alert">Start date must be on or before end date.</span>
      )}
    </div>
  )
}

function TimelineTab() {
  const { notify } = useToast()
  const [filter, setFilter] = useState<'all' | TimelineEvent['sev']>('all')
  const [range, setRange] = useState<DateRange>(EMPTY_RANGE)
  const [speed, setSpeed] = useState(1)
  const [zoom, setZoom] = useState(1)
  const [playing, setPlaying] = useState(false)
  const [containerW, setContainerW] = useState(800)
  const [detailId, setDetailId] = useState<string | null>(null)

  const scrollRef = useRef<HTMLDivElement>(null)
  const innerRef = useRef<HTMLDivElement>(null)
  const playheadRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
  const lastRef = useRef(0)
  const playTRef = useRef(0)
  const engagedRef = useRef(false)
  const playingRef = useRef(false)
  const speedRef = useRef(1)
  const downRef = useRef(false)

  const { dateStart, dateEnd, validDateRange, hasDateFilter } = dateBounds(range)
  const { events: tlEvents, hasMore, phase: tlPhase, error: tlError, refused: tlRefused, reload: reloadTimeline } = useTimeline(dateStart, dateEnd, validDateRange)
  const events = useMemo(() => tlEvents.filter((e) => filter === 'all' || e.sev === filter), [tlEvents, filter])
  const eventCountLabel = `${events.length} event${events.length === 1 ? '' : 's'}`
  const layout = useMemo(() => computeLayout(events, zoom, containerW), [events, zoom, containerW])
  const layoutRef = useRef(layout)
  layoutRef.current = layout

  const positionPlayhead = useCallback(() => {
    const inner = innerRef.current
    const ph = playheadRef.current
    const scroll = scrollRef.current
    const lo = layoutRef.current
    if (!inner || !ph) return
    const px = ((playTRef.current - lo.min) / DAY) * lo.pxPerDay + 16
    ph.style.left = px + 'px'
    ph.style.height = lo.plotH - 44 + 'px'
    ph.style.display = engagedRef.current ? 'block' : 'none'
    inner.classList.toggle('engaged', engagedRef.current)
    if (engagedRef.current) {
      inner.querySelectorAll<HTMLElement>('.tl-bar').forEach((el) => {
        el.classList.toggle('fut', Number(el.dataset.t) > playTRef.current)
      })
    } else {
      inner.querySelectorAll<HTMLElement>('.tl-bar.fut').forEach((el) => el.classList.remove('fut'))
    }
    if (playingRef.current && scroll) {
      const target = px - scroll.clientWidth * 0.5
      scroll.scrollLeft = Math.max(0, Math.min(lo.innerW - scroll.clientWidth, target))
    }
  }, [])

  useLayoutEffect(() => {
    const el = scrollRef.current
    if (!el) return
    setContainerW(el.clientWidth || 800)
    const ro = new ResizeObserver(() => setContainerW(el.clientWidth || 800))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    if (!engagedRef.current) playTRef.current = layout.min
    positionPlayhead()
  }, [layout, positionPlayhead])

  useEffect(() => () => { if (rafRef.current) cancelAnimationFrame(rafRef.current) }, [])

  const pause = useCallback(() => {
    playingRef.current = false
    setPlaying(false)
    if (rafRef.current) cancelAnimationFrame(rafRef.current)
    rafRef.current = null
  }, [])

  const step = useCallback((ts: number) => {
    if (!playingRef.current) return
    const lo = layoutRef.current
    const dt = (ts - lastRef.current) / 1000
    lastRef.current = ts
    playTRef.current += (lo.max - lo.min) * speedRef.current * dt / 12
    if (playTRef.current >= lo.max) {
      playTRef.current = lo.max
      positionPlayhead()
      pause()
      return
    }
    positionPlayhead()
    rafRef.current = requestAnimationFrame(step)
  }, [positionPlayhead, pause])

  const play = useCallback(() => {
    if (playTRef.current >= layoutRef.current.max - 1) playTRef.current = layoutRef.current.min
    engagedRef.current = true
    // honour the OS reduced-motion preference: snap to the end instead of
    // animating the scrub through every frame
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      playTRef.current = layoutRef.current.max
      positionPlayhead()
      return
    }
    playingRef.current = true
    setPlaying(true)
    lastRef.current = performance.now()
    rafRef.current = requestAnimationFrame(step)
  }, [step, positionPlayhead])

  const togglePlay = () => (playingRef.current ? pause() : play())

  const setFromX = (clientX: number) => {
    const inner = innerRef.current
    const lo = layoutRef.current
    if (!inner) return
    const r = inner.getBoundingClientRect()
    const px = clientX - r.left
    let t = lo.min + ((px - 16) / lo.pxPerDay) * DAY
    t = Math.max(lo.min, Math.min(lo.max, t))
    playTRef.current = t
    engagedRef.current = true
    positionPlayhead()
  }

  const changeFilter = (f: typeof filter) => {
    pause()
    engagedRef.current = false
    positionPlayhead()
    setFilter(f)
    setZoom(1)
    scrollRef.current?.scrollTo(0, 0)
  }
  const resetTimelineState = () => changeFilter('all')
  const changeRange = (next: DateRange) => {
    resetTimelineState()
    setRange(next)
  }
  const clearDateRange = () => changeRange(EMPTY_RANGE)
  const setZoomF = (f: number) => setZoom((z) => Math.max(1, Math.min(12, z * f)))
  const fit = () => {
    pause()
    engagedRef.current = false
    playTRef.current = layoutRef.current.min
    if (scrollRef.current) scrollRef.current.scrollTo(0, 0)
    setZoom(1)
    positionPlayhead()
  }
  const exportCsv = async () => {
    if (!validDateRange) return
    try {
      // The server exports the date range before the local severity filter.
      const { data } = await timelineApi.exportCsv({ start: dateStart, end: dateEnd, limit: EVENT_LIMIT })
      saveText('timeline-events.csv', data.content, 'text/csv')
      notify('ok', `Exported ${data.rows.toLocaleString()} event${data.rows === 1 ? '' : 's'} as CSV${data.truncated ? ` (the latest ${data.rows.toLocaleString()}; narrow the date range for earlier ones)` : ''}.`)
    } catch (error) {
      notify('err', errorDetail(error, 'Failed to export the timeline.'))
    }
  }

  return (
    <>
      <div className="tl-controls">
        <span className="tl-count">{tlPhase === 'loading' ? 'Loading…' : tlPhase === 'error' ? (tlRefused ? 'Not shown' : 'Couldn’t load') : eventCountLabel}</span>
        <DateControls scope="Timeline" range={range} changeRange={changeRange} />
        <div className="grow" />
        <button className="tl-iconbtn" title="Zoom in" disabled={!events.length || zoom >= 12} onClick={() => setZoomF(1.5)}><Icon name="zoomIn" /></button>
        <button className="tl-iconbtn" title="Zoom out" disabled={zoom <= 1} onClick={() => setZoomF(1 / 1.5)}><Icon name="zoomOut" /></button>
        <button className="tl-iconbtn" title="Fit all events" disabled={!events.length} onClick={fit}><Icon name="fit" /></button>
        <button className={`tl-iconbtn play${playing ? ' on' : ''}`} title={playing ? 'Pause timeline' : 'Play timeline'} disabled={!events.length} onClick={togglePlay}>
          <Icon name={playing ? 'pause' : 'play'} />
        </button>
        <div className="tl-seg">
          {[1, 2, 4].map((s) => (
            <button key={s} className={speed === s ? 'active' : ''} onClick={() => { setSpeed(s); speedRef.current = s }}>{s}×</button>
          ))}
        </div>
        <button className="tl-iconbtn" title="Export date range, all severities (CSV)" disabled={!validDateRange} onClick={() => void exportCsv()}><Icon name="download" /></button>
      </div>
      {hasMore && (
        <div className="exclusions-banner" role="status">
          Showing the latest {tlEvents.length} events before severity filtering. CSV includes all severities. Narrow the date range to see earlier activity.
        </div>
      )}
      {tlPhase === 'ready' && tlEvents.length > 0 && (
        <div className="tl-summary" role="group" aria-label="Filter displayed events by severity">
          <button type="button" aria-pressed={filter === 'all'} onClick={() => changeFilter('all')}>All {tlEvents.length}</button>
          {(Object.keys(SEV_COLOR) as TimelineEvent['sev'][]).map((sev) => {
            const count = tlEvents.filter((e) => e.sev === sev).length
            return count > 0 && (
              <button key={sev} type="button" aria-pressed={filter === sev} onClick={() => changeFilter(filter === sev ? 'all' : sev)}>
                <i style={{ background: SEV_COLOR[sev] }} />{sev} {count}
              </button>
            )
          })}
          <span>{filter !== 'all' && 'CSV includes all severities · '}{'days' in range && `Through ${new Date(range.asOf).toLocaleString()} · `}Drag to scrub · Select a finding to investigate</span>
        </div>
      )}
      {tlPhase === 'error' && tlRefused && <EmptyState icon="lock" title="Timeline not shown" body="Your role can’t read findings." />}
      {tlPhase === 'error' && !tlRefused && (
        <EmptyState error icon="alert" title="Couldn’t load the timeline" body={tlError} primary={{ label: 'Retry', onClick: () => { resetTimelineState(); reloadTimeline() }, icon: 'refresh' }} />
      )}
      {tlPhase === 'ready' && events.length === 0 && (
        <EmptyState
          icon="clock"
          title={!validDateRange ? 'Invalid date range' : hasDateFilter ? 'No events match this date range' : 'No timeline events yet'}
          body={!validDateRange ? 'Choose a start date on or before the end date.' : hasDateFilter ? 'Try a wider date range or clear the filter.' : 'Ingest findings to build an investigation timeline.'}
          primary={hasDateFilter ? { label: 'Clear date range', onClick: clearDateRange, icon: 'filter' } : undefined}
        />
      )}
      <div className="tl-scroll" hidden={!events.length} ref={scrollRef}>
        <div
          className="tl-inner"
          ref={innerRef}
          style={{ width: layout.innerW, height: layout.plotH }}
          onPointerDown={(e) => {
            if ((e.target as HTMLElement).closest('.tl-bar')) return
            downRef.current = true
            pause()
            setFromX(e.clientX)
            try { innerRef.current?.setPointerCapture(e.pointerId) } catch { /* noop */ }
          }}
          onPointerMove={(e) => { if (downRef.current) setFromX(e.clientX) }}
          onLostPointerCapture={() => { downRef.current = false }}
          onPointerUp={() => { downRef.current = false }}
        >
          {layout.grids.map((g, i) => (
            <div key={`g${i}`} className="tl-grid" style={{ left: g.px, height: g.h }} />
          ))}
          <div className="tl-axis-line" />
          <div className="tl-month" style={{ left: 16 }}>{layout.dates} · Local time</div>
          {layout.ticks.map((t, i) => (
            <Fragment key={`t${i}`}>
              <div className="tl-tlabel" style={{ left: t.px }}>{t.lab}</div>
              <div className="tl-tlabel bottom" style={{ left: t.px }}>{t.lab}</div>
            </Fragment>
          ))}
          {layout.bars.map(({ e, left, top, w, label }) => {
            const description = [e.sev, e.kind, e.id, e.tech, new Date(e.t).toLocaleString()].filter(Boolean).join(' · ')
            return (
              <button
                type="button" key={e.id} className="tl-bar" data-t={e.t}
                disabled={e.kind !== 'finding'} style={{ left, top, width: w }}
                title={description} aria-label={description}
                onClick={() => { pause(); setDetailId(e.id) }}
              >
                <i style={{ background: SEV_COLOR[e.sev] }} />
                <span>{label}</span>
              </button>
            )
          })}
          <div className="tl-playhead" ref={playheadRef} style={{ display: 'none' }} />
        </div>
      </div>
      <FindingPopup id={detailId} onClose={() => setDetailId(null)} />
    </>
  )
}
