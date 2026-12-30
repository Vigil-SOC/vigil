import { Fragment, useEffect, useRef, useState } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { Breadcrumb } from '../../shared/Breadcrumb'
import type { ConsoleScreenProps } from '../../shared/types'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { detectionRulesApi, type RuleEnforcement } from '../../services/api'
import { useAuth } from '../../contexts/AuthContext'
import { Empty, Failure } from '../shared/x1'
import { TabStrip } from '../../shared/TabStrip'
import { Icon } from '../../shared/icons'
import RuleExceptions, { KEEP_DAYS } from './RuleExceptions'
import RuleFindings from './RuleFindings'
import RuleStages from './RuleStages'
import RuleImport from './RuleImport'
import DeployAgain from './DeployAgain'
import Emulate from './Emulate'
import Engagements from './Engagements'
import { IMPORT_HELD, IMPORT_STATE, stageLine, waitingNote, type Stage, type StageFields } from './ruleStage'
import CoverageMap from './CoverageMap'
import RolloutMetrics from './RolloutMetrics'
import ProposedRules from './ProposedRules'
import { useRolloutMetrics } from './useRolloutMetrics'
import FindingPopup from '../dashboard/FindingPopup'
import ProofCardExport from './ProofCardExport'
import { RuleImportDialog } from './RuleLibraryDialogs'
import { useToast } from '../../shell/toast'
import { RulesLoading } from './DetectionsLoading'
import { spanText } from '../../shared/duration'
import './detections.css'

// A refused listing read: said in words, with no rows left that read as current.
const REFUSED_READ = 'Your role can’t read detection rules.'

type RuleHealth =
  | 'fails_to_run'
  | 'data_silent'
  | 'missing_field'
  | 'never_fired'
  | 'fires'
  | 'disabled'
  | 'no_fire_data'
type View = RuleHealth | 'attention' | 'all'
type Flag = 'noisy' | 'quiet' | 'accurate' | 'silent' | 'drift' | 'kept'
type FlagView = Flag | 'caught'
type Sort = 'worst' | 'most_fires' | 'fewest_fires' | 'name'
const SORTS: { key: Sort; label: string }[] = [
  { key: 'worst', label: 'Worst first' },
  { key: 'most_fires', label: 'Most fires' },
  { key: 'fewest_fires', label: 'Fewest fires' },
  { key: 'name', label: 'Name A–Z' },
]
type Siem = 'elastic' | 'splunk' | 'wazuh' | 'azure_sentinel' | 'microsoft_defender'
type EvidenceState = 'unable_to_fire' | 'has_evidence' | 'not_tested' | 'unknown' | 'no_evidence'
/** Another rule cited on the same emulated steps: this rule's steps sit inside its, its sit inside this rule's, or they are the same. */
interface Overlap {
  rule_id: number
  name: string | null
  tool: string | null
  steps: number
  runs: number
  relation: 'inside' | 'contains' | 'same'
}

interface RuleRow extends StageFields {
  rule_id: number
  name: string
  language: string
  tool: string
  techniques: string[]
  /** Its latest version: the one an Emulate proves. */
  version: number | null
  /** The data source its Sees check reads: an index pattern, decoder or index/sourcetype. */
  where: string | null
  health: RuleHealth
  /** Failing checks past Runs and Sees, worst first. */
  flags: Flag[]
  /** Its Caught check passed: it alerted on a real or replayed attack. */
  caught: boolean
  /** Its stored Caught result's time, and whether that pass is older than the rollout limit. */
  caught_at?: string | null
  stale?: boolean
  /** Its newest compose run's labelled variations (checks.resilience): caught/total null under 2 decided. */
  resilience?: Variations | null
  /** Its worst problem across every check: a health state, a flag, or caught. */
  worst: RuleHealth | Flag | 'caught'
  why: string
  /** The failing check's reason as stored, when it says more than ``why``. */
  raw: string | null
  /** Findings Vigil traced to it (else that name it) in the fires window. */
  fires: number
  /** Alerts the SIEM itself counted (Quiet), and over how many days; null when it reports none. */
  /** Findings that carry its name but also another listed copy's: counted on neither. */
  fires_unsure: number
  siem_alerts: number | null
  siem_days: number | null
  checks_passing: number
  checks_run: number
  /** Its active exceptions, and the hits they silenced in the days the runner keeps. */
  exceptions?: number
  /** Judged-false counts from the Accurate sweep, or null before one wrote them. */
  false_split?: FalseSplit | null
  /** Vigil rules only: how many stage moves it has (its rollout fields are StageFields). */
  stage_moves?: number
  silenced?: number
  /** The import check on a repo rule's latest version (checks.import); null before the hold. */
  import_result?: keyof typeof IMPORT_STATE | null
  import_reason?: string | null
  /** Its evidence within the proof age, read from stored facts, with the reason and the facts it read. */
  evidence?: { state: EvidenceState; reason: string; facts: Record<string, string> }
  overlaps?: Overlap[]
}

interface Variations {
  technique: string
  caught: number | null
  total: number | null
  unknown: number
  not_separable: number
  missed: string[]
  at: string
  stale: boolean
}

/** "caught N of M · <date>" beside the Caught chip, as its staleness is shown; nothing without a ratio. */
function VariationsLine({ v }: { v?: Variations | null }) {
  if (!v || v.total == null || v.caught == null) return null
  const more = [v.unknown && `${v.unknown} unknown`, v.not_separable && `${v.not_separable} not separable`].filter(Boolean).join(', ')
  const title = `${v.technique}: caught ${v.caught} of ${v.total} variations in its newest emulation${v.missed.length ? `; missed ${v.missed.join(', ')}` : ''}${more ? `; ${more} left out` : ''}`
  return (
    <span className="de-stale" title={title}>
      caught <span>{v.caught} of {v.total}</span> <span>· {v.at.slice(0, 10)}</span>{v.stale && <> <span>· stale</span></>}
    </span>
  )
}

interface FalseSplit {
  expected: number
  too_broad: number
  data: number
  other: number
  not_given: number
  false_person: number
  false_agent: number
  case_close: number
}

interface SiemTally {
  rules: number
  cant_fire: number
  not_checked: number
  can_fire: number
}

interface RulesReport {
  /** Rows, one per stored copy. */
  total: number
  /** Rules, each counted once however many SIEM copies it has. */
  rule_total: number
  mapped: number
  counts: Record<RuleHealth, number>
  /** Rules with each flag failing, and with Caught passing. */
  flag_counts: Record<FlagView, number>
  /** Never fired, counting each rule once however many copies it has. */
  never_fired_rules: number
  matched: number
  /** With a search: how many it matches in each view outside this one. */
  matched_elsewhere: Partial<Record<RuleHealth, number>>
  /** Copies with an active exception, whatever their health. */
  with_exceptions?: number
  /** Of those, the ones this view and search leave out. */
  exceptions_elsewhere?: number
  /** Vigil's own rules at each rollout stage. */
  stage_counts?: Partial<Record<Stage, number>>
  /** Rules in each evidence state, and rules with an overlap, for this SIEM (or all). */
  evidence_counts?: Partial<Record<EvidenceState, number>>
  overlap_count?: number
  /** rollout_limits.caught_max_days: how old evidence may be. */
  proof_age_days?: number
  /** With a reads field: the field asked, the rules in this view whose fields aren't known, and each technique whose every proven rule reads it. */
  reads?: string
  fields_unknown?: number
  would_lose?: { technique: string; rules: { rule_id: number; name: string; tool: string; stage: Stage | null }[] }[]
  offset: number
  rules: RuleRow[]
  by_siem: Partial<Record<Siem, SiemTally>>
  blind_spots: { data_source: string; tool: string; rules: number; renames?: Rename[] }[]
  fires_window_days: number
  limits: string
}

/** A field the source's events stopped holding, and the names that arrive in its place. */
interface Rename {
  field: string
  /** One: a likely rename; two or more: ambiguous; none: no name match found. */
  to: string[]
  /** When a Sees check last recorded events holding the old field. */
  last_held: string | null
  rule_ids: number[]
}

const HEALTH: Record<RuleHealth, { label: string; tone: string; note: string; action: string }> = {
  fails_to_run: { label: 'Fails to run', tone: 'poor', note: 'the query errors before it can search', action: 'Fix with Vigil' },
  data_silent: { label: 'Data silent', tone: 'fair', note: 'runs, but the data it needs isn’t arriving', action: 'Check source' },
  missing_field: { label: 'Missing field', tone: 'high', note: 'references a field the index doesn’t have', action: 'Fix with Vigil' },
  never_fired: { label: 'Never fired', tone: 'ac', note: 'searches live data but has never matched', action: 'Replay attack' },
  fires: { label: 'Fires', tone: 'good', note: 'matched events in the window', action: 'View alerts' },
  disabled: { label: 'Disabled', tone: 'idle', note: 'turned off in the SIEM', action: 'Open rule' },
  no_fire_data: { label: 'No fire data', tone: 'none', note: 'the SIEM doesn’t report fire counts for these', action: 'Open rule' },
}
/** The checks past Runs and Sees: each a chip, a filter, and the row's label when it's the worst. */
const FLAG: Record<FlagView, { label: string; tone: string; note: string; action: string }> = {
  noisy: { label: 'Went noisy', tone: 'high', note: 'far more alerts today than its usual', action: 'Tune with Vigil' },
  quiet: { label: 'Too loud', tone: 'high', note: 'over its alerts-per-day limit', action: 'Tune with Vigil' },
  accurate: { label: 'False positives', tone: 'fair', note: 'most of its judged alerts were not real', action: 'Tune with Vigil' },
  silent: { label: 'Went silent', tone: 'ac', note: 'fired regularly, then stopped', action: 'Check source' },
  drift: { label: 'Drifted', tone: 'ac', note: 'changed in the SIEM, not in its repo', action: 'Compare with repo' },
  kept: { label: 'Lost its proof', tone: 'poor', note: 'its exceptions drop every event that proved it', action: 'Open exceptions' },
  caught: { label: 'Caught an attack', tone: 'good', note: 'alerted on a real or replayed attack', action: 'View proof' },
}
const FLAGS: FlagView[] = ['noisy', 'quiet', 'accurate', 'silent', 'drift', 'kept', 'caught']
const isFlag = (k: string): k is FlagView => k in FLAG
const labelOf = (k: RuleRow['worst']) => (isFlag(k) ? FLAG[k] : HEALTH[k])
const ATTENTION: RuleHealth[] = ['fails_to_run', 'data_silent', 'missing_field', 'never_fired']
const MORE: View[] = ['disabled', 'no_fire_data']
/** The rollout stages of Vigil's own rules: a group in More views, and a filter on top of All rules. */
const STAGE: Record<Stage, { label: string; note: string }> = {
  shadow: { label: 'In shadow', note: 'Vigil runs these but alerts nobody yet' },
  live: { label: 'Live', note: 'Vigil’s rules alerting analysts' },
  off: { label: 'Switched off', note: 'Vigil stopped running these' },
}
const STAGES: Stage[] = ['shadow', 'live', 'off']
/** Evidence within the proof age: a group in More views, a pill and its reason on each row. */
const EVIDENCE: Record<EvidenceState, { label: string; tone: string; note: string }> = {
  unable_to_fire: { label: 'Can’t fire', tone: 'poor', note: 'off, handed off, or failing Runs or Sees' },
  has_evidence: { label: 'Has evidence', tone: 'good', note: 'an alert, hit, Caught pass or SIEM replay pass within the proof age' },
  not_tested: { label: 'Not tested', tone: 'idle', note: 'no emulated step on its technique was scored against it' },
  unknown: { label: 'Evidence unknown', tone: 'none', note: 'too young, or its SIEM keeps no last-alert fact, to rule evidence out' },
  no_evidence: { label: 'No evidence', tone: 'fair', note: 'no alert, hit, Caught pass or SIEM replay pass within the proof age' },
}
const EVIDENCE_STATES = Object.keys(EVIDENCE) as EvidenceState[]
const RELATION: Record<Overlap['relation'], string> = {
  inside: 'every step this rule caught, it caught too',
  contains: 'every step it caught, this rule caught too',
  same: 'they caught the same steps',
}
const SIEMS: Siem[] = ['elastic', 'splunk', 'wazuh', 'azure_sentinel', 'microsoft_defender']
// Read-only provider inventories: listed and filtered, but Vigil runs no check against them.
const PROVIDERS: Siem[] = ['azure_sentinel', 'microsoft_defender']
const SIEM_NAME: Record<string, string> = { elastic: 'Elastic', splunk: 'Splunk', wazuh: 'Wazuh', repo: 'Repo', overlay: 'Vigil', azure_sentinel: 'Sentinel', microsoft_defender: 'Defender' }

const n = (v: number) => v.toLocaleString()
/** The list's sticky header row, in px: the rows sit under it in the same scroll. */
const HEAD_ROW = 38
const plural = (v: number, one: string, many: string) => `${n(v)} ${v === 1 ? one : many}`

function viewCount(report: RulesReport, view: View): number {
  if (view === 'all') return Object.values(report.counts).reduce((a, b) => a + b, 0)
  if (view === 'attention') return ATTENTION.reduce((a, h) => a + report.counts[h], 0)
  return report.counts[view]
}

const SPLIT_CAUSES: { key: keyof FalseSplit; label: string }[] = [
  { key: 'expected', label: 'expected' },
  { key: 'too_broad', label: 'too broad' },
  { key: 'data', label: 'data' },
  { key: 'other', label: 'other' },
  { key: 'not_given', label: 'not given' },
]

/** The row's judged-false split, or null when that total is zero. */
function falseSplitLine(split: FalseSplit | null | undefined): string | null {
  if (!split) return null
  const total = SPLIT_CAUSES.reduce((sum, part) => sum + (split[part.key] || 0), 0)
  if (total <= 0) return null
  const causes = SPLIT_CAUSES.filter((part) => split[part.key] > 0).map((part) => `${n(split[part.key])} ${part.label}`)
  return [
    causes.join(', '),
    `${n(split.false_person)} from a person, ${n(split.false_agent)} from the agent`,
    `${n(split.case_close)} from a case close`,
  ].join(' · ')
}

function prompt(r: RuleRow, days: number): string {
  const rule = `rule "${r.name}" (${SIEM_NAME[r.tool] ?? r.tool})`
  switch (r.worst) {
    case 'noisy': return `The ${rule} went noisy: far more alerts than its usual. Find what changed and suggest tuning.`
    case 'quiet': return `The ${rule} is over its alerts-per-day limit. Show what it alerts on and suggest tuning.`
    case 'accurate': return `Most of the rule "${r.name}" (${SIEM_NAME[r.tool] ?? r.tool}, rule id ${r.rule_id})'s judged alerts were false positives. Find the pattern and suggest an exception or a fix.`
    case 'silent': return `The ${rule} used to fire regularly and has gone silent. Check whether its data still arrives, and why it stopped.`
    case 'drift': return `The ${rule} was changed in the SIEM but not in its repo. Show the difference and which copy should win.`
    case 'kept': return `The ${rule} lost its proof: its exceptions drop every event kept from its save. Show which exception drops them and whether it is too broad.`
    case 'caught': return `Show me the proof that the ${rule} caught an attack: the case, the alert and its checks.`
  }
  switch (r.health) {
    case 'fails_to_run': return `The ${rule} fails to run: ${r.why}. Find why and draft a fix.`
    case 'missing_field': return `The ${rule} references a field its index doesn't have: ${r.why}. Draft a fix.`
    case 'data_silent': return `The ${rule} is data silent: ${r.why}. Check whether that source is arriving, and why not.`
    case 'never_fired': return `The ${rule} has never fired. Replay an attack it should catch and tell me whether it alerts.`
    case 'fires': return `Show me the alerts the ${rule} raised in the last ${days} days.`
    default: return `Show me the ${rule}: what it detects, its query and its checks.`
  }
}

type Section = 'rules' | 'coverage' | 'engagements' | 'proposed'
const SECTIONS: readonly { id: Section; label: string }[] = [
  { id: 'rules', label: 'Rules' },
  { id: 'coverage', label: 'Coverage' },
  { id: 'engagements', label: 'Engagements' },
  { id: 'proposed', label: 'Proposed' },
]

/** The shell heads the page (TITLES); under it, Import rules, then the rule health, the
 * ATT&CK coverage map or the rules Vigil proposed. The tab is in the address (?tab=). */
export default function DetectionsScreen({ goSettings, openChat }: ConsoleScreenProps) {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') ?? (params.get('proposal') ? 'proposed' : params.get('engagement') ? 'engagements' : 'rules')
  const section = SECTIONS.find((s) => s.id === tab)?.id ?? 'rules'
  const proposal = section === 'proposed' && params.get('proposal')
  const engagement = section === 'engagements' && params.get('engagement')
  // Keep rule filters when returning to a tab's list.
  const sectionParams = (id: Section) => {
    const next = new URLSearchParams(params)
    if (id === 'rules') next.delete('tab')
    else next.set('tab', id)
    next.delete('proposal')
    next.delete('engagement')
    return next
  }
  const { notify } = useToast()
  const [importing, setImporting] = useState(false)
  // Import rules reads a repo, then imports it: both routes must be allowed.
  const { can } = useAuth()
  const canImport = can('post /api/detection-rules/libraries/read') && can('post /api/detection-rules/libraries/import')
  // Why the server refuses an import on this deployment (a per-pod State Directory), said before a click.
  const [importRefused, setImportRefused] = useState<string | null>(null)
  useEffect(() => {
    if (!canImport) return
    let live = true
    detectionRulesApi.listSources().then(
      (r) => live && setImportRefused(r.data?.writes_refused || null),
      () => {}, // an import refused after all says why itself
    )
    return () => { live = false }
  }, [canImport])
  return (
    <div className="x1 de">
      <div className="de-top de-top-tabs">
        <TabStrip label="Detections sections" tabs={SECTIONS} active={section} onChange={(id) => { if (id !== section) setParams(sectionParams(id)) }} />
        {canImport && <button type="button" className="btn primary" disabled={!!importRefused} title={importRefused || undefined} onClick={() => setImporting(true)}>Import rules</button>}
      </div>
      {(proposal || engagement) && (
        <Breadcrumb parent={<Link className="vg-side-link" to={{ search: sectionParams(section).toString() }}>{proposal ? 'Proposed rules' : 'Engagements'}</Link>}>
          <span className="mono">{proposal || engagement}</span>
        </Breadcrumb>
      )}
      {canImport && importRefused && <div className="settings-banner warn" role="status"><Icon name="alert" size={14} /><span>{importRefused}</span></div>}
      {importing && (
        <RuleImportDialog
          onClose={() => setImporting(false)}
          onImported={(name, n) => {
            setImporting(false)
            notify('ok', `Imported ${n.toLocaleString()} ${n === 1 ? 'rule' : 'rules'} as ${name}. They join the inventory once the sync finishes.`)
          }}
        />
      )}
      {section === 'rules' ? <RulesTab goSettings={goSettings} openChat={openChat} onImport={canImport ? () => setImporting(true) : undefined} importRefused={importRefused} /> : section === 'coverage' ? <CoverageMap goSettings={goSettings} /> : section === 'engagements' ? <Engagements /> : <ProposedRules />}
    </div>
  )
}

const heldDay = (iso: string | null) => {
  const at = iso ? new Date(iso) : null
  return at && !Number.isNaN(at.getTime()) ? at.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : null
}

/** One old field under its blind spot: the name that replaced it, the candidates, or none. */
function RenameItem({ r, open }: { r: Rename; open: (ids: number[]) => void }) {
  const day = heldDay(r.last_held)
  const label = r.to.length === 1 ? 'Likely rename' : r.to.length > 1 ? 'Ambiguous' : 'Missing field'
  return (
    <div className={`de-rename ${r.to.length === 1 ? 'likely' : ''}`}>
      <div className="de-rename-names">
        <b>{label}</b>
        <code title={r.field}>{r.field}</code>
        <span aria-label="to">→</span>
        {r.to.length === 0 ? <em>no name match found</em> : r.to.map((t, i) => <Fragment key={t}>{i > 0 && <span>or</span>}<code title={t}>{t}</code></Fragment>)}
      </div>
      <div className="de-rename-note">
        {r.to.length > 1 && <>{r.to.length} matching names, so none is claimed · </>}
        {day ? <>Events last held <code>{r.field}</code> on {day}</> : <>No event holds <code>{r.field}</code></>}
        {' · '}
        <button type="button" className="de-link" onClick={() => open(r.rule_ids)}>{plural(r.rule_ids.length, 'rule reads it', 'rules read it')}</button>
      </div>
    </div>
  )
}

/** With a reads field: the rules whose fields aren't known, and the techniques that would lose their proof. */
function ReadsImpact({ report, field, siem }: { report: RulesReport; field: string; siem: string | null }) {
  const unknown = report.fields_unknown ?? 0
  const lose = report.would_lose ?? []
  return (
    <div className="de-reads-impact de-pad" role="status">
      <p>
        <b>Fields not known · {n(unknown)}</b>{' '}
        {unknown
          ? `${unknown === 1 ? 'rule' : 'rules'} in this view whose Sees recorded no fields (Sentinel, Defender and repo rules, ML rules, rules declaring no fields, data-model or unchecked searches): ${unknown === 1 ? 'it' : 'they'} may read “${field}” too.`
          : 'every rule in this view has its fields recorded.'}
      </p>
      <p>
        <b>Would lose proof · {n(lose.length)}</b>{' '}
        {lose.length
          ? `ATT&CK ${lose.length === 1 ? 'technique' : 'techniques'} whose every proven rule, on any SIEM${siem ? ` (not only ${siem})` : ''}, reads “${field}”:`
          : `no ATT&CK technique has only rules that read “${field}” among its proven rules.`}
      </p>
      {lose.length > 0 && (
        <ul className="de-lose">
          {lose.map((t) => (
            <li key={t.technique}>
              <code>{t.technique}</code>
              <span title={t.rules.map((r) => r.name).join(', ')}>{t.rules.map((r) => `${r.name} (${SIEM_NAME[r.tool] ?? r.tool})`).join(', ')}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** Rule health across every SIEM: inventory first, then rollout, SIEM health and blind spots. */
function RulesTab({ goSettings, openChat, onImport, importRefused }: Pick<ConsoleScreenProps, 'goSettings' | 'openChat'> & { onImport?: () => void; importRefused?: string | null }) {
  const [view, setView] = useState<View>('all')
  const [siem, setSiem] = useState<Siem | 'all'>('all')
  const [typed, setTyped] = useState('')
  const [q, setQ] = useState('')
  // A field name: the rules whose Sees recorded reading it, and what they prove.
  const [typedField, setTypedField] = useState('')
  const [field, setField] = useState('')
  const [sort, setSort] = useState<Sort>('worst')
  // A flag chip filters on top of All rules; a health chip clears it.
  const [flag, setFlag] = useState<FlagView | null>(null)
  // Has exceptions: every rule with an active exception, whatever its health.
  const [excepted, setExcepted] = useState(false)
  // A rollout stage from More views: Vigil's rules at that stage, whatever their health.
  const [stage, setStage] = useState<Stage | null>(null)
  // An evidence state, or rules that overlap another, from More views: on top of All rules.
  const [evidence, setEvidence] = useState<EvidenceState | null>(null)
  const [overlapping, setOverlapping] = useState(false)
  const clear = () => { setFlag(null); setExcepted(false); setStage(null); setEvidence(null); setOverlapping(false) }
  const pickView = (v: View) => { clear(); setView(v) }
  const pickFlag = (f: FlagView) => { clear(); setView('all'); setFlag(flag === f ? null : f) }
  const pickExcepted = () => { clear(); setView('all'); setExcepted(!excepted) }
  const pickStage = (st: Stage) => { clear(); setView('all'); setStage(st) }
  const pickEvidence = (e: EvidenceState) => { clear(); setView('all'); setEvidence(e) }
  const pickOverlapping = () => { clear(); setView('all'); setOverlapping(true) }
  const [report, setReport] = useState<RulesReport | null>(null)
  const [rows, setRows] = useState<RuleRow[]>([])
  // Tetragon policies' enforcements, read once: a line on each enforced rule (#7573).
  const [enforced, setEnforced] = useState<Record<string, RuleEnforcement>>({})
  useEffect(() => {
    let live = true
    detectionRulesApi.enforcements().then((res) => { if (live) setEnforced(res.data.rules) }).catch(() => {})
    return () => { live = false }
  }, [])
  // Rules a Revert or Release moved out of this Rollout view: their rows stay (with the
  // open panel) until the view changes, but are not counted as in it.
  const [moved, setMoved] = useState<Set<number>>(() => new Set())
  const [loading, setLoading] = useState(true)
  const [more, setMore] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // One row opens at a time: its raw error, or (a Vigil copy) its exceptions.
  const [open, setOpen] = useState<{ id: number; what: 'raw' | 'exceptions' | 'findings' | 'stages' | 'revert' | 'import' } | null>(null)
  const { can } = useAuth()
  const mayRevert = can('post /api/detection-rules/rules/{rule_id}/revert')
  const mayDeploy = can('post /api/detection-rules/overlay-only/deploy')
  const mayExport = can('post /api/detection-rules/proof-card')
  // A finding opened from a rule's fire count.
  const [finding, setFinding] = useState<string | null>(null)
  const [exporting, setExporting] = useState(false)
  // The rollout's success metrics, a card under the inventory.
  const rollout = useRolloutMetrics()
  const listRef = useRef<HTMLDivElement>(null)
  // Bumped per view, so a page asked for under the last view is dropped.
  const generation = useRef(0)
  // ?rules=1,2,3: the rules a rule-health alert named, listed in every health state.
  const location = useLocation()
  const navigate = useNavigate()
  const picked = new URLSearchParams(location.search).get('rules') ?? ''
  const pickedCount = picked ? new Set(picked.split(',')).size : 0
  useEffect(() => { if (picked) setView('all') }, [picked])

  useEffect(() => {
    const t = window.setTimeout(() => setQ(typed.trim()), 250)
    return () => window.clearTimeout(t)
  }, [typed])
  useEffect(() => {
    const t = window.setTimeout(() => setField(typedField.trim()), 250)
    return () => window.clearTimeout(t)
  }, [typedField])

  const failRead = (e: unknown, fallback: string) => {
    if (refusalOf(e) !== 'permission') return setError(errorText(e, fallback))
    setReport(null)
    setRows([])
    setError(REFUSED_READ)
  }
  // A background re-read stays quiet on an outage, but a refusal is said.
  const failQuiet = (e: unknown) => { if (refusalOf(e) === 'permission') failRead(e, '') }

  const params = { health: view === 'all' ? undefined : view, tool: siem === 'all' ? undefined : siem, q: q || undefined, sort: sort === 'worst' ? undefined : sort, flag: flag ?? undefined, rules: picked || undefined, has_exceptions: excepted || undefined, stage: stage ?? undefined, evidence: evidence ?? undefined, overlaps: overlapping || undefined, reads: field || undefined }

  // Each view, SIEM and search asks the server: the listing is capped, so narrowing capped rows here would miss rules.
  useEffect(() => {
    let live = true
    generation.current += 1
    setLoading(true)
    setMore(false)
    detectionRulesApi.rules(params)
      .then((res) => {
        if (!live) return
        const data = res.data as RulesReport
        setReport(data)
        setRows(data.rules)
        setMoved(new Set())
        setOpen(null)
        listRef.current?.scrollTo({ top: 0 })
        setError(null)
      })
      .catch((e) => { if (live) failRead(e, 'Rule health did not load.') })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
    // params follows view, siem, q, sort, flag, picked, excepted, stage, evidence, overlapping and field
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, siem, q, sort, flag, picked, excepted, stage, evidence, overlapping, field])

  const matched = report?.matched ?? 0
  const inView = rows.length - moved.size
  const hasMore = !loading && inView < matched
  // Only the rows on screen are in the DOM; each is measured, so a wrapped name or an open raw error or exception list keeps its height.
  const virtual = useVirtualizer({
    count: rows.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 70,
    overscan: 8,
    scrollMargin: HEAD_ROW,
    getItemKey: (i) => rows[i].rule_id,
  })
  const shown = virtual.getVirtualItems()
  const last = shown.length ? shown[shown.length - 1].index : -1
  // After a Revert, Release or Approve: that rule's row is read again, then the view's counts
  // (listing reads queue on the server, so the row goes first); the list, its scroll
  // and the open panel stay.
  const refreshRule = (id: number) => {
    detectionRulesApi.rules({ rules: String(id) })
      .then((res) => {
        const fresh = (res.data as RulesReport).rules.find((x) => x.rule_id === id)
        if (!fresh) return
        setRows((rs) => rs.map((x) => (x.rule_id === id ? fresh : x)))
        setMoved((m) => {
          const out = !!stage && fresh.stage !== stage
          if (out === m.has(id)) return m
          const next = new Set(m)
          if (out) next.add(id)
          else next.delete(id)
          return next
        })
      })
      .catch(failQuiet)
      .finally(() => {
        detectionRulesApi.rules(params)
          .then((res) => { const d = res.data as RulesReport; setReport((r) => ({ ...d, rules: r?.rules ?? d.rules })) })
          .catch(failQuiet)
      })
  }
  // The next page loads as the list's end nears, inside the list's own scroll.
  useEffect(() => {
    if (!hasMore || more || last < rows.length - 40) return
    const asked = generation.current
    setMore(true)
    detectionRulesApi.rules({ ...params, offset: inView })
      .then((res) => { if (asked === generation.current) setRows((prev) => [...prev, ...(res.data as RulesReport).rules]) })
      .catch((e) => { if (asked === generation.current) failRead(e, 'More rules did not load.') })
      .finally(() => { if (asked === generation.current) setMore(false) })
    // params follow view, siem and q, which reset rows and generation
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasMore, more, last, rows.length])

  if (error === REFUSED_READ) return <Empty title="Rule health not shown">{REFUSED_READ}</Empty>
  if (error && !report) return <Failure>{error}</Failure>
  if (!report) return <RulesLoading rollout={<RolloutMetrics data={rollout.data} error={rollout.error} refused={rollout.refused} onRetry={rollout.retry} />} />
  if (report.total === 0) {
    return (
      <Empty title="The inventory is empty">
        {onImport ? <button type="button" className="x1-link" disabled={!!importRefused} title={importRefused || undefined} onClick={onImport}>Import rules</button> : 'Someone with access to import rule libraries can import rules'} from a repository, or enable the Elastic, Splunk or Wazuh integration. Vigil reads rules from those and tags them from what they declare.
      </Empty>
    )
  }

  const days = report.fires_window_days
  const listed = SIEMS.filter((s) => report.by_siem[s])
  const siems = listed.filter((s) => !PROVIDERS.includes(s))
  const cantFire = siems.reduce((a, s) => a + (report.by_siem[s]?.cant_fire ?? 0), 0)
  const of = viewCount(report, view)
  const viewName = stage ? STAGE[stage].label : evidence ? EVIDENCE[evidence].label : overlapping ? 'Overlaps another rule' : excepted ? 'Has exceptions' : flag ? FLAG[flag].label : view === 'attention' ? 'Needs attention' : view === 'all' ? 'All rules' : HEALTH[view].label
  // A search that misses here may hit in a view the chips leave out (a healthy rule
  // under Needs attention): say how many and where, one click from all of them.
  const elsewhere = Object.entries(report.matched_elsewhere ?? {}) as [RuleHealth, number][]
  const elsewhereN = elsewhere.reduce((a, [, c]) => a + c, 0)
  const elsewhereText = elsewhere.map(([h, c]) => `${n(c)} in ${HEALTH[h].label}`).join(', ')
  const allHealth = view === 'all' && !flag && !excepted && !stage && !evidence && !overlapping
  const showAll = () => { pickView('all'); setOpen(null) }
  // More views holds the quieter health views and the rollout stages.
  const moreValue = stage ? `stage:${stage}` : evidence ? `evidence:${evidence}` : overlapping ? 'overlaps' : !flag && !excepted && MORE.includes(view) ? view : ''
  const pickMore = (v: string) => (
    v.startsWith('stage:') ? pickStage(v.slice(6) as Stage)
    : v.startsWith('evidence:') ? pickEvidence(v.slice(9) as EvidenceState)
    : v === 'overlaps' ? pickOverlapping()
    : pickView((v || 'all') as View))
  // An overlap's link: the pair's rows, in every health state.
  const showPair = (a: number, b: number) => { clear(); setView('all'); setTyped(''); setQ(''); navigate(`/detections?rules=${a},${b}`) }
  const proofDays = report.proof_age_days ?? 90
  // The view's rule copies for a proof card: the pages listed so far, then the rest.
  // A rule a Revert or Release moved out of the view is left out, and the next page
  // starts after the rules still in it.
  const viewIds = async () => {
    const ids = rows.filter((r) => !moved.has(r.rule_id)).map((r) => r.rule_id)
    while (ids.length < matched) {
      const page = (await detectionRulesApi.rules({ ...params, offset: ids.length })).data as RulesReport
      if (!page.rules.length) break
      ids.push(...page.rules.map((r) => r.rule_id))
    }
    return ids
  }
  const exportName = [viewName, siem === 'all' ? null : SIEM_NAME[siem], q ? `“${q}”` : null, field ? `reads ${field}` : null].filter(Boolean).join(' · ')
  const order = sort === 'worst' ? 'worst first' : sort === 'name' ? 'by name' : sort === 'most_fires' ? 'most fires first' : 'fewest fires first'
  // Rules with active exceptions this view leaves out (a healthy one under Needs
  // attention): say so, one click from all of them, so what's silenced stays in sight.
  const excElsewhere = excepted ? 0 : report.exceptions_elsewhere ?? 0
  const note = field
    ? `${plural(report.matched, 'rule reads', 'rules read')} “${report.reads ?? field}” in ${viewName}${q ? ` matching “${q}”` : ''}${elsewhereN ? ` · ${n(elsewhereN)} more in other views` : ''}, ${order}`
    : stage && !q
    ? `${plural(report.matched, 'rule', 'rules')} · ${STAGE[stage].note}, ${order}`
    : evidence && !q
    ? `${plural(report.matched, 'rule', 'rules')} · ${EVIDENCE[evidence].note} (${proofDays} days), ${order}`
    : overlapping && !q
    ? `${plural(report.matched, 'rule shares', 'rules share')} every emulated step ${report.matched === 1 ? 'it was' : 'they were'} caught on with another rule of ${report.matched === 1 ? 'its' : 'their'} SIEM, ${order}`
    : excepted && !q
    ? `${plural(report.matched, 'rule has', 'rules have')} active exceptions, whatever ${report.matched === 1 ? 'its' : 'their'} health, ${order}`
    : flag && !q
    ? `${plural(report.matched, 'rule', 'rules')} · ${FLAG[flag].note}, ${order}`
    : q
    ? `${plural(report.matched, 'rule matches', 'rules match')} “${q}” in ${viewName}${elsewhereN ? ` · ${n(elsewhereN)} more in other views` : ''}`
    : picked
      ? `${plural(report.matched, 'rule', 'rules')} in ${viewName}, ${order}`
    : view === 'attention'
      ? `${n(of)} of ${n(viewCount(report, 'all'))} rules need attention, ${order}`
      : view === 'all'
        ? `All ${n(of)} rules, ${order}`
        : `${plural(of, 'rule', 'rules')} · ${HEALTH[view].note}`

  const diagnostics = (
    <>
      <RolloutMetrics data={rollout.data} error={rollout.error} refused={rollout.refused} onRetry={rollout.retry} />

      <div className="de-pair">
        <section className="x1-card de-card de-siems">
          <div className="de-card-head">
            <div>
              <h2>Health by SIEM</h2>
              <p>Whether each enabled rule can actually fire where it is deployed</p>
            </div>
            <div className="de-legend">
              <span><i className="poor" />Can’t fire</span>
              <span><i className="idle" />Not checked</span>
              <span><i className="good" />Can fire</span>
            </div>
          </div>
          {listed.map((s) => {
            const t = report.by_siem[s] as SiemTally
            if (PROVIDERS.includes(s)) {
              return (
                <div key={s} className="de-siem">
                  <div className="de-siem-head"><b>{SIEM_NAME[s]} <span>· {plural(t.rules, 'rule', 'rules')}</span></b></div>
                  <div className="de-siem-note">Vigil reads {SIEM_NAME[s]} rules as an inventory and runs no Runs or Sees check against them.</div>
                </div>
              )
            }
            const checked = t.cant_fire + t.can_fire
            const pct = (v: number) => `${(100 * v) / Math.max(t.rules, 1)}%`
            return (
              <div key={s} className="de-siem">
                <div className="de-siem-head">
                  <b>{SIEM_NAME[s]} <span>· {plural(t.rules, 'rule', 'rules')}</span></b>
                  {checked ? (
                    <span className="x1-muted">
                      {t.cant_fire > 0 && <><b className="poor">{n(t.cant_fire)} can’t fire</b> · </>}
                      {t.not_checked > 0 && <>{n(t.not_checked)} not checked · </>}
                      {n(t.can_fire)} can fire
                    </span>
                  ) : <span className="x1-muted">None checked yet</span>}
                </div>
                {checked ? (
                  <div className="de-bar" aria-hidden="true">
                    {t.cant_fire > 0 && <i className="poor" style={{ width: pct(t.cant_fire) }} />}
                    {t.not_checked > 0 && <i className="idle" style={{ width: pct(t.not_checked) }} />}
                    {t.can_fire > 0 && <i className="good" style={{ flex: 1 }} />}
                  </div>
                ) : (
                  <>
                    <div className="de-bar unchecked" aria-hidden="true" />
                    <div className="de-siem-note">{plural(t.rules, `${SIEM_NAME[s]} rule has`, `${SIEM_NAME[s]} rules have`)} no Runs or Sees result yet, so none is known to fire or not.</div>
                  </>
                )}
              </div>
            )
          })}
        </section>

        <section className="x1-card de-card de-blind">
          <div className="de-card-head">
            <h2>Blind spots <span>· {n(report.blind_spots.length)}</span></h2>
            <button type="button" className="x1-link" onClick={() => goSettings('integrations')}>View sources</button>
          </div>
          <p className="de-card-sub">Data sources that aren’t arriving, and the rules each one starves</p>
          {report.blind_spots.length === 0 && <p className="x1-muted de-card-sub">Every enabled rule’s data is arriving.</p>}
          {siems.map((s) => {
            const spots = report.blind_spots.filter((b) => b.tool === s)
            if (!spots.length) return null
            return (
              <div key={s}>
                <h3 className="de-group">{SIEM_NAME[s]} · {spots.length}</h3>
                <ul className="de-spots">
                  {spots.map((b) => (
                    <li key={b.data_source}>
                      <div className="de-spot">
                        <code title={b.data_source}>{b.data_source}</code>
                        <span>{plural(b.rules, 'rule', 'rules')}</span>
                      </div>
                      {b.renames?.map((r) => <RenameItem key={r.field} r={r} open={(ids) => navigate(`/detections?rules=${ids.join(',')}`)} />)}
                    </li>
                  ))}
                </ul>
              </div>
            )
          })}
        </section>
      </div>
    </>
  )

  return (
    <>
      <div className="de-kpis">
        <div className="de-kpi">
          <span className="de-kpi-label">Rules in inventory</span>
          <b>{n(report.rule_total)}</b>
          <span className="de-kpi-sub">{report.total > report.rule_total ? `Stored as ${n(report.total)} copies` : 'One copy each'}</span>
        </div>
        <div className="de-kpi">
          <span className="de-kpi-label">Declare an ATT&amp;CK technique</span>
          <b>{n(report.mapped)}</b>
          <span className="de-kpi-sub">{Math.round((100 * report.mapped) / Math.max(report.rule_total, 1))}% of the inventory</span>
        </div>
        <div className="de-kpi">
          <span className="de-kpi-label">Rules that can’t fire</span>
          <b className={cantFire ? 'poor' : ''}>{n(cantFire)}</b>
          <span className="de-kpi-sub">{siems.map((s) => `${n(report.by_siem[s]?.cant_fire ?? 0)} ${SIEM_NAME[s]}`).join(' · ')}</span>
        </div>
      </div>

      <section className="x1-card de-card de-inv">
        <div className="de-inv-head">
          <div>
            <h2>Rule inventory</h2>
            <p>{note}</p>
          </div>
          <div className="de-inv-tools">
            <div className="de-seg" role="group" aria-label="SIEM">
              {(['all', ...listed] as const).map((s) => (
                <button key={s} type="button" aria-pressed={siem === s} className={siem === s ? 'on' : ''} onClick={() => setSiem(s)}>
                  {s === 'all' ? 'All' : SIEM_NAME[s]}
                </button>
              ))}
            </div>
            <label className="de-search">
              <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
              <input type="search" aria-label="Search rules" placeholder="Search name, index, technique or reason" value={typed} onChange={(e) => setTyped(e.target.value)} />
            </label>
            <label className="de-search de-reads" title="An exact field name, any case: the rules whose Sees check recorded reading it">
              <span aria-hidden="true">Reads</span>
              <input type="search" aria-label="Rules that read field" placeholder="field, e.g. src_ip" value={typedField} onChange={(e) => { if (!typedField && e.target.value) showAll(); setTypedField(e.target.value) }} spellCheck={false} />
            </label>
            <select aria-label="Sort rules" className="de-sort" value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
              {SORTS.map((o) => <option key={o.key} value={o.key}>{o.label}</option>)}
            </select>
            {mayExport && <button type="button" className="btn ghost de-export" onClick={() => setExporting(true)}>Export proof card</button>}
          </div>
        </div>

        {picked && (
          <div className="de-picked de-pad" role="status">
            Showing the {plural(pickedCount, 'rule', 'rules')} a rule-health alert named
            {!q && siem === 'all' && view === 'all' && report.matched < pickedCount
              ? ` · ${n(pickedCount - report.matched)} no longer listed (removed or not a SIEM rule)`
              : ''}
            .{' '}
            <button type="button" className="de-link" onClick={() => { showAll(); navigate('/detections?tab=rules') }}>Show all rules</button>
          </div>
        )}

        {field && report.reads && <ReadsImpact report={report} field={report.reads} siem={siem === 'all' ? null : SIEM_NAME[siem]} />}

        <div className="de-chips-row">
          <div className="de-chips" role="group" aria-label="Health">
            <Chip on={allHealth} onClick={showAll} label="All rules" count={viewCount(report, 'all')} />
            <Chip on={!flag && view === 'attention'} onClick={() => pickView('attention')} label="Needs attention" count={viewCount(report, 'attention')} />
            <span className="de-div" aria-hidden="true" />
            {ATTENTION.map((h) => (
              <Chip key={h} on={!flag && view === h} tone={HEALTH[h].tone} onClick={() => pickView(h)} label={HEALTH[h].label} count={h === 'never_fired' ? report.never_fired_rules ?? report.counts[h] : report.counts[h]} />
            ))}
            <span className="de-div" aria-hidden="true" />
            <Chip on={!flag && view === 'fires'} tone="good" onClick={() => pickView('fires')} label="Fires" count={report.counts.fires} />
          </div>
          <div className="de-chips" role="group" aria-label="Other checks">
            {FLAGS.map((f) => (
              <Chip key={f} on={flag === f} tone={FLAG[f].tone} onClick={() => pickFlag(f)} label={FLAG[f].label} count={report.flag_counts?.[f] ?? 0} />
            ))}
            <span className="de-div" aria-hidden="true" />
            <Chip on={excepted} tone="fair" onClick={pickExcepted} label="Has exceptions" count={report.with_exceptions ?? 0} />
          </div>
          <select aria-label="Other views" className={`de-more${moreValue ? ' on' : ''}`} value={moreValue} onChange={(e) => pickMore(e.target.value)}>
            <option value="">More views</option>
            <option value="disabled">Disabled · {n(report.counts.disabled)}</option>
            <option value="no_fire_data">No fire data · {n(report.counts.no_fire_data)}</option>
            <optgroup label="Rollout">
              {STAGES.map((st) => (
                <option key={st} value={`stage:${st}`}>{STAGE[st].label}{report.stage_counts ? ` · ${n(report.stage_counts[st] ?? 0)}` : ''}</option>
              ))}
            </optgroup>
            <optgroup label={`Evidence · ${proofDays} days`}>
              {EVIDENCE_STATES.map((e) => (
                <option key={e} value={`evidence:${e}`}>{EVIDENCE[e].label}{report.evidence_counts ? ` · ${n(report.evidence_counts[e] ?? 0)}` : ''}</option>
              ))}
              <option value="overlaps">Overlaps another rule · {n(report.overlap_count ?? 0)}</option>
            </optgroup>
          </select>
        </div>

        {error && <div className="de-pad"><Failure>{error}</Failure></div>}

        {/* outside the 38px header row, whose height the virtual list counts on */}
        <p className="col-low-note de-pad de-hide-note">The health column is hidden while Ask Vigil is open; the chips above still filter by it.</p>
        <div ref={listRef} className={`de-table list-scroll${loading ? ' loading' : ''}`} aria-busy={loading} data-testid="de-rules">
          <div className="de-tr de-th">
            <span>Rule</span><span>Where</span><span>Technique</span><span className="col-low">Health{sort === 'worst' ? ' ↓' : ''}</span><span className="de-right">Fires · {days}d{sort === 'most_fires' ? ' ↓' : sort === 'fewest_fires' ? ' ↑' : ''}</span><span className="de-right">Action</span>
            {loading && <span className="de-th-busy" aria-hidden="true" />}
          </div>
          <div className="de-rows" style={{ height: virtual.getTotalSize() }}>
          {shown.map((item) => {
            const r = rows[item.index]
            const h = labelOf(r.worst ?? r.health)
            const others = [...(r.flags ?? []).filter((f) => f !== r.worst), ...(r.caught && r.worst !== 'caught' ? ['caught' as const] : [])]
            const isOpen = open?.id === r.rule_id && open.what === 'raw'
            const excOpen = open?.id === r.rule_id && open.what === 'exceptions'
            const fdOpen = open?.id === r.rule_id && open.what === 'findings'
            const toggleFindings = () => setOpen(fdOpen ? null : { id: r.rule_id, what: 'findings' })
            const stOpen = open?.id === r.rule_id && (open.what === 'stages' || open.what === 'revert')
            const imOpen = open?.id === r.rule_id && open.what === 'import'
            const importHeld = !!r.import_result && IMPORT_HELD.has(r.import_result)
            // A repo rule's import check (and Propose, for Sigma) opens under it.
            const hasImport = r.tool === 'repo' && (!!r.import_result || r.language === 'sigma')
            const line = stageLine(r)
            const waiting = waitingNote(r, mayRevert && mayDeploy)
            const siemOnly = r.fires === 0 && (r.siem_alerts ?? 0) > 0
            const split = falseSplitLine(r.false_split)
            // A stale Caught pass's day, beside its chip: the chip's tone stays as is.
            const staleSince = r.stale && r.caught_at ? r.caught_at.slice(0, 10) : null
            const fired = siemOnly ? `${n(r.siem_alerts ?? 0)} in SIEM` : r.health === 'no_fire_data' ? 'No data' : r.health === 'never_fired' ? 'Never' : 'None'
            return (
              <div key={item.key} data-index={item.index} ref={virtual.measureElement} className="de-tr de-row" style={{ transform: `translateY(${item.start - HEAD_ROW}px)` }}>
                <div className="de-rule">
                  <div className="de-name" title={r.name}>{r.name}</div>
                  <div className="de-why-text" title={r.why}>{r.why}</div>
                  {importHeld && (
                    <div className="de-flags">
                      <span className="de-flag-line">
                        <span className="de-flag fair">Held from coverage · {IMPORT_STATE[r.import_result!]}</span>
                        {r.import_reason && <span className="de-split de-held-why" title={r.import_reason}>{r.import_reason}</span>}
                      </span>
                    </div>
                  )}
                  {r.evidence && (
                    <div className="de-flags">
                      <span className="de-flag-line">
                        <span className={`de-flag ${EVIDENCE[r.evidence.state].tone}`} title={EVIDENCE[r.evidence.state].note}>{EVIDENCE[r.evidence.state].label}</span>
                        <span className="de-split de-held-why" title={r.evidence.reason}>{r.evidence.reason}</span>
                      </span>
                    </div>
                  )}
                  {(r.language === 'tetragon' || r.language === 'seclang') && enforced[r.rule_id] && <EnforcedLine e={enforced[r.rule_id]} />}
                  {(r.overlaps?.length ?? 0) > 0 && (
                    <div className="de-overlaps">
                      Overlaps{' '}
                      {r.overlaps!.map((o, i) => (
                        <span key={o.rule_id}>
                          {i > 0 && '; '}
                          <button type="button" className="de-link" title="Show both rules" onClick={() => showPair(r.rule_id, o.rule_id)}>{o.name ?? `rule ${o.rule_id}`}</button>
                          {' '}({RELATION[o.relation]}: {plural(o.steps, 'step', 'steps')}, {plural(o.runs, 'run', 'runs')})
                        </span>
                      ))}
                    </div>
                  )}
                  {others.length > 0 && (
                    <div className="de-flags">
                      {others.map((f) => (
                        <span key={f} className="de-flag-line">
                          <span className={`de-flag ${FLAG[f].tone}`} title={FLAG[f].note}>{FLAG[f].label}</span>
                          {f === 'accurate' && split && <span className="de-split">{split}</span>}
                          {f === 'caught' && staleSince && <span className="de-stale">stale since <span>{staleSince}</span></span>}
                          {f === 'caught' && <VariationsLine v={r.resilience} />}
                        </span>
                      ))}
                    </div>
                  )}
                  <div className="de-meta">
                    {waiting ? (
                      <span className={waiting.amber ? 'de-st-line amber' : undefined} title={waiting.title}>
                        {waiting.linkFirst && waiting.href ? (
                          <><a className="de-link" href={waiting.href} target="_blank" rel="noreferrer">{waiting.link}</a> {waiting.text}</>
                        ) : (
                          <>
                            {waiting.text}
                            {waiting.href && <> (<a className="de-link" href={waiting.href} target="_blank" rel="noreferrer">{waiting.link}</a>{waiting.linkSuffix ?? ''})</>}
                          </>
                        )}
                      </span>
                    ) : (
                      <span>{!r.checks_run ? 'Not checked' : r.checks_passing ? plural(r.checks_passing, 'check passes', 'checks pass') : 'No check passes'}</span>
                    )}
                    {line && <span className={`de-st-line${line.amber ? ' amber' : ''}`} title={line.title || undefined}>· {line.text}</span>}
                    {split && <span className="de-split">· {split}</span>}
                    {line?.live && mayRevert && (
                      <span>· <button type="button" className="de-link de-st-revert" onClick={() => setOpen({ id: r.rule_id, what: 'revert' })}>Revert</button></span>
                    )}
                    {waiting?.again && <DeployAgain lead="· " ruleId={r.rule_id} className="de-st-revert" onDone={() => refreshRule(r.rule_id)} />}
                    {r.techniques.length > 0 && r.health !== 'disabled' && (
                      <span>· <Emulate goal={`Prove rule ${r.rule_id} "${r.name}" (${SIEM_NAME[r.tool] ?? r.tool}${r.version != null ? `, version ${r.version}` : ''}): emulate ${r.techniques.join(' or ')} on a listed host and read whether this version caught it.`} /></span>
                    )}
                  </div>
                  <div className="de-toggles">
                    {r.raw && (
                      <button type="button" className="de-raw-toggle" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : { id: r.rule_id, what: 'raw' })}>
                        {isOpen ? 'Hide raw error' : 'Raw error'}
                        <svg viewBox="0 0 24 24" aria-hidden="true" className={isOpen ? 'up' : ''}><path d="m6 9 6 6 6-6" /></svg>
                      </button>
                    )}
                    {(r.exceptions ?? 0) > 0 ? (
                      <button type="button" className="de-flag fair de-exc-pill" aria-expanded={excOpen} onClick={() => setOpen(excOpen ? null : { id: r.rule_id, what: 'exceptions' })}>
                        {plural(r.exceptions ?? 0, 'exception', 'exceptions')} · {n(r.silenced ?? 0)} silenced in {KEEP_DAYS}d
                        <svg viewBox="0 0 24 24" aria-hidden="true" className={excOpen ? 'up' : ''}><path d="m6 9 6 6 6-6" /></svg>
                      </button>
                    ) : r.tool === 'overlay' && (
                      <button type="button" className="de-raw-toggle" aria-expanded={excOpen} onClick={() => setOpen(excOpen ? null : { id: r.rule_id, what: 'exceptions' })}>
                        {excOpen ? 'Hide exceptions' : 'Exceptions'}
                        <svg viewBox="0 0 24 24" aria-hidden="true" className={excOpen ? 'up' : ''}><path d="m6 9 6 6 6-6" /></svg>
                      </button>
                    )}
                    {hasImport && (
                      <button type="button" className="de-raw-toggle" aria-expanded={imOpen} onClick={() => setOpen(imOpen ? null : { id: r.rule_id, what: 'import' })}>
                        {imOpen ? 'Hide import check' : 'Import check'}
                        <svg viewBox="0 0 24 24" aria-hidden="true" className={imOpen ? 'up' : ''}><path d="m6 9 6 6 6-6" /></svg>
                      </button>
                    )}
                    {(r.stage_moves ?? 0) > 0 && (
                      <button type="button" className="de-flag idle de-exc-pill de-st-pill" aria-expanded={stOpen} onClick={() => setOpen(stOpen ? null : { id: r.rule_id, what: 'stages' })}>
                        History · {plural(r.stage_moves ?? 0, 'move', 'moves')}
                        <svg viewBox="0 0 24 24" aria-hidden="true" className={stOpen ? 'up' : ''}><path d="m6 9 6 6 6-6" /></svg>
                      </button>
                    )}
                  </div>
                  {isOpen && r.raw && <pre className="de-raw">{r.raw}</pre>}
                </div>
                <div className="de-where-cell">
                  <span className="de-where">{SIEM_NAME[r.tool] ?? r.tool}</span>
                  {r.instance && <span className="de-where de-instance" title={`Runs on Splunk instance ${r.instance}`}>{r.instance}</span>}
                  {r.where && <span className="de-source" title={r.where}>{r.where}</span>}
                </div>
                <div className="de-tech" title={r.techniques.length ? r.techniques.join(', ') : 'No technique declared'}>
                  {r.techniques.length ? <>{r.techniques[0]}{r.techniques.length > 1 && <span className="de-tech-more"> +{r.techniques.length - 1}</span>}</> : <span className="de-none">—</span>}
                </div>
                <div className="col-low de-health-cell">
                  <span className={`de-health ${h.tone}`}><i />{h.label}</span>
                  {/* the chip stays one line in a narrow column: its staleness wraps under it */}
                  {r.worst === 'caught' && staleSince && <span className="de-stale">stale since <span>{staleSince}</span></span>}
                  {r.worst === 'caught' && <VariationsLine v={r.resilience} />}
                  {r.worst === 'accurate' && split && <span className="de-split">{split}</span>}
                </div>
                <div data-label={`Fires · ${days}d`} className={`de-right de-fires${r.fires > 0 ? ' de-fired' : ''}`}>
                  {r.fires > 0 ? (
                    <button type="button" className="de-fires-link" aria-expanded={fdOpen} title={`Open the ${plural(r.fires, 'finding', 'findings')} it raised in ${days} days`} onClick={toggleFindings}>
                      {n(r.fires)}
                    </button>
                  ) : (
                    <span title={(r.fires_unsure ?? 0) > 0 ? `${plural(r.fires_unsure, 'finding carries', 'findings carry')} this rule's name, but so does another rule, so they count on neither.` : siemOnly ? `The SIEM counted ${n(r.siem_alerts ?? 0)} alerts${r.siem_days ? ` in ${r.siem_days} days` : ''}; none became a finding in Vigil.` : undefined}>{fired}</span>
                  )}
                </div>
                <div className="de-right">
                  {(r.worst ?? r.health) === 'fires' && r.fires > 0 ? (
                    <button type="button" className="btn ghost de-act" aria-expanded={fdOpen} onClick={toggleFindings}>{fdOpen ? 'Hide alerts' : h.action}</button>
                  ) : (r.worst === 'kept' || openChat) && <button type="button" className="btn ghost de-act" onClick={() => (r.worst === 'kept' ? setOpen({ id: r.rule_id, what: 'exceptions' }) : openChat?.(prompt(r, days)))}>{h.action}</button>}
                </div>
                {excOpen && <RuleExceptions ruleId={r.rule_id} onChanged={() => refreshRule(r.rule_id)} />}
                {fdOpen && <RuleFindings ruleId={r.rule_id} onOpen={setFinding} />}
                {imOpen && <RuleImport ruleId={r.rule_id} onChanged={() => refreshRule(r.rule_id)} />}
                {stOpen && (
                  <RuleStages key={open.what} ruleId={r.rule_id} row={r} asking={open.what === 'revert'} onChanged={() => refreshRule(r.rule_id)} />
                )}
              </div>
            )
          })}
          </div>
          {rows.length === 0 && !loading && (
            <div className="de-empty">
              {!q ? (
                <>No rules in this view. {!allHealth && <button type="button" className="de-link" onClick={showAll}>Show all rules</button>}</>
              ) : elsewhereN ? (
                <>
                  No rules in {viewName} match “{q}”. {plural(elsewhereN, 'rule matches', 'rules match')} in other views ({elsewhereText}).{' '}
                  <button type="button" className="de-link" onClick={showAll}>Show all rules</button>
                </>
              ) : `No rules match “${q}”.`}
            </div>
          )}
          <div className="de-end" aria-hidden="true">{more ? 'Loading more rules…' : hasMore ? '' : rows.length ? 'End of the list' : ''}</div>
        </div>
        <div className="de-foot">
          <span aria-live="polite">
            Showing {n(inView)} of {n(report.matched)}
            {moved.size > 0 && ` · ${plural(moved.size, 'rule', 'rules')} moved out of this view`}
            {more ? ' · loading more…' : ''}
          </span>
          {excElsewhere > 0 && (
            <span>
              {plural(excElsewhere, 'rule with active exceptions isn’t', 'rules with active exceptions aren’t')} in this view.{' '}
              <button type="button" className="de-link" onClick={pickExcepted}>Show rules with exceptions</button>
            </span>
          )}
          {elsewhereN > 0 && rows.length > 0 && (
            <span>
              {plural(elsewhereN, 'more rule matches', 'more rules match')} in other views ({elsewhereText}).{' '}
              <button type="button" className="de-link" onClick={showAll}>Show all rules</button>
            </span>
          )}
        </div>
      </section>

      {diagnostics}
      <p className="de-note">{report.limits}</p>
      <FindingPopup id={finding} onClose={() => setFinding(null)} />
      <ProofCardExport open={exporting} onClose={() => setExporting(false)} viewName={exportName} viewCount={matched} viewIds={viewIds} />
    </>
  )
}

/** A Tetragon or SecLang rule's record as an act: where it was enforced, for how long, and a person's undos. */
function EnforcedLine({ e }: { e: RuleEnforcement }) {
  const last = e.latest_release
  const test = e.latest_test
  const host = e.kind === 'block_request'
  const [undid, verb] = host ? ['unblocked', 'Unblock'] : ['released', 'Release']
  // A span its carrier reads gone (#7716) ends there; it was not undone.
  const spans = e.enforcements.map((x) => `${x.on} ${
    x.in_force ? 'in force'
      : x.gone_since ? `gone since ${x.gone_since.slice(0, 10)}${x.seconds != null ? `, in force ${spanText(x.seconds)}` : ''}`
        : x.seconds != null ? spanText(x.seconds) : 'undone'}`)
  return (
    <div className="de-overlaps">
      Enforced on {host ? plural(e.enforced, 'host', 'hosts') : plural(e.enforced, 'workload', 'workloads')} ({spans.join('; ')})
      {' · '}{e.released ? `${n(e.released)} ${undid} by a person` : `none ${undid}`}
      {last && (
        <> · latest {verb} by {last.by} on {last.on}{last.at ? `, ${last.at.slice(0, 10)}` : ''} ({last.reason ?? 'no reason given'})</>
      )}
      {/* A contain_workload's tests after it was carried out (#7678). */}
      {test && (
        <> · {n(e.held ?? 0)} held, {n(e.failed ?? 0)} failed · latest test on {test.workload ?? 'a workload'}: {test.outcome}{test.at ? `, ${test.at.slice(0, 10)}` : ''}</>
      )}
    </div>
  )
}

function Chip({ on, tone, label, count, onClick }: { on: boolean; tone?: string; label: string; count: number; onClick: () => void }) {
  return (
    <button type="button" className={`de-chip${on ? ' on' : ''}`} aria-pressed={on} onClick={onClick}>
      {tone && <i className={tone} />}
      <span>{label}</span>
      <span className="de-chip-n">{n(count)}</span>
    </button>
  )
}
