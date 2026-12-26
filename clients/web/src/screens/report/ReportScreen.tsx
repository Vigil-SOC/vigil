import { Fragment, useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { day1Api, productionReportApi, proofReportApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { useAuth } from '../../contexts/AuthContext'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { PlainRow } from './IdentityFindingsPanel'
import { InfoTip } from '../../shared/InfoTip'
import { NumberInput, Toggle, ToggleRow } from '../../shared/ui'
import { useToast } from '../../shell/toast'
import { stepUpDetailOf } from '../../services/stepUp'
import { HistorySections } from './HistorySections'
import { KevFollowTotals, KevListSection } from './KevList'
import { KevHuntPanel } from './KevHuntPanel'
import { IdentityFindingsPanel } from './IdentityFindingsPanel'
import { CoverageLayers, comparisonLine, layerNamer, layersBody, measureLines, nameMasker } from './CoverageLayers'
import { ProductionFigures } from './ProductionFigures'
import { DeliverySection } from './DeliverySection'
import { DeploymentSection } from './DeploymentSection'
import { PairingSection, SIDE } from './PairingSection'
import { SpendSection } from './ProductionSpend'
import { CappedRecheckSection, directionWord, groupWord } from './CappedRecheckSection'
import {
  ALERTS_TIP,
  AlertsSection,
  CHANGES_TIP,
  ChangesSection,
  QUIET_TIP,
  QuietSection,
  TUNING_TIP,
  TuningSection,
  alertsEvidence,
  changesEvidence,
  quietEvidence,
  tuningEvidence,
} from './ProductionSections'
import { SiteItems } from './SiteItems'
import { TimeSection } from './TimeSection'
import { SETTINGS as RAISE_IN_SETTINGS, TrackRecordSection } from './TrackRecordSection'
import { ValueSection } from './ValueSection'
import { UseCaseCheckPage } from './UseCaseCheck'
import { TuningProgressSection } from './TuningProgressSection'
import { reportStamp, windowLength } from './stamp'
import { residencyLabel, type ResidencyClass } from '../../shared/residency'
import './report.css'
import { outcomeTone, outcomeWord, pct } from './format'

type Report = Schema<'Day1Report'>
type ProductionReport = Schema<'ProductionReport'>
type ProofReport = Schema<'ProofReport'>
type Loaded = Report | ProductionReport | ProofReport
type Check = Schema<'Day1Check'>
type Evidence = Schema<'Day1Evidence'>
type Comparison = Schema<'Day1Comparison'>
type ModuleSetting = Schema<'Day1Module'>
type Forecast = Schema<'Day1Forecast'>
type ForecastSource = Schema<'Day1ForecastSource'>
type ForecastLimits = Schema<'Day1ForecastLimits'>
type ForecastSpend = Schema<'Day1ForecastSpend'>
type Outcome = Check['outcome']
type Trigger = Report['trigger'] | ProductionReport['trigger'] | ProofReport['trigger']

function isProduction(report: Loaded): report is ProductionReport {
  return report.trigger === 'production' || report.trigger === 'production_on_demand'
}

function isProof(report: Loaded): report is ProofReport {
  return report.trigger === 'proof' || report.trigger === 'proof_on_demand'
}

function isDay1(report: Loaded): report is Report {
  return !isProduction(report) && !isProof(report)
}

type ProofRun = { start: string; end: string; label?: string; reason?: string | null; sources: string[] }

// A Parallel Run's own window, from evidence.proof.parallel_runs; a row without one is left out.
function proofRun(row: unknown, label?: string): ProofRun[] {
  const run = row as { window?: { start?: unknown; end?: unknown }; label?: unknown; freeze_reason?: unknown; sources?: unknown } | null
  const { start, end } = run?.window ?? {}
  if (typeof start !== 'string' || typeof end !== 'string') return []
  const sources = Array.isArray(run?.sources) ? run.sources.filter((s): s is string => typeof s === 'string') : []
  return [{ start, end, label: typeof run?.label === 'string' ? run.label : label, reason: typeof run?.freeze_reason === 'string' ? run.freeze_reason : null, sources }]
}

// evidence.proof: the start in force, the edition, any edition skipped, and the Parallel Runs it covers.
function proofFacts(report: ProofReport): {
  startedAt: string | null
  edition: number | null
  skipped: { edition: number; reason: string }[]
  frozenRuns: ProofRun[]
  notFinal: ProofRun[]
} {
  const body = report.evidence?.proof as
    | { started_at?: unknown; edition?: unknown; skipped?: unknown; parallel_runs?: { frozen?: unknown; not_final?: unknown } }
    | undefined
  const runs = body?.parallel_runs
  const skipped = Array.isArray(body?.skipped)
    ? (body.skipped as { edition?: unknown; reason?: unknown }[]).flatMap((row) =>
        typeof row.edition === 'number' && typeof row.reason === 'string'
          ? [{ edition: row.edition, reason: row.reason }]
          : [],
      )
    : []
  return {
    startedAt: typeof body?.started_at === 'string' ? body.started_at : null,
    edition: typeof body?.edition === 'number' ? body.edition : null,
    skipped,
    frozenRuns: Array.isArray(runs?.frozen) ? runs.frozen.flatMap((row) => proofRun(row)) : [],
    notFinal: proofRun(runs?.not_final),
  }
}

const MODULE_TITLE: Record<string, string> = {
  visibility: 'What Vigil can see',
  settings: "Vigil's own settings",
  coverage: 'Detection coverage',
  estate: 'What CrowdStrike, Defender and Wazuh still list',
  security_hub: 'Which AWS accounts and Regions Security Hub reaches',
  kev: 'Known-exploited vulnerabilities',
  identity: 'Admins without MFA, stale accounts and application identities',
  'kev.follow_through': 'KEV follow-through',
  deployment: 'Deployment Hardening',
  site: 'The declared site against what Wazuh, CrowdStrike and Defender list',
  'history.before': 'Your "before"',
  'history.recheck': 'Re-check list',
  'history.capped_recheck': 'Capped re-check',
  'history.tuning': 'Tuning candidates',
  'history.forecast': 'Cost forecast',
  'production.running': 'What is running',
  'production.quiet': 'Sources and rules gone quiet',
  'production.alerts': 'What happened to every alert',
  'production.tuning': 'Tuning since Production Start',
  'production.confidence': 'How sure the investigations were',
  'production.agreement': 'Agreement',
  'production.spend': 'Spend since Production Start',
  'production.changes': 'What changed',
  'production.time': 'Time to first verdict and time to close',
  'proof.tuning_progress': 'Tuning progress',
  'proof.delivery': 'Did each alert source deliver over the last 30 days',
  'proof.track_record': 'Autonomy track record',
  'proof.pairing': "The analysts' tickets beside Vigil's alerts",
  'proof.value': 'Business value',
}

const MODULE_PERMISSION: Record<string, string> = {
  visibility: 'integrations.read',
  settings: 'platform.read',
  coverage: 'detections.read',
  estate: 'integrations.read',
  security_hub: 'integrations.read',
  kev: 'integrations.read',
  identity: 'integrations.read',
  'kev.follow_through': 'integrations.read',
  site: 'platform.read',
  deployment: 'platform.write',
  'history.before': 'findings.read',
  'history.recheck': 'findings.read',
  'history.capped_recheck': 'findings.read',
  'history.tuning': 'findings.read',
  'history.forecast': 'platform.read',
  'production.running': 'platform.read',
  'production.quiet': 'findings.read',
  'production.alerts': 'findings.read',
  'production.tuning': 'findings.read',
  'production.confidence': 'platform.read',
  'production.agreement': 'platform.read',
  'production.spend': 'platform.read',
  'production.changes': 'platform.read',
  'production.time': 'findings.read',
  'proof.tuning_progress': 'findings.read',
  'proof.delivery': 'findings.read',
  'proof.track_record': 'cases.read',
  'proof.pairing': 'findings.read',
  'proof.value': 'findings.read',
}

// A report section has figures and no outcomes, so it stays out of the summary grid.
const REPORT_SECTIONS = new Set([
  'kev.follow_through',
  'history.before',
  'history.recheck',
  'history.capped_recheck',
  'history.tuning',
  'history.forecast',
  'production.confidence',
  'production.agreement',
  'production.spend',
  'production.changes',
  'proof.delivery',
  'proof.track_record',
  'proof.pairing',
  'proof.value',
])

const SETTINGS_TIP = {
  source: 'The session policy, the audit-trail retention period, and the Provider Statements on each model provider',
  calculation:
    'A value passes when it is at or stricter than the value for your selection. No cited value is not a pass or a fail. An unset period fails when a value is in force. The MFA count is shown beside the setting and does not change the outcome. Where model processing runs passes when every provider the model components reach meets every value cited for your selection, as stated by a person.',
  limit: 'Session checks need sessions.manage. Retention needs audit.read. Where model processing runs covers model calls only. Not checked is never a pass.',
}

type ScoredOutcome = Exclude<Outcome, 'no_value'>
const OUTCOMES: ScoredOutcome[] = ['pass', 'fail', 'not_checked', 'needs_a_person']

const TIP = {
  source: 'Integration Health and the install readiness read',
  calculation:
    'A switched-on source passes when it is healthy, needs a person when it requires a test, is not checked when its health says so, and fails otherwise. One failure does not fail it. Last data and webhook labels are information.',
  limit: 'Hidden without integrations.read. Not checked is never a pass.',
}

const FORECAST_TIP = {
  source: 'Imported ticket history, the saved investigation limits, and priced investigation runs',
  calculation:
    "A normal week is the median day's openings times 7. The hourly cap covers the hourly limit divided by the full per-investigation cost. From 20 wholly priced investigations the cost is their median; under 20 it is the range.",
  limit:
    'With the background service stopped, arrivals only. Dollars come only from priced calls. An unpriced model is not $0.',
}

const ESTATE_TIP = {
  source: 'CrowdStrike, Defender and the Wazuh manager, with the credential already saved',
  calculation:
    'A host last heard 7 days or more ago needs a person. Degraded protection the tool itself states fails. Zero of either passes. A tool that lists nothing is not checked.',
  limit:
    "Hidden without integrations.read. A read that cannot cover the list is not checked, and no partial count is kept. Not checked is never a pass.",
}

const SECURITY_HUB_TIP = {
  source: "AWS Security Hub's finding aggregator and member list, read with the credential already saved, from the integration's own Region",
  calculation:
    'Passes when the integration is set to the aggregator\'s home Region. A Region that is not the home Region needs a person. A member that is created or invited is not yet reaching Vigil and needs a person. Removed, resigned, deleted and suspended accounts are counted by status and never fail.',
  limit:
    "Hidden without integrations.read. Counts only: no account or Region is named. A Security Hub credential sees only the accounts enrolled with it and the Regions linked to its home Region, and a member's state in a linked Region is not visible from the home Region. Unverified until run against AWS. Not checked is never a pass.",
}

const IDENTITY_TIP = {
  source:
    "Entra's role assignments (active and PIM-eligible, groups expanded), its MFA registration report and each user's last successful sign-in, and Okta's admin roles (direct and through a group), each admin's factors and each user's last login, each provider's application identities with their owners, credential dates and (Entra, beta report) last sign-in, the IAM credential report and each role's last use with the AWS credential already saved, and the saved Google key's project's service account keys, read daily with the credentials already saved",
  calculation:
    'Fails when an enabled member admin has no MFA method (Okta: no active factor other than a security question or email) registered. Not checked when an admin has no registration record yet. Needs a person when an enabled account has not signed in within the period the selection cites for dormant accounts, or, with no sign-in at all (Okta: an empty last login, read as never), was created before it. Members and guests are counted apart. Application identities need a person when any has no owner, no recent use or sign-in, a credential older than the cited rotation period, or none lasting past 30 days.',
  limit:
    'Hidden without integrations.read. Counts only: no person is named. Registered is not enforced. Federated admins register MFA elsewhere; partner admins and Directory Synchronization Accounts are not counted; phishing-resistant methods and factors are not counted apart; government Okta environments are unverified; break-glass accounts count like any other admin. Enabled shared or resource mailboxes, service users and on-premises-only users count as stale accounts. A read that stopped part way is not checked, never a partial count. A token that cannot read Okta admin roles gives not checked on the admin count. Microsoft first-party, other-tenant and managed identities are counted apart. A condition the provider cannot answer is not checked, never zero; Okta records no owner, last use or secret end date; IAM records no owner and access keys have no end date; Google Cloud records no owner for a key, and every GCP condition is not checked with no service account key saved. No secret or key is read. Unverified until run against a real Entra tenant, Okta org, AWS account or Google Cloud project.',
}

const KEV_TIP = {
  source:
    "The Wazuh indexer's vulnerability state (Wazuh 4.8 or a later 4.x), read daily and on every change of Vigil's KEV copy, matched against that copy",
  calculation:
    'Fails when a covered host carries an entry a catalog marks Known for ransomware use. Passes when the last complete read finds none. Under evaluation in Wazuh is shown and not counted. Devices sharing a name count once.',
  limit:
    'Hidden without integrations.read. Totals only: no CVE and no host name. A read that failed, has not run, or is over 7 days old is not checked. Not checked is never a pass.',
}

const SITE_TIP = {
  source: "The declared site (site/*.md), team names, and the Wazuh manager's agent list, with the credential already saved",
  calculation:
    'A crown jewel passes when a matching agent was heard from within 7 days, and sits in its zone. Every zone and crown jewel needs an owner naming an active team. Every listed agent outside every zone is counted. References are shown and not scored.',
  limit:
    'An item whose selectors no read source lists, or that a declared blind spot covers, is not evaluated. A Wazuh read that fails, runs past 60 seconds or stops at its cap is not checked. CrowdStrike and Defender are not read yet. No host name, address or id is kept. Not checked is never a pass.',
}

const COVERAGE_TIP = {
  source: 'The coverage map, the Rules listing, and the gap report',
  calculation:
    'Techniques that are not proven, blind spots, techniques covered on paper only, rules that fail to run or are data silent, and Quiet, Noisy or Silent results that are not a pass. A category with none passes.',
  limit:
    'Hidden without detections.read. Quiet and Sees refresh only as far as the hour\'s search budget. A missing result is not checked: search budget. Under 24 hours, or under 7 days for Noisy and Silent, is not checked: too new. Not checked is never a pass.',
}

const COVERAGE_GROUPS: { id: string; title: string }[] = [
  { id: 'coverage.technique', title: 'Techniques' },
  { id: 'coverage.blind_spot', title: 'Blind spots' },
  { id: 'coverage.paper', title: 'Covered on paper' },
  { id: 'coverage.run', title: "Rules that don't run" },
  { id: 'coverage.quiet', title: 'Quiet' },
  { id: 'coverage.noisy', title: 'Noisy' },
  { id: 'coverage.silent', title: 'Silent' },
]

function triggerWord(trigger: Trigger, name: string | null): string {
  switch (trigger) {
    case 'readiness':
      return 'Readiness'
    case 'fallback':
      return 'Fallback time'
    case 'on_demand':
      return name ? `On demand, by ${name}` : 'On demand'
    case 'recurring':
      return 'Recurring'
    case 'production':
      return 'Automatic'
    case 'production_on_demand':
    case 'proof_on_demand':
      return name ? `On demand, by ${name}` : 'On demand'
    case 'proof':
      return 'Automatic'
    default: {
      const never: never = trigger
      return never
    }
  }
}

function comparisonWord(
  comparison: Comparison,
  outcome: Outcome,
  module: string,
  sinceAt: string | null,
): string {
  const change = comparison.change
  const setting = module === 'settings'
  switch (comparison.kind) {
    case 'new':
      if (sinceAt) {
        const lead = `New since ${reportStamp(sinceAt)}`
        return change ? `${lead}. ${change}` : lead
      }
      return change ?? (setting ? 'New. The setting changed.' : 'New')
    case 'fixed':
      if (sinceAt) {
        const lead = `Fixed since ${reportStamp(sinceAt)}`
        return change ? `${lead}. ${change}` : lead
      }
      return change ?? (setting ? 'Fixed. The setting changed.' : 'Fixed')
    case 'unchanged':
      return 'Unchanged'
    case 'not_in_compared_run':
      return 'Not in the compared run'
    case 'named': {
      const base = comparison.prior_outcome
        ? `${outcomeWord(comparison.prior_outcome)} then ${outcomeWord(outcome)}`
        : outcomeWord(outcome)
      return change ? `${base}. ${change}` : base
    }
    default: {
      const never: never = comparison.kind
      return never
    }
  }
}

function productionWindow(report: ProductionReport): { start: string; end: string } | null {
  const body = report.evidence?.production
  if (!body || typeof body !== 'object') return null
  const span = (body as { window?: { start?: unknown; end?: unknown } }).window
  if (!span || typeof span.start !== 'string' || typeof span.end !== 'string') return null
  return { start: span.start, end: span.end }
}

const RUNNING_TIP = {
  source: 'Install readiness and the automatic-triage setting on this process',
  calculation:
    'The background service off is not checked, because nothing is collected. Automatic triage is the value supplied to this process. No alert source switched on needs a person.',
  limit: 'Not checked is never a pass.',
}

const recurringHint = (days: number) =>
  days
    ? `Every ${days === 1 ? 'day' : `${days} days`}. A notice goes out only when a setting that passed now fails.`
    : 'Off'

function isStatus(error: unknown, code: number): boolean {
  return (error as { response?: { status?: number } } | null)?.response?.status === code
}

function facts(check: Check): string | null {
  const evidence = check.evidence
  const parts: string[] = []
  if (evidence?.source_id) {
    parts.push(`Brings ${evidence.brings ?? 'lookups'}`)
    parts.push(evidence.last_data ? `Last data ${reportStamp(evidence.last_data)}` : 'Nothing received yet')
    if (evidence.labels && evidence.labels.length > 0) parts.push(`Labels ${evidence.labels.join(', ')}`)
  }
  if (evidence?.checked_at) parts.push(`Checked ${reportStamp(evidence.checked_at)}`)
  return parts.length > 0 ? parts.join(' · ') : null
}

function ofGroup(checks: Check[], id: string): Check[] {
  return checks.filter((check) => check.id === id || check.id.startsWith(`${id}.`))
}

/** Host-count integers the estate module stored. Zero is a count; an unset field is not. */
const ESTATE_COUNTS: { key: keyof Evidence; label: string; one?: string }[] = [
  { key: 'listed', label: 'listed' },
  { key: 'days_7_to_30', label: 'in the last 7–30 days' },
  { key: 'over_30_days', label: 'over 30 days' },
  { key: 'never_connected', label: 'never connected' },
  { key: 'degraded', label: 'degraded' },
  { key: 'checked', label: 'checked' },
  { key: 'unseen', label: 'not heard from within 7 days' },
  { key: 'outside', label: 'outside their zone' },
  { key: 'unowned', label: 'with no active team' },
  { key: 'undeclared', label: 'in no zone' },
  { key: 'unmatched', label: 'not matched to a host Wazuh, CrowdStrike or Defender lists' },
  { key: 'nothing_to_match', label: 'with nothing to match on' },
  { key: 'dependencies', label: 'dependencies checked', one: 'dependency checked' },
  {
    key: 'dependencies_unseen',
    label: 'dependencies not heard from within 7 days',
    one: 'dependency not heard from within 7 days',
  },
  { key: 'agrees', label: 'agree' },
  { key: 'differs', label: 'differ' },
  { key: 'not_stated', label: 'not stated' },
  { key: 'no_decoy', label: 'with no confirmed decoy on any path' },
  { key: 'decoys', label: 'decoys declared', one: 'decoy declared' },
  { key: 'unconfirmed', label: 'not confirmed' },
  { key: 'members', label: 'member accounts', one: 'member account' },
  { key: 'members_reaching', label: 'reaching Vigil' },
  { key: 'members_not_yet', label: 'not yet reaching' },
  { key: 'members_other', label: 'in another state' },
  { key: 'linked_regions', label: 'Regions linked', one: 'Region linked' },
  { key: 'excluded_regions', label: 'Regions excluded', one: 'Region excluded' },
  { key: 'entries', label: 'KEV entries', one: 'KEV entry' },
  { key: 'hosts', label: 'hosts carrying one', one: 'host carrying one' },
  { key: 'ransomware', label: 'used in ransomware campaigns' },
  // A record stored before #5918 says under_evaluation; later ones set_aside.
  { key: 'under_evaluation', label: 'under evaluation in Wazuh' },
  { key: 'set_aside', label: 'set aside by the vendor' },
  { key: 'covered', label: 'hosts covered', one: 'host covered' },
  { key: 'uncovered', label: 'hosts not covered by its sensor', one: 'host not covered by its sensor' },
]

function countParts(evidence: Evidence): string[] {
  const parts: string[] = []
  for (const { key, label, one } of ESTATE_COUNTS) {
    const value = evidence[key]
    if (typeof value === 'number') parts.push(`${value} ${value === 1 && one ? one : label}`)
  }
  return parts
}

/** The evidence a record stored, beside new, fixed, or unchanged. */
function storedLine(evidence: Evidence | null | undefined): string | null {
  if (!evidence) return null
  const parts: string[] = []
  if (evidence.fix) parts.push(evidence.fix)
  if (evidence.comparison) parts.push(evidence.comparison)
  if (evidence.coverage) parts.push(evidence.coverage)
  for (const line of evidence.prerequisites ?? []) parts.push(line)
  if (evidence.source_id) {
    parts.push(evidence.source_id)
    parts.push(`Brings ${evidence.brings ?? 'lookups'}`)
    if (evidence.state) parts.push(evidence.state.replace(/_/g, ' '))
    parts.push(evidence.last_data ? `Last data ${reportStamp(evidence.last_data)}` : 'Nothing received yet')
    if (evidence.labels && evidence.labels.length > 0) parts.push(`Labels ${evidence.labels.join(', ')}`)
  }
  if (evidence.linking_mode) parts.push(`Linking mode ${evidence.linking_mode.toLowerCase().replace(/_/g, ' ')}`)
  parts.push(...countParts(evidence))
  if (evidence.checked_at) parts.push(`Checked ${reportStamp(evidence.checked_at)}`)
  if (evidence.refreshed_at) parts.push(`Read ${reportStamp(evidence.refreshed_at)}`)
  if (evidence.release) parts.push(`KEV copy released ${evidence.release.slice(0, 10)}`)
  return parts.length > 0 ? parts.join(' · ') : null
}

function pieces(value: string | null | undefined): string[] {
  if (!value) return []
  return value.split(';').map((part) => part.trim()).filter(Boolean)
}

function screenName(path: string): string {
  if (path.includes('section=data')) return 'Data & uploads'
  if (path.includes('section=audit')) return 'Audit trail'
  if (path.includes('section=alert-collection') || path.includes('section=federation')) return 'Alert collection'
  if (path.includes('section=autoinvestigate')) return 'Limits & autonomy'
  if (path.includes('section=integrations')) return 'Integrations'
  if (path.includes('section=ai-config')) {
    const provider = new URLSearchParams(path.split('?')[1] ?? '').get('provider')
    return provider ? `Statements for ${provider}` : 'AI models'
  }
  if (path.startsWith('/dashboard')) return 'Findings'
  return 'Session settings'
}

function figure(value: number): string {
  if (Number.isInteger(value)) return String(value)
  return value.toFixed(2).replace(/0+$/, '').replace(/\.$/, '')
}

function noun(value: number, singular: string, plural: string): string {
  return `${figure(value)} ${figure(value) === '1' ? singular : plural}`
}

function money(value: number): string {
  const text = value.toFixed(4).replace(/0+$/, '').replace(/\.$/, '')
  return `$${text}`
}

function busiestLine(hour: number, at: string | null | undefined): string {
  const when = at ? ` (${reportStamp(at)})` : ''
  return `The busiest hour had ${noun(hour, 'alert', 'alerts')}${when}, a lower bound summed across sources.`
}

function findingsLine(source: ForecastSource): string | null {
  switch (source.findings_status) {
    case 'not_connected':
      return null
    case 'measured':
      return `${noun(source.findings ?? 0, 'finding', 'findings')} stored on this install, measured here.`
    case 'not_checked':
      return source.findings_reason
        ? `Findings on this install: not checked. ${source.findings_reason}`
        : 'Findings on this install: not checked.'
    default: {
      const never: never = source.findings_status
      return never
    }
  }
}

function SourceRow({ source, showCalls }: { source: ForecastSource; showCalls: boolean }) {
  const measured = findingsLine(source)
  const alerts = `A normal week is ${noun(source.week, 'alert', 'alerts')}, estimated`
  const week = showCalls
    ? `${alerts}, and ${figure(source.week)} to ${figure(source.week * 2)} triage calls.`
    : `${alerts}.`
  return (
    <div className="d1-row">
      <p>
        {source.source}: {noun(source.opened, 'ticket', 'tickets')} the old process opened and later closed: a lower
        bound on alerts.
      </p>
      {source.opened_missing > 0 && (
        <p className="d1-facts">
          {noun(source.opened_missing, 'ticket', 'tickets')} had no open time and{' '}
          {figure(source.opened_missing) === '1' ? 'was' : 'were'} left out.
        </p>
      )}
      <p className="d1-facts">
        {reportStamp(source.window_start)} to {reportStamp(source.window_end)}.
      </p>
      {source.outside > 0 && (
        <p className="d1-facts">
          {noun(source.outside, 'older closure', 'older closures')}{' '}
          {figure(source.outside) === '1' ? 'is' : 'are'} outside this window.
        </p>
      )}
      <p className="d1-facts">{week}</p>
      {measured && <p className="d1-facts">{measured}</p>}
    </div>
  )
}

function LimitsBlock({
  limits,
  hour,
  at,
  known,
}: {
  limits: ForecastLimits
  hour: number | null | undefined
  at: string | null | undefined
  known: boolean
}) {
  if (limits.status === 'omitted') return null
  if (limits.status === 'not_checked') {
    return (
      <div className="d1-rows">
        <div className="d1-row">
          <p>{limits.reason}</p>
        </div>
      </div>
    )
  }
  const note = limitsNote(limits.service)
  return (
    <>
      <p className="d1-sub">Saved limits</p>
      <div className="d1-rows">
        <div className="d1-row">
          {note && <p>{note}</p>}
          {limits.enabled === false && <p>Investigations are not started on their own.</p>}
          <p>
            At most {noun(limits.concurrent ?? 0, 'investigation', 'investigations')} at once, each up to{' '}
            {noun(limits.minutes ?? 0, 'minute', 'minutes')}, and alerts beyond that wait.
          </p>
          {limits.covers == null ? (
            <p>The hourly cap could not be stated from the saved per-investigation cost.</p>
          ) : (
            <>
              <p>
                The hourly cap covers {noun(limits.covers, 'investigation', 'investigations')} at the full{' '}
                {money(limits.per_investigation ?? 0)} per investigation.
              </p>
              <p>If more than {figure(limits.covers)} were investigated at full cost, intake would pause.</p>
            </>
          )}
          {known && hour != null && <p>{busiestLine(hour, at)}</p>}
          {limits.triage === false && <p>No triage calls are made.</p>}
          {limits.triage == null && <p>Whether triage calls are made was not checked.</p>}
        </div>
      </div>
    </>
  )
}

function limitsNote(service: ForecastLimits['service']): string | null {
  switch (service) {
    case 'running':
    case 'stopped':
    case 'unavailable':
      return null
    case 'unknown':
      return 'The saved limits are stated, but whether the background service is running was not checked.'
    case 'not_serving':
      return 'The background service is not serving.'
    default: {
      const never: never = service
      return never
    }
  }
}

function SpendBlock({ spend }: { spend: ForecastSpend }) {
  if (spend.status === 'omitted') return null
  if (spend.status === 'not_checked') {
    return (
      <>
        <p className="d1-sub">Measured spend</p>
        <div className="d1-rows">
          <div className="d1-row">
            <p>{spend.reason}</p>
          </div>
        </div>
      </>
    )
  }
  const count = noun(spend.wholly_priced, 'wholly priced investigation', 'wholly priced investigations')
  return (
    <>
      <p className="d1-sub">Measured spend</p>
      <div className="d1-rows">
        <div className="d1-row">
          {spend.wholly_priced >= 20 && spend.median != null && (
            <p>From {count}: {money(spend.median)}.</p>
          )}
          {spend.wholly_priced > 0 && spend.wholly_priced < 20 && spend.low != null && spend.high != null && (
            <p>
              From {count}: {money(spend.low)} to {money(spend.high)}.
            </p>
          )}
          {spend.wholly_priced === 0 && <p>No wholly priced investigations.</p>}
          {spend.not_counted > 0 && (
            <p className="d1-facts">{noun(spend.not_counted, 'run', 'runs')} not counted.</p>
          )}
          {spend.unpriced_model > 0 && <p>The cap does not limit that model.</p>}
        </div>
      </div>
    </>
  )
}

function ForecastSection({ forecast }: { forecast: Forecast }) {
  const arrivals = forecast.arrivals
  const limits = forecast.limits
  const arrivalsOnly = limits.service === 'stopped' || limits.service === 'unavailable'
  const showCalls = limits.status === 'ok' && limits.triage === true
  const busiestWithArrivals = arrivals.status === 'ok' && (arrivalsOnly || limits.status !== 'ok')
  return (
    <section className="d1-card" aria-label="Cost forecast">
      <div className="d1-card-head">
        <h2>{MODULE_TITLE['history.forecast']}</h2>
        <InfoTip label="How the cost forecast is judged" align="start" {...FORECAST_TIP} />
      </div>
      {arrivalsOnly && (
        <div className="d1-rows">
          <div className="d1-row">
            <p>No automatic triage and no hourly cap run.</p>
          </div>
        </div>
      )}
      <p className="d1-sub">Arrivals</p>
      <div className="d1-rows">
        {arrivals.status === 'not_checked' ? (
          <div className="d1-row">
            <p>{arrivals.reason}</p>
            {arrivals.fix && (
              <p className="d1-fix">
                {arrivals.fix}
                {arrivals.screen && (
                  <>
                    {' '}
                    <Link to={arrivals.screen}>{screenName(arrivals.screen)}</Link>
                  </>
                )}
              </p>
            )}
          </div>
        ) : (
          <>
            {(arrivals.sources ?? []).map((source) => (
              <SourceRow key={source.source} source={source} showCalls={showCalls} />
            ))}
            {busiestWithArrivals && arrivals.busiest_hour != null && (
              <div className="d1-row">
                <p>{busiestLine(arrivals.busiest_hour, arrivals.busiest_at)}</p>
              </div>
            )}
          </>
        )}
      </div>
      <LimitsBlock
        limits={limits}
        hour={arrivals.busiest_hour}
        at={arrivals.busiest_at}
        known={arrivals.status === 'ok'}
      />
      <SpendBlock spend={forecast.spend} />
    </section>
  )
}

function Citation({ check }: { check: Check }) {
  const names = pieces(check.source_id)
  if (names.length === 0) return null
  const clauses = pieces(check.clause)
  const hrefs = pieces(check.link)
  const comparison = check.evidence?.comparison
  return (
    <p className="d1-compare">
      {comparison ? `${comparison.charAt(0).toUpperCase()}${comparison.slice(1)}; source: ` : 'Source: '}
      {names.map((name, index) => (
        <span key={`${name}-${index}`}>
          {index > 0 && '; '}
          {hrefs[index] ? (
            <a href={hrefs[index]} target="_blank" rel="noreferrer">
              {name}
            </a>
          ) : (
            name
          )}
          {clauses[index] ? `, ${clauses[index]}` : ''}
        </span>
      ))}
      .
    </p>
  )
}

function Versus({
  check,
  comparedAt,
  since,
}: {
  check: Check
  comparedAt: string | null
  since?: boolean
}) {
  const comparison = check.comparison
  if (!comparison) return null
  const showEvidence =
    comparison.kind === 'new' || comparison.kind === 'fixed' || comparison.kind === 'unchanged'
  const currentEvidence = showEvidence ? storedLine(check.evidence) : null
  const priorEvidence = showEvidence ? storedLine(comparison.prior_evidence) : null
  return (
    <div className="d1-versus">
      <p className="d1-versus-kind">
        {comparisonWord(comparison, check.outcome, check.module, since ? comparedAt : null)}
      </p>
      {currentEvidence && <p className="d1-facts">This report: {currentEvidence}</p>}
      {priorEvidence && comparedAt && <p className="d1-facts">{reportStamp(comparedAt)}: {priorEvidence}</p>}
    </div>
  )
}

function LinkedSource({ check }: { check: Check }) {
  const name = check.source_id ?? ''
  const href = pieces(check.link)[0]
  if (!href) return name
  return (
    <a href={href} target="_blank" rel="noreferrer">
      {name}
    </a>
  )
}

function ValueLine({ check }: { check: Check }) {
  const proposed = check.proposed ?? []
  return (
    <>
      {check.scope && check.cited_value && (
        <p className="d1-facts">Value for your selection: {check.cited_value}.</p>
      )}
      {check.scope && check.source_id && (
        <p className="d1-compare">
          Cited for {check.scope} by <LinkedSource check={check} />
          {check.clause ? `, ${check.clause}` : ''}.{check.date_checked ? ` Checked ${check.date_checked}.` : ''}
        </p>
      )}
      {!check.scope && (
        <>
          <Citation check={check} />
          {check.cited_value && (
            <p className="d1-facts">
              Cited value: {check.cited_value}.
              {check.date_checked ? ` Checked ${check.date_checked}.` : ''}
            </p>
          )}
        </>
      )}
      {proposed.map((item) => (
        <p className="d1-facts" key={`${item.scope}-${item.source_id}`}>
          proposed, not yet law: {item.cited_value} ({item.source_id})
        </p>
      ))}
      {check.window && <p className="d1-facts">{check.window}</p>}
      {check.gap && <p className="d1-facts">Stated gap: {check.gap}</p>}
    </>
  )
}

function selectionText(selection: NonNullable<Report['selection']>): string {
  if (selection.unreadable) return selection.unreadable
  const places = (selection.jurisdictions ?? []).join(', ')
  const kinds = selection.kinds ?? []
  if (kinds.length === 0) return places ? `${places}. No kind is stated.` : 'No kind is stated.'
  const named = kinds.join('; ')
  return places ? `${places}. ${named}.` : `${named}.`
}

function SettingsRow({
  check,
  comparedAt,
  since,
}: {
  check: Check
  comparedAt: string | null
  since?: boolean
}) {
  const silent = check.outcome === 'no_value'
  const tone = silent ? '' : outcomeTone(check.outcome)
  const screen = check.evidence?.screen
  const prerequisites = check.evidence?.prerequisites ?? []
  return (
    <div className="d1-row has-link">
      {!silent && (
        <span className={`state-pill ${tone}`}>
          <span className="state-dot" aria-hidden="true" />
          {outcomeWord(check.outcome)}
        </span>
      )}
      {silent && <p className="d1-facts">no cited value for your selection</p>}
      <p className="d1-reason">{check.reason}</p>
      <ValueLine check={check} />
      {check.evidence?.coverage && <p className="d1-facts">{check.evidence.coverage}</p>}
      {prerequisites.map((line) => (
        <p className="d1-facts" key={line}>
          {line}
        </p>
      ))}
      <ProviderLines providers={check.evidence?.providers ?? []} />
      {check.evidence?.counsel && <p className="d1-facts">Not scored: {check.evidence.counsel}</p>}
      <Versus check={check} comparedAt={comparedAt} since={since} />
      {screen && <Link to={screen}>{screenName(screen)}</Link>}
    </div>
  )
}

/** Each provider the model components reach: its class, in the console's one label, and its statements. */
function ProviderLines({ providers }: { providers: NonNullable<Evidence['providers']> }) {
  return (
    <>
      {providers.map((p) => {
        const selfHosted = p.self_hosted_by && p.self_hosted_at ? { by: p.self_hosted_by, at: p.self_hosted_at } : null
        const where = residencyLabel(
          { class: p.residency as ResidencyClass, address_known: !p.reason, reason: p.reason ?? null },
          selfHosted,
        )
        const parts = [where, ...(p.statements ?? [])]
        const used = (p.components ?? []).join(', ')
        return (
          <p className="d1-facts" key={p.provider_type}>
            <b>{p.provider_type}</b>
            {used ? ` (${used})` : ''}: {parts.join('; ')}.
          </p>
        )
      })}
    </>
  )
}

function Withheld({ id }: { id: string }) {
  return (
    <section className="d1-card" aria-label={MODULE_TITLE[id] ?? id}>
      <h2>{MODULE_TITLE[id] ?? id}</h2>
      <p className="d1-withheld">Not included. This section needs {MODULE_PERMISSION[id] ?? id}.</p>
    </section>
  )
}

function CheckRow({
  check,
  comparedAt,
  cited,
}: {
  check: Check
  comparedAt: string | null
  cited?: boolean
}) {
  const tone = outcomeTone(check.outcome)
  const line = facts(check)
  return (
    <div className="d1-row">
      <span className={`state-pill ${tone}`}>
        <span className="state-dot" aria-hidden="true" />
        {outcomeWord(check.outcome)}
      </span>
      <p>{check.reason}</p>
      {cited && <Citation check={check} />}
      {check.evidence?.fix && <p className="d1-fix">{check.evidence.fix}</p>}
      {line && <p className="d1-facts">{line}</p>}
      <Versus check={check} comparedAt={comparedAt} />
    </div>
  )
}

/** The first three non-pass checks, in the order the checklist shows them. No cited value is left out. */
function summaryActions(report: { checks: Check[] }): Check[] {
  return report.checks
    .filter((check) => check.outcome !== 'pass' && check.outcome !== 'no_value')
    .slice(0, 3)
}

function recordOf(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>
  }
  return null
}

function finite(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

// Figures only. A row would be zeros, so these stay out of the area grid.
const UNCOUNTED = new Set([
  'production.alerts',
  'production.time',
  'production.tuning',
  'production.confidence',
  'production.agreement',
  'production.changes',
])

function productionAreas(report: ProductionReport): string[] {
  const hidden = new Set(report.withheld ?? [])
  const areas: string[] = []
  for (const id of report.modules ?? []) {
    if (hidden.has(id) || UNCOUNTED.has(id)) continue
    if (!report.checks.some((check) => check.module === id)) continue
    areas.push(id)
  }
  // Settings checks are stored on the record. `settings` is not a production module.
  if (report.checks.some((check) => check.module === 'settings')) areas.push('settings')
  return areas
}

function moduleBody(report: ProductionReport | ProofReport, id: string): Record<string, unknown> | null {
  if (!(report.modules ?? []).includes(id) || (report.withheld ?? []).includes(id)) return null
  return recordOf(report.evidence?.[id])
}

function noted(body: Record<string, unknown>): string | null {
  return typeof body.not_checked === 'string' && body.not_checked ? body.not_checked : null
}

/** Under 20 the share is the count, and a zero adds its upper bound. At 20 or above, the count and the range. */
function countShare(k: number, n: number, low: number | null, high: number | null): string {
  if (low == null || high == null) return `${k} of ${n}`
  if (n < 20) return `${k} of ${n}. Upper bound ${pct(high)}`
  const point = n > 0 ? pct(k / n) : '0%'
  return `${k} of ${n}, ${point} (${pct(low)}–${pct(high)})`
}

// A group stores its count on `k`. There is no `count` field.
function alertCountLine(source: Record<string, unknown>): string | null {
  if (typeof source.source !== 'string' || source.source === '') return null
  const groups = Array.isArray(source.groups) ? source.groups : []
  const groupText = groups.flatMap((row) => {
    const item = recordOf(row)
    if (!item || typeof item.label !== 'string') return []
    const count = finite(item.k)
    if (count === null) return []
    return [`${item.label} ${count}`]
  })
  const left = Array.isArray(source.left_out) ? source.left_out : []
  const leftText = left.flatMap((row) => {
    const item = recordOf(row)
    if (!item || typeof item.label !== 'string') return []
    const count = finite(item.count)
    if (count === null) return []
    return [`${item.label} ${count}`]
  })
  const parts = [`${source.source}: ${groupText.join(', ')}`]
  if (leftText.length > 0) parts.push(`Left out: ${leftText.join(', ')}`)
  return `${parts.join('. ')}.`
}

function timePhrase(figure: Record<string, unknown> | null): string {
  if (!figure) return 'none'
  const median = typeof figure.median === 'string' && figure.median ? figure.median : null
  if (median) {
    const p90 = typeof figure.p90 === 'string' && figure.p90 ? figure.p90 : '—'
    return `median ${median}, p90 ${p90}`
  }
  const bands = Array.isArray(figure.bands) ? figure.bands : []
  const text = bands.flatMap((row) => {
    const item = recordOf(row)
    if (!item || typeof item.label !== 'string' || item.label === '') return []
    const count = finite(item.count)
    if (count === null) return []
    return [`${count} ${item.label}`]
  })
  return text.length > 0 ? text.join(', ') : 'none'
}

function timeCountLine(source: Record<string, unknown>): string | null {
  if (typeof source.source !== 'string' || source.source === '') return null
  return (
    `${source.source}: time to first verdict ${timePhrase(recordOf(source.time_to_first_verdict))}. ` +
    `Time to close ${timePhrase(recordOf(source.time_to_close))}.`
  )
}

// withKind adds the stored "measured" or "estimated" label.
function figureLine(row: Record<string, unknown>, withKind = false): string | null {
  const k = finite(row.k)
  const n = finite(row.n)
  if (typeof row.label !== 'string' || k === null || n === null) return null
  const kind = withKind && (row.kind === 'measured' || row.kind === 'estimated') ? ` ${row.kind === 'measured' ? 'Measured' : 'Estimated'}.` : ''
  return `${row.label}: ${countShare(k, n, finite(row.low), finite(row.high))}.${kind}`
}

/** Counts and shares already stored. No hosts, titles, rule names, or earlier windows. */
function printFigures(report: ProductionReport): string[] {
  const lines: string[] = []
  const alerts = moduleBody(report, 'production.alerts')
  if (alerts) {
    const note = noted(alerts)
    if (note) lines.push(note)
    else {
      for (const row of Array.isArray(alerts.sources) ? alerts.sources : []) {
        const source = recordOf(row)
        const line = source ? alertCountLine(source) : null
        if (line) lines.push(line)
      }
    }
  }
  const time = moduleBody(report, 'production.time')
  if (time) {
    const note = noted(time)
    if (note) lines.push(note)
    else {
      for (const row of Array.isArray(time.sources) ? time.sources : []) {
        const source = recordOf(row)
        const line = source ? timeCountLine(source) : null
        if (line) lines.push(line)
      }
    }
  }
  const confidence = moduleBody(report, 'production.confidence')
  if (confidence) {
    const note = noted(confidence)
    if (note) lines.push(note)
    else {
      const parts = (Array.isArray(confidence.levels) ? confidence.levels : []).flatMap((row) => {
        const item = recordOf(row)
        if (!item || typeof item.level !== 'string') return []
        const count = finite(item.count)
        const abstained = finite(item.abstained)
        if (count === null || abstained === null) return []
        return [`${item.level} ${count}, abstained ${abstained}`]
      })
      if (parts.length > 0) lines.push(`How sure: ${parts.join('; ')}.`)
    }
  }
  const agreement = moduleBody(report, 'production.agreement')
  if (agreement) {
    const note = noted(agreement)
    if (note) lines.push(note)
    else {
      for (const row of Array.isArray(agreement.figures) ? agreement.figures : []) {
        const item = recordOf(row)
        const line = item ? figureLine(item) : null
        if (line) lines.push(line)
      }
    }
  }
  return lines
}

function ProductionSummary({ report }: { report: ProductionReport }) {
  const span = productionWindow(report)
  const window = span ? windowLength(span.start, span.end, true) : 'window'
  const areas = productionAreas(report)
  const actions = summaryActions(report)
  const hidden = new Set(report.withheld ?? [])
  const modules = report.modules ?? []
  const seeRunning = modules.includes('production.running') && !hidden.has('production.running')
  const seeQuiet = modules.includes('production.quiet') && !hidden.has('production.quiet')
  const neitherRan = !modules.includes('production.running') && !modules.includes('production.quiet')
  const unmet = report.checks.filter(
    (check) =>
      check.outcome !== 'pass' &&
      ((seeRunning && check.module === 'production.running') ||
        (seeQuiet && check.module === 'production.quiet')),
  )
  const showCantSee = neitherRan || seeRunning || seeQuiet
  const figures = printFigures(report)
  return (
    <section className="d1-card d1-print" aria-label="Summary">
      <h2 className="d1-print-title">Summary</h2>
      {report.preface && <p className="d1-print-line">{report.preface}</p>}
      <p className="d1-print-line">
        Describes this install&apos;s first {window} in production, as of {reportStamp(report.recorded_at)}.
      </p>
      <div className="d1-print-block">
        <h2>Actions</h2>
        {actions.length > 0 ? (
          <ol className="d1-actions-list">
            {actions.map((check) => (
              <li key={check.id}>
                <span>{check.reason}</span>
                {check.evidence?.fix && <span className="d1-fix">{check.evidence.fix}</span>}
              </li>
            ))}
          </ol>
        ) : (
          <p className="d1-quiet">None.</p>
        )}
      </div>
      <div className="d1-print-block">
        <h2>Area by outcome</h2>
        {areas.length > 0 ? (
          <table className="d1-grid">
            <thead>
              <tr>
                <th scope="col">Area</th>
                {OUTCOMES.map((outcome) => (
                  <th key={outcome} scope="col">
                    {outcomeWord(outcome)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {areas.map((id) => {
                const counts = { pass: 0, fail: 0, not_checked: 0, needs_a_person: 0 }
                for (const check of report.checks) {
                  if (check.module !== id || check.outcome === 'no_value') continue
                  counts[check.outcome] += 1
                }
                return (
                  <tr key={id}>
                    <th scope="row">{MODULE_TITLE[id] ?? id}</th>
                    {OUTCOMES.map((outcome) => (
                      <td key={outcome} data-label={outcomeWord(outcome)}>
                        {counts[outcome]}
                      </td>
                    ))}
                  </tr>
                )
              })}
            </tbody>
          </table>
        ) : (
          <p className="d1-quiet">None.</p>
        )}
      </div>
      {showCantSee && (
        <div className="d1-print-block">
          <h2>What Vigil can&apos;t see</h2>
          {neitherRan && <p className="d1-quiet">What is running and sources gone quiet did not run.</p>}
          {seeRunning || seeQuiet ? (
            unmet.length === 0 ? (
              <p className="d1-quiet">None.</p>
            ) : (
              <ul className="d1-gaps">
                {unmet.map((check) => (
                  <li key={check.id}>{check.reason}</li>
                ))}
              </ul>
            )
          ) : null}
        </div>
      )}
      {figures.length > 0 && (
        <div className="d1-print-block">
          <h2>Figures</h2>
          <ul className="d1-gaps">
            {figures.map((line, index) => (
              <li key={`${index}-${line}`}>{line}</li>
            ))}
          </ul>
        </div>
      )}
    </section>
  )
}

type ProofPrint = { compared: string[]; agreement: string[]; recheck: string[]; cost: string[]; decision: string[]; raise: boolean }

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
const dollars = (value: number) => `$${value.toFixed(4).replace(/0+$/, '').replace(/\.$/, '')}`
const kindWord = (row: Record<string, unknown>) => (row.kind === 'estimated' ? 'Estimated' : 'Measured')

// A section this reader can't read is named as the screen names it, never shown.
function withheldLine(report: ProofReport, id: string, lines: string[]): boolean {
  if (!(report.modules ?? []).includes(id) || !(report.withheld ?? []).includes(id)) return false
  lines.push(`${MODULE_TITLE[id] ?? id}: not included. This section needs ${MODULE_PERMISSION[id] ?? id}.`)
  return true
}

/** A stored module body this reader may see, with its own not-checked words in place of figures. */
function shownBody(report: ProofReport, id: string, lines: string[]): Record<string, unknown> | null {
  if (withheldLine(report, id, lines)) return null
  const body = moduleBody(report, id)
  if (!body) return null
  const note = noted(body)
  if (note) {
    lines.push(`${MODULE_TITLE[id] ?? id}: ${note}`)
    return null
  }
  return body
}

function tallyLines(tally: Record<string, unknown>, title: string): string[] {
  const unit = typeof tally.unit === 'string' ? tally.unit : 'alert'
  const pairs = finite(tally.pairs) ?? 0
  const lines = [`${title}: ${plural(pairs, unit, `${unit}s`)} paired, agree ${finite(tally.agree) ?? 0}.`]
  for (const row of Array.isArray(tally.figures) ? tally.figures : []) {
    const figure = recordOf(row)
    const line = figure ? figureLine(figure, true) : null
    if (line) lines.push(line)
  }
  // Every group counted apart, named, and their total. None of them is agreement.
  const apart = recordOf(tally.apart) ?? {}
  const groups = [['differed', finite(tally.differed) ?? 0] as const, ...Object.entries(apart).map(([k, v]) => [k, finite(v) ?? 0] as const)]
    .filter(([, n]) => n > 0)
  const total = groups.reduce((sum, [, n]) => sum + n, 0)
  lines.push(
    total > 0
      ? `Counted apart, never as agreement: ${total} (${groups.map(([k, n]) => `${SIDE[k] ?? k} ${n}`).join(', ')}).`
      : 'Counted apart, never as agreement: 0.',
  )
  return lines
}

/** The Proof summary's lines, from stored module bodies only. No owner, host, ticket text or Case title. */
function proofPrintFigures(report: ProofReport): ProofPrint {
  const facts = proofFacts(report)
  const out: ProofPrint = { compared: [], agreement: [], recheck: [], cost: [], decision: [], raise: false }

  // What was compared, and how.
  // The edition's own window end, as built; the record time when it is not stored.
  const end = recordOf(recordOf(report.evidence?.proof)?.window)?.end
  out.compared.push(
    facts.startedAt
      ? `From Production Start, ${reportStamp(facts.startedAt)}, to ${reportStamp(typeof end === 'string' ? end : report.recorded_at)}.`
      : 'Not in production yet: no Production Start is declared.',
  )
  for (const row of facts.skipped) out.compared.push(`Skipped the ${row.edition} day edition. ${row.reason}`)
  for (const run of facts.frozenRuns) {
    out.compared.push(
      `Parallel Run ${reportStamp(run.start)} to ${reportStamp(run.end)}, frozen${run.reason === 'without_tickets' ? " without the analysts' tickets" : ''}` +
        `${run.sources.length > 0 ? `. Sources: ${run.sources.join(', ')}` : ''}.`,
    )
  }
  const pairing = shownBody(report, 'proof.pairing', out.compared)
  const runs: Record<string, unknown>[] = []
  for (const row of Array.isArray(pairing?.runs) ? pairing.runs : []) {
    const run = recordOf(row)
    if (run) runs.push(run)
  }
  // An open run's own line comes from the pairing section when this reader has it.
  if (!runs.some((run) => run.in_progress === true)) {
    for (const run of facts.notFinal) {
      out.compared.push(`Parallel Run ${reportStamp(run.start)} to ${reportStamp(run.end)}: ${run.label}.`)
    }
  }
  if (runs.length > 0) {
    out.compared.push(
      "An analyst's ticket and Vigil's alert are paired by the vendor alert id only. Triage is counted per alert and the investigation per Case, never together.",
    )
  }

  // One block per Parallel Run, each in its own window. Never pooled.
  for (const run of runs) {
    const window = recordOf(run.window) ?? {}
    const name = `Parallel Run ${reportStamp(String(window.start ?? ''))} to ${reportStamp(String(window.end ?? ''))}`
    const tickets = recordOf(run.tickets)
    const lone = recordOf(run.unpaired_alerts) ?? {}
    if (run.in_progress === true) {
      const vigil = recordOf(run.vigil) ?? {}
      out.compared.push(`${name}: ${run.label}. Vigil's side to date: ${plural(finite(vigil.alerts) ?? 0, 'alert', 'alerts')}.`)
      continue
    }
    if (!tickets) {
      out.compared.push(`${name}: frozen without the analysts' tickets, so nothing is paired.`)
      continue
    }
    const kept = finite(tickets.kept) ?? 0
    const paired = finite(tickets.paired) ?? 0
    out.compared.push(
      `${name}: ${plural(kept, 'ticket', 'tickets')} kept, ${paired} paired, ${kept - paired} unpaired. ` +
        `${plural(finite(lone.count) ?? 0, 'alert', 'alerts')} with no ticket.`,
    )
    out.agreement.push(`${name}.`)
    const triage = recordOf(run.triage)
    if (triage) out.agreement.push(...tallyLines(triage, 'Triage, per alert'))
    // The server sets investigation_note for a reader without cases.read: no investigation verdict then.
    const caseNote = typeof run.investigation_note === 'string' && run.investigation_note ? run.investigation_note : null
    const investigation = recordOf(run.investigation)
    if (caseNote) out.agreement.push(`Investigation: ${caseNote}`)
    else if (investigation) out.agreement.push(...tallyLines(investigation, 'Investigation, per Case'))
  }

  // The capped re-check: the latest finished batch, top and control apart. A later stopped one is kept out.
  // Presented per reader on its own field; the stored body is not sent.
  const capped =
    (report.modules ?? []).includes('history.capped_recheck') && !withheldLine(report, 'history.capped_recheck', out.recheck)
      ? report.history_capped_recheck
      : null
  if (capped) {
    const said = capped.not_checked ?? (capped.awaiting_list ? 'No Day 1 Report has a re-check list yet.' : null) ??
      (capped.none_run ? 'No capped re-check has run.' : null) ?? (capped.open_only ? 'A capped re-check is open. This report does not freeze it.' : null)
    if (said) out.recheck.push(said)
    for (const group of capped.finished?.groups ?? []) {
      const rows = (group.rows ?? []).filter((row) => row.k > 0)
      out.recheck.push(
        `${groupWord(group.group)}, ${plural(group.n, 'ticket', 'tickets')}` +
          (rows.length > 0 ? `: ${rows.map((row) => `${directionWord(row.direction)} ${countShare(row.k, group.n, row.low ?? null, row.high ?? null)}`).join('; ')}.` : '.'),
      )
    }
    if (capped.stopped) out.recheck.push(`A later batch, ${capped.stopped.status}, is not in these counts.`)
  }

  // What it cost: Production Start spend, then business value's per-alert floor and the work taken off the team.
  const spend = shownBody(report, 'production.spend', out.cost)
  if (spend) {
    const totals = recordOf(spend.totals)
    const cost = totals ? finite(totals.cost_usd) : null
    const zero = spend.priced_at_zero === true ? (spend.local_model === true ? ' Priced at $0. Local model.' : ' Priced at $0.') : ''
    if (cost != null) out.cost.push(`Spend: ${dollars(cost)} on wholly priced runs.${zero} Measured.`)
    const unpriced = (Array.isArray(spend.unpriced) ? spend.unpriced.length : 0) + (Array.isArray(spend.partial) ? spend.partial.length : 0)
    if (unpriced > 0) out.cost.push(`${plural(unpriced, 'run', 'runs')} unpriced, so without a dollar figure.`)
  }
  const value = shownBody(report, 'proof.value', out.cost)
  const valueCost = value ? recordOf(value.cost) : null
  if (valueCost && !noted(valueCost)) {
    const alerts = finite(valueCost.alerts) ?? 0
    const spent = finite(valueCost.dollars)
    const priced = finite(valueCost.priced_runs) ?? 0
    const unpriced = finite(valueCost.unpriced_runs) ?? 0
    const money = spent == null
      ? 'unpriced'
      : valueCost.priced_at_zero === true
        ? `priced at $0${valueCost.local_model === true ? ' (local model)' : ''}`
        : `${dollars(spent / Math.max(alerts, 1))} per alert on ${plural(priced, 'priced run', 'priced runs')}`
    // Its own window: with no Production Start it is the latest frozen Parallel Run's.
    const span = recordOf(value?.window)
    const covers =
      !facts.startedAt && span && typeof span.start === 'string' && typeof span.end === 'string'
        ? `, ${reportStamp(span.start)} to ${reportStamp(span.end)}`
        : ''
    out.cost.push(
      alerts > 0
        ? `Investigation spend per alert, a floor${covers}: ${money}, over ${plural(alerts, 'alert', 'alerts')} given a verdict. Measured.`
        : 'No alert was given a verdict in the window, so there is no per-alert figure.',
    )
    if (alerts > 0 && unpriced > 0) out.cost.push(`${plural(unpriced, 'run', 'runs')} unpriced, so without a dollar figure.`)
    if (typeof valueCost.floor === 'string' && valueCost.floor) out.cost.push(valueCost.floor)
  }
  const takenOff = value ? recordOf(value.taken_off) : null
  if (takenOff && !noted(takenOff)) {
    const total = recordOf(takenOff.total)
    const line = total ? figureLine(total, true) : null
    if (line) out.cost.push(`Work taken off the team. ${line}`)
  }

  // The decision. The + 7 edition has no track record; on demand and + 30 do. Vigil never raises a tier.
  if (facts.edition === 7) {
    for (const run of runs) {
      const window = recordOf(run.window) ?? {}
      const triage = recordOf(run.triage)
      const investigation = run.investigation_note ? null : recordOf(run.investigation)
      if (!triage && !investigation) continue
      const parts = [
        triage ? `triage agreed on ${finite(triage.agree) ?? 0} of ${finite(triage.pairs) ?? 0} paired alerts` : null,
        investigation ? `the investigation on ${finite(investigation.agree) ?? 0} of ${finite(investigation.pairs) ?? 0} paired Cases` : null,
      ].filter(Boolean)
      out.decision.push(
        `Parallel Run ${reportStamp(String(window.start ?? ''))} to ${reportStamp(String(window.end ?? ''))}, independent pairs: ${parts.join(', ')}.`,
      )
    }
    out.decision.push('The autonomy track record arrives in the 30 day edition.')
    return out
  }
  const track = shownBody(report, 'proof.track_record', out.decision)
  for (const row of Array.isArray(track?.workflows) ? track.workflows : []) {
    const w = recordOf(row)
    const figure = w ? recordOf(w.figure) : null
    if (!w || !figure) continue
    const name = typeof w.name === 'string' ? w.name : String(w.workflow_id ?? '')
    const k = finite(figure.k) ?? 0
    const n = finite(figure.n) ?? 0
    const agreed = countShare(k, n, finite(figure.low), finite(figure.high))
    if (w.tier === 'assist') {
      const lower = finite(w.lower_edge)
      const words = typeof w.verdict === 'string' ? w.verdict : lower != null ? `Agreement at least ${pct(lower)}, the range's lower edge` : null
      out.decision.push(`${name}, Assist: agreed ${agreed}. ${kindWord(figure)}.${words ? ` ${words.charAt(0).toUpperCase()}${words.slice(1)}.` : ''}`)
    } else if (w.tier === 'act') {
      const floor = finite(w.floor)
      if (floor != null && n > 0 && (k / n) * 100 < floor) {
        out.decision.push(`${name}, Act: agreed ${agreed}, below its stored floor of ${floor}%. ${kindWord(figure)}.`)
      }
    }
  }
  if (track) {
    if (typeof track.measure === 'string' && track.measure) out.decision.push(track.measure)
    out.raise = true
  }
  return out
}

function ProofSummary({ report }: { report: ProofReport }) {
  const facts = proofFacts(report)
  const lines = proofPrintFigures(report)
  const blocks: [string, string[]][] = [
    ['What was compared', lines.compared],
    ['Agreement', lines.agreement],
    ['What the re-check found', lines.recheck],
    ['What it cost', lines.cost],
    ['The decision in front of you', lines.decision],
  ]
  return (
    <section className="d1-card d1-print" aria-label="Summary">
      <h2 className="d1-print-title">Summary</h2>
      {report.preface && <p className="d1-print-line">{report.preface}</p>}
      <p className="d1-print-line">
        Proof Report, {facts.edition ? `the ${facts.edition} day edition` : 'on demand'}, as of {reportStamp(report.recorded_at)}.
      </p>
      {blocks.map(([title, rows]) =>
        rows.length === 0 && title !== 'The decision in front of you' ? null : (
          <div className="d1-print-block" key={title}>
            <h2>{title}</h2>
            {rows.length > 0 ? (
              <ul className="d1-gaps">
                {rows.map((line, index) => (
                  <li key={`${index}-${line}`}>{line}</li>
                ))}
              </ul>
            ) : (
              <p className="d1-quiet">None.</p>
            )}
            {title === 'The decision in front of you' && lines.raise && (
              <p className="d1-print-line">
                A person raises a workflow in <Link to={RAISE_IN_SETTINGS}>Settings</Link>. Vigil never raises a tier.
              </p>
            )}
          </div>
        ),
      )}
    </section>
  )
}

function Summary({ report, hideNames }: { report: Loaded; hideNames: boolean }) {
  if (isProof(report)) return <ProofSummary report={report} />
  if (isProduction(report)) return <ProductionSummary report={report} />
  const hidden = new Set(report.withheld ?? [])
  const modules = report.modules ?? []
  // Visibility and estate share one row and one "can't see" block. Estate is not its own row.
  // History sections have figures and no outcomes, so they stay out of this grid.
  const seeVisibility = modules.includes('visibility') && !hidden.has('visibility')
  const seeEstate = modules.includes('estate') && !hidden.has('estate')
  const seeRan = seeVisibility || seeEstate
  const neitherRan = !modules.includes('visibility') && !modules.includes('estate')
  const areas: string[] = []
  let placedSee = false
  for (const id of modules) {
    if (hidden.has(id) || REPORT_SECTIONS.has(id)) continue
    if (id === 'visibility' || id === 'estate') {
      if (!placedSee && seeRan) {
        areas.push('visibility')
        placedSee = true
      }
      continue
    }
    areas.push(id)
  }
  const actions = summaryActions(report)
  const unmet = report.checks.filter(
    (check) =>
      check.outcome !== 'pass' &&
      ((seeVisibility && check.module === 'visibility') || (seeEstate && check.module === 'estate')),
  )
  const switchedOff = seeVisibility ? (report.switched_off ?? []) : []
  const showCantSee = neitherRan || seeRan
  const layers = !hidden.has('coverage') ? layersBody(report.evidence) : null
  const layerLines = layers ? measureLines(layers, layerNamer(layers, hideNames)) : []
  const layerCompare = layers ? comparisonLine(report.coverage_comparison, report.compared_at ?? null) : null
  // With source names hidden, other sections' free text is masked too, so the page names no product.
  const masked = nameMasker(layers)
  const say = (text: string) => (hideNames ? masked(text) : text)
  return (
    <section className="d1-card d1-print" aria-label="Summary">
      <h2 className="d1-print-title">Summary</h2>
      <p className="d1-print-line">
        Describes this install&apos;s security gaps as of {reportStamp(report.recorded_at)}.
      </p>
      <div className="d1-print-block">
        <h2>Actions</h2>
        {actions.length > 0 ? (
          <ol className="d1-actions-list">
            {actions.map((check) => (
              <li key={check.id}>
                <span>{say(check.reason)}</span>
                {check.evidence?.fix && <span className="d1-fix">{say(check.evidence.fix)}</span>}
              </li>
            ))}
          </ol>
        ) : (
          <p className="d1-quiet">None.</p>
        )}
      </div>
      <div className="d1-print-block">
        <h2>Area by outcome</h2>
        {areas.length > 0 ? (
          <table className="d1-grid">
            <thead>
              <tr>
                <th scope="col">Area</th>
                {OUTCOMES.map((outcome) => (
                  <th key={outcome} scope="col">
                    {outcomeWord(outcome)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {areas.map((id) => {
                const counts = { pass: 0, fail: 0, not_checked: 0, needs_a_person: 0 }
                for (const check of report.checks) {
                  const included =
                    id === 'visibility'
                      ? (seeVisibility && check.module === 'visibility') ||
                        (seeEstate && check.module === 'estate')
                      : check.module === id
                  if (!included) continue
                  if (check.outcome === 'no_value') continue
                  counts[check.outcome] += 1
                }
                return (
                  <tr key={id}>
                    <th scope="row">{MODULE_TITLE[id] ?? id}</th>
                    {OUTCOMES.map((outcome) => (
                      <td key={outcome} data-label={outcomeWord(outcome)}>
                        {counts[outcome]}
                      </td>
                    ))}
                  </tr>
                )
              })}
            </tbody>
          </table>
        ) : (
          <p className="d1-quiet">None.</p>
        )}
      </div>
      {layers && (
        <div className="d1-print-block">
          <h2>Detection coverage by layer</h2>
          {layers.not_checked && <p className="d1-print-line">{layers.not_checked}</p>}
          {layerLines.map((line) => (
            <p className="d1-print-line" key={line}>
              {line}
            </p>
          ))}
          {layerCompare && <p className="d1-print-line">{layerCompare}</p>}
        </div>
      )}
      {report.kev_follow_totals && (
        <div className="d1-print-block">
          <h2>KEV follow-through</h2>
          <KevFollowTotals totals={report.kev_follow_totals} at={report.recorded_at} />
        </div>
      )}
      {showCantSee && (
        <div className="d1-print-block">
          <h2>What Vigil can&apos;t see</h2>
          {neitherRan && <p className="d1-quiet">What Vigil can see did not run.</p>}
          {seeRan && unmet.length === 0 && switchedOff.length === 0 && (
            <p className="d1-quiet">None.</p>
          )}
          {(unmet.length > 0 || switchedOff.length > 0) && (
            <ul className="d1-gaps">
              {unmet.map((check) => (
                <li key={check.id}>{say(check.reason)}</li>
              ))}
              {switchedOff.map((row) => (
                <li key={row.source_id}>
                  {say(`${row.source_id}: switched off. Brings ${row.brings}.`)}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}

// ?kind=check is the use case check (#6050): its own record shape and start.
export default function ReportScreen() {
  const [params] = useSearchParams()
  return params.get('kind') === 'check' ? <UseCaseCheckPage /> : <ReportBody />
}

function ReportBody() {
  const [params, setParams] = useSearchParams()
  const record = params.get('record')
  // ?kind=proof opens the latest Proof Report. A record link finds its own kind.
  const proofPage = params.get('kind') === 'proof'
  const [proofRecord, setProofRecord] = useState(false)
  const { can, refreshUser } = useAuth()
  const { notify } = useToast()
  const [report, setReport] = useState<Loaded | null>(null)
  const [modules, setModules] = useState<ModuleSetting[] | null>(null)
  const [savingModule, setSavingModule] = useState<string | null>(null)
  const [recurringDays, setRecurringDays] = useState<number | null>(null)
  const [daysDraft, setDaysDraft] = useState('')
  const [savingDays, setSavingDays] = useState(false)
  const [missing, setMissing] = useState(false)
  // the report read was refused: said so, never shown as "No report yet"
  const [refused, setRefused] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [runningSince, setRunningSince] = useState<string | null>(null)
  const [incompleteSince, setIncompleteSince] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // Page-local: numbers the layers on screen and in print. Never saved.
  const [hideNames, setHideNames] = useState(false)

  const load = useCallback(async () => {
    const statusRead = (proofPage ? proofReportApi.status() : day1Api.status()).then(
      (res) => res.data,
      (err: unknown) => (isStatus(err, 403) ? null : Promise.reject(err)),
    )
    const reportRead = (proofPage ? proofReportApi.get(record ?? undefined) : day1Api.get(record ?? undefined)).then(
      (res) => ({ ok: true as const, data: res.data as Loaded }),
      async (err: unknown) => {
        if (record && !proofPage && isStatus(err, 404)) {
          // Not a Day 1 record: try a Production Start Report, then a Proof Report.
          try {
            const res = await productionReportApi.get(record)
            return { ok: true as const, data: res.data as Loaded }
          } catch (prodErr) {
            if (!isStatus(prodErr, 404)) return { ok: false as const, err: prodErr }
          }
          try {
            const res = await proofReportApi.get(record)
            return { ok: true as const, data: res.data as Loaded }
          } catch (proofErr) {
            return { ok: false as const, err: proofErr }
          }
        }
        return { ok: false as const, err }
      },
    )
    const moduleRead = day1Api.modules().then(
      (res) => ({ ok: true as const, data: res.data }),
      (err: unknown) => ({ ok: false as const, err }),
    )
    const recurringRead = day1Api.recurring().then(
      (res) => res.data.days,
      () => null,
    )
    let lineError: string | null = null
    try {
      const line = await statusRead
      setRunningSince(line?.running_since ?? null)
      setIncompleteSince(line?.incomplete_since ?? null)
    } catch (err) {
      setRunningSince(null)
      setIncompleteSince(null)
      lineError = errorText(err, 'Could not load the Day 1 Report')
    }
    const moduleBody = await moduleRead
    if (moduleBody.ok) setModules(moduleBody.data)
    else if (!isStatus(moduleBody.err, 403)) {
      lineError = lineError ?? errorText(moduleBody.err, 'Could not load report modules')
    }
    const days = await recurringRead
    setRecurringDays(days)
    if (days) setDaysDraft(String(days))
    const body = await reportRead
    const onProof = proofPage || (body.ok && isProof(body.data))
    setProofRecord(onProof)
    setRefused(!body.ok && refusalOf(body.err) === 'permission')
    if (onProof && !proofPage) {
      // Opened from a notice link: the line above is the Proof Report's.
      const line = await proofReportApi.status().then((res) => res.data, () => null)
      setRunningSince(line?.running_since ?? null)
      setIncompleteSince(line?.incomplete_since ?? null)
    }
    if (body.ok) {
      setReport(body.data)
      setMissing(false)
      setError(lineError)
      return
    }
    if (isStatus(body.err, 404)) {
      setReport(null)
      setMissing(true)
      setError(lineError)
      return
    }
    if (!isStatus(body.err, 403)) setError(errorText(body.err, 'Could not load the Day 1 Report'))
    else setError(lineError)
  }, [record, proofPage])

  useEffect(() => {
    void load()
  }, [load])

  // a missing permission re-reads who this is, so the control goes; anything else keeps its words
  const failText = (err: unknown, refusedText: string, fallback: string) => {
    if (refusalOf(err) !== 'permission') return errorText(err, fallback)
    void refreshUser()
    return refusedText
  }

  const run = async () => {
    setBusy(true)
    try {
      if (proofRecord) {
        const { data } = await proofReportApi.run()
        setParams({ kind: 'proof', record: data.id })
        notify('ok', 'Proof Report is ready.')
        return
      }
      const { data } = await day1Api.run()
      setParams(data.id ? { record: data.id } : {})
      notify('ok', 'Day 1 Report is ready.')
    } catch (err) {
      if (!stepUpDetailOf(err)) {
        notify('err', failText(err, 'Your role can no longer run this report.', proofRecord ? 'Could not run the Proof Report' : 'Could not run the Day 1 Report'))
      }
      // A failed run is on the status line now.
      if (proofRecord) void load()
    } finally {
      setBusy(false)
    }
  }

  const setModule = async (id: string, enabled: boolean) => {
    setSavingModule(id)
    setModules((rows) => rows?.map((row) => (row.id === id ? { ...row, enabled } : row)) ?? rows)
    try {
      const { data } = await day1Api.setModule(id, enabled)
      setModules((rows) => rows?.map((row) => (row.id === data.id ? data : row)) ?? rows)
    } catch (err) {
      setModules((rows) => rows?.map((row) => (row.id === id ? { ...row, enabled: !enabled } : row)) ?? rows)
      if (!stepUpDetailOf(err)) notify('err', failText(err, 'Your role can no longer change report modules.', 'Could not save the report module'))
    } finally {
      setSavingModule(null)
    }
  }

  const saveDays = async (days: number) => {
    setSavingDays(true)
    try {
      const { data } = await day1Api.setRecurring(days)
      setRecurringDays(data.days)
      if (data.days) setDaysDraft(String(data.days))
    } catch (err) {
      // the typed number stays in the draft
      if (!stepUpDetailOf(err)) notify('err', failText(err, 'Your role can no longer change how often the report runs.', 'Could not save how often the report runs'))
    } finally {
      setSavingDays(false)
    }
  }
  const draftDays = Number(daysDraft)
  const draftValid = Number.isInteger(draftDays) && draftDays >= 1 && draftDays <= 365

  // each control on the route it calls; a run from this page is the kind it shows
  const canRun = can(proofRecord ? 'post /api/proof-report' : 'post /api/day1-report')
  const canSetModule = can('put /api/day1-report/modules/{module_id}')
  const canSetDays = can('put /api/day1-report/recurring')
  const canSelect = can('put /api/day1-report/selection')
  // the upload re-runs the Day 1 Report once the survey is kept
  const canUpload = can('post /api/deployment-survey') && can('post /api/day1-report')
  const day1 = report && isDay1(report) ? report : null
  const produced = report && isProduction(report) ? report : null
  const proof = report && isProof(report) ? report : null
  const proofInfo = proof ? proofFacts(proof) : null
  const proofSince = proofInfo?.startedAt ? reportStamp(proofInfo.startedAt) : null
  const checks = report && !isProof(report) ? (report.checks ?? []) : []
  const visibilityChecks = checks.filter((check) => check.module === 'visibility')
  const settings = checks.filter((check) => check.module === 'settings')
  const coverageChecks = checks.filter((check) => check.module === 'coverage')
  const estateChecks = checks.filter((check) => check.module === 'estate')
  const siteChecks = checks.filter((check) => check.module === 'site')
  const securityHubChecks = checks.filter((check) => check.module === 'security_hub')
  const kevChecks = checks.filter((check) => check.module === 'kev')
  const identityChecks = checks.filter((check) => check.module === 'identity')
  const problems = visibilityChecks.filter((check) => check.outcome !== 'pass')
  const settled = visibilityChecks.filter(
    (check) => check.outcome === 'pass' && !check.id.startsWith('visibility.source.'),
  )
  const sources = visibilityChecks.filter(
    (check) => check.outcome === 'pass' && check.id.startsWith('visibility.source.'),
  )
  const settingProblems = settings.filter((check) => check.outcome !== 'pass')
  const settingSettled = settings.filter((check) => check.outcome === 'pass')
  const withheld = (report?.withheld ?? []).filter((id) => id in MODULE_TITLE)
  const showVisibility =
    report !== null && !withheld.includes('visibility') && (report.modules ?? []).includes('visibility')
  const coverageRan = (report?.modules ?? []).includes('coverage')
  const showCoverage = coverageRan && !withheld.includes('coverage')
  const estateRan = (report?.modules ?? []).includes('estate')
  const showEstate = estateRan && !withheld.includes('estate')
  const securityHubRan = (report?.modules ?? []).includes('security_hub')
  const showSecurityHub = securityHubRan && !withheld.includes('security_hub')
  const kevRan = (report?.modules ?? []).includes('kev')
  const showKev = kevRan && !withheld.includes('kev')
  const identityRan = (report?.modules ?? []).includes('identity')
  const showIdentity = identityRan && !withheld.includes('identity')
  const siteRan = (report?.modules ?? []).includes('site')
  const showSite = siteRan && !withheld.includes('site')
  // Without platform.write the section is left out, with no "not included" card
  const showDeployment = day1 !== null && (day1.modules ?? []).includes('deployment') && !withheld.includes('deployment')
  const deploymentChecks = checks.filter((check) => check.module === 'deployment')
  const coverageGrouped = COVERAGE_GROUPS.map((group) => ({
    ...group,
    checks: ofGroup(coverageChecks, group.id),
  }))
  const coverageRest = coverageChecks.filter(
    (check) => !coverageGrouped.some((group) => group.checks.includes(check)),
  )
  const layers = day1 && showCoverage ? layersBody(day1.evidence) : null
  const comparedAt = day1?.compared_at ?? null
  const settingsComparedAt = produced?.compared_at ?? comparedAt
  const span = produced ? productionWindow(produced) : null
  const runningChecks = produced
    ? produced.checks.filter((check) => check.module === 'production.running')
    : []
  const quietChecks = produced
    ? produced.checks.filter((check) => check.module === 'production.quiet')
    : []
  const quietBody = quietEvidence(produced?.evidence?.['production.quiet'])
  const alertsBody = alertsEvidence(produced?.evidence?.['production.alerts'])
  const changesBody = changesEvidence(produced?.evidence?.['production.changes'])
  const tuningBody = tuningEvidence(produced?.evidence?.['production.tuning'])

  return (
    <div className="d1-page">
      <div className="d1-screen">
        {day1?.selection && (
          <p className="d1-selection">
            {selectionText(day1.selection)}
            {canSelect && (
              <>
                {' '}
                <Link to="/settings?section=jurisdictions">System tab</Link>
              </>
            )}
          </p>
        )}
        {report?.preface && <p className="d1-preface">{report.preface}</p>}
        {proof && proofInfo && (
          <p className="d1-preface">
            {proofSince
              ? `Proof Report. Describes this install from Production Start, ${proofSince}, to ${reportStamp(proof.recorded_at)}.`
              : 'Proof Report. Not in production yet. No Production Start is declared, so the sections that need one say so.'}
          </p>
        )}
        {produced && span && (
          <p className="d1-preface">
            Describes this install&apos;s first {windowLength(span.start, span.end, true)} in production, as of{' '}
            {reportStamp(produced.recorded_at)}.
          </p>
        )}
        {report && (
          <p className="d1-meta">
            {reportStamp(report.recorded_at)} · Vigil {report.vigil_version} ·{' '}
            {triggerWord(report.trigger, report.actor_name ?? null)}
            {proofInfo?.edition ? `, ${proofInfo.edition} days after Production Start` : ''}
          </p>
        )}
        {proofInfo?.skipped.map((row) => (
          <p className="d1-meta" key={row.edition}>
            Skipped the {row.edition} day edition. {row.reason}
          </p>
        ))}
        {proofInfo?.frozenRuns.map((run) => (
          <p className="d1-meta" key={run.start}>
            Parallel Run {reportStamp(run.start)} to {reportStamp(run.end)}, frozen
            {run.reason === 'without_tickets' ? " without the analysts' tickets" : ''}.
          </p>
        ))}
        {proofInfo?.notFinal.map((run) => (
          <p className="d1-meta" key={run.start}>
            Parallel Run {reportStamp(run.start)} to {reportStamp(run.end)}: {run.label}.
          </p>
        ))}
        {comparedAt && <p className="d1-meta">Compared with {reportStamp(comparedAt)}</p>}
        {day1 && (day1.not_run ?? []).length > 0 && (
          <p className="d1-meta">
            Not run this time: {(day1.not_run ?? []).map((id) => MODULE_TITLE[id] ?? id).join(', ')}.
          </p>
        )}
        {(report?.unknown_modules ?? []).map((m) => (
          <p className="d1-meta" key={`unknown-${m.module}`}>
            {m.module}: Vigil {m.vigil_version} stored this module. This release doesn&apos;t have that module and can&apos;t show it.
          </p>
        ))}
        {(day1?.not_compared ?? []).map((m) => (
          <p className="d1-meta" key={`not-compared-${m.module}`}>
            Not compared: {m.module}. The compared record, from Vigil {m.vigil_version}, has it, and this release doesn&apos;t have that module.
          </p>
        ))}
        {day1?.hidden_worse && (
          <p className="d1-withheld" role="status">
            A section you can&apos;t read got worse since the last run.
          </p>
        )}
        {(runningSince || incompleteSince) && (
          <p className="d1-quiet" role="status">
            {runningSince && <>Running since {reportStamp(runningSince)}. </>}
            {incompleteSince && <>Didn't complete.</>}
          </p>
        )}
        {error && <p role="alert">{error}</p>}
        {refused && !report && (
          <p className="d1-quiet">
            {proofPage ? 'Proof Report' : record ? 'This report' : 'Day 1 Report'} not shown: your role can’t read reports.
          </p>
        )}
        {missing && !report && (
          <p className="d1-quiet">{proofPage ? 'No Proof Report yet.' : 'No Day 1 Report yet.'}</p>
        )}
        {(canRun || report) && (
          <div className="d1-actions">
            {canRun && (
              <button type="button" className="btn primary" onClick={() => void run()} disabled={busy}>
                {busy ? 'Running…' : proofRecord && incompleteSince ? 'Re-run' : 'Run report'}
              </button>
            )}
            {proofRecord ? (
              <Link className="btn no-underline" to="/report">
                Day 1 Report
              </Link>
            ) : (
              <Link className="btn no-underline" to="/report?kind=proof">
                Proof Report
              </Link>
            )}
            <Link className="btn no-underline" to="/report?kind=check">
              Use case check
            </Link>
            {report && (
              <button type="button" className="btn" onClick={() => window.print()}>
                Print summary
              </button>
            )}
            {layers && (
              <label className="d1-hide-names">
                <Toggle checked={hideNames} onChange={setHideNames} label="Hide source names" />
                Hide source names
              </label>
            )}
          </div>
        )}
        {modules && modules.length > 0 && (
          <section className="d1-card" aria-label="Report modules">
            <h2>Report modules</h2>
            <p className="d1-quiet">A switched-off module is left out of the next run.</p>
            {modules.map((row) =>
              canSetModule ? (
                <ToggleRow
                  key={row.id}
                  label={MODULE_TITLE[row.id] ?? row.id}
                  hint={row.enabled ? 'On for the next run' : 'Switched off'}
                  checked={row.enabled}
                  disabled={savingModule !== null}
                  onChange={(enabled) => void setModule(row.id, enabled)}
                />
              ) : (
                <PlainRow key={row.id} label={MODULE_TITLE[row.id] ?? row.id} value={row.enabled ? 'On' : 'Off'} />
              ),
            )}
            {recurringDays !== null && (
              <>
                {canSetDays ? (
                  <ToggleRow
                    label="Run again on its own"
                    hint={recurringHint(recurringDays)}
                    checked={recurringDays > 0}
                    disabled={savingDays}
                    onChange={(on) => void saveDays(on ? (draftValid ? draftDays : 7) : 0)}
                  />
                ) : (
                  <PlainRow label="Run again on its own" hint={recurringHint(recurringDays)} value={recurringDays > 0 ? 'On' : 'Off'} />
                )}
                {recurringDays > 0 && canSetDays && (
                  <form
                    className="d1-every"
                    onSubmit={(event) => {
                      event.preventDefault()
                      if (draftValid) void saveDays(draftDays)
                    }}
                  >
                    <label htmlFor="d1-every-days">Every</label>
                    <NumberInput
                      id="d1-every-days"
                      min={1}
                      max={365}
                      step={1}
                      value={daysDraft}
                      onChange={(event) => setDaysDraft(event.target.value)}
                    />
                    <span>days</span>
                    <button
                      type="submit"
                      className="btn"
                      disabled={savingDays || !draftValid || draftDays === recurringDays}
                    >
                      Save
                    </button>
                  </form>
                )}
              </>
            )}
            {(!canSetModule || (recurringDays !== null && !canSetDays)) && (
              <p className="d1-facts">Changing these needs access to change platform settings.</p>
            )}
          </section>
        )}
      </div>
      {report && <Summary report={report} hideNames={hideNames} />}
      <div className="d1-screen">
        {produced && withheld.includes('production.running') && <Withheld id="production.running" />}
        {produced && !withheld.includes('production.running') && (produced.modules ?? []).includes('production.running') && (
          <section className="d1-card" aria-label="What is running">
            <div className="d1-card-head">
              <h2>{MODULE_TITLE['production.running']}</h2>
              <InfoTip label="How what is running is judged" align="start" {...RUNNING_TIP} />
            </div>
            {runningChecks.length > 0 ? (
              <div className="d1-rows">
                {runningChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={null} />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
          </section>
        )}
        {produced && withheld.includes('production.tuning') && <Withheld id="production.tuning" />}
        {produced && !withheld.includes('production.tuning') && (produced.modules ?? []).includes('production.tuning') && (
          <TuningSection
            evidence={tuningBody}
            reportId={produced.id}
            runId={produced.run_id}
            tip={TUNING_TIP}
          />
        )}
        {produced && withheld.includes('production.quiet') && <Withheld id="production.quiet" />}
        {produced && !withheld.includes('production.quiet') && (produced.modules ?? []).includes('production.quiet') && (
          <QuietSection checks={quietChecks} evidence={quietBody} tip={QUIET_TIP} />
        )}
        {produced && withheld.includes('production.alerts') && <Withheld id="production.alerts" />}
        {produced && !withheld.includes('production.alerts') && (produced.modules ?? []).includes('production.alerts') && alertsBody && (
          <AlertsSection evidence={alertsBody} tip={ALERTS_TIP} />
        )}
        {produced && <ProductionFigures report={produced} />}
        {produced && withheld.includes('production.spend') && <Withheld id="production.spend" />}
        {produced && !withheld.includes('production.spend') && (produced.modules ?? []).includes('production.spend') && (
          <SpendSection evidence={produced.evidence?.['production.spend']} />
        )}
        {proof && withheld.includes('history.capped_recheck') && <Withheld id="history.capped_recheck" />}
        {proof && <CappedRecheckSection report={proof} />}
        {proof && withheld.includes('proof.tuning_progress') && <Withheld id="proof.tuning_progress" />}
        {proof && !withheld.includes('proof.tuning_progress') && (proof.modules ?? []).includes('proof.tuning_progress') && (
          <TuningProgressSection evidence={proof.evidence?.['proof.tuning_progress']} />
        )}
        {proof && withheld.includes('production.time') && <Withheld id="production.time" />}
        {proof && !withheld.includes('production.time') && (proof.modules ?? []).includes('production.time') && (
          <TimeSection
            evidence={proof.evidence?.['production.time']}
            title={proofSince ? `Time to first verdict and time to close since ${proofSince}` : undefined}
          />
        )}
        {proof && withheld.includes('production.spend') && <Withheld id="production.spend" />}
        {proof && !withheld.includes('production.spend') && (proof.modules ?? []).includes('production.spend') && (
          <SpendSection
            evidence={proof.evidence?.['production.spend']}
            title={proofSince ? `Spend since ${proofSince}` : undefined}
          />
        )}
        {proof && withheld.includes('proof.delivery') && <Withheld id="proof.delivery" />}
        {proof && !withheld.includes('proof.delivery') && (proof.modules ?? []).includes('proof.delivery') && (
          <DeliverySection evidence={proof.evidence?.['proof.delivery']} />
        )}
        {proof && withheld.includes('proof.track_record') && <Withheld id="proof.track_record" />}
        {proof && !withheld.includes('proof.track_record') && (proof.modules ?? []).includes('proof.track_record') && (
          <TrackRecordSection evidence={proof.evidence?.['proof.track_record']} />
        )}
        {proof && withheld.includes('proof.pairing') && <Withheld id="proof.pairing" />}
        {proof && !withheld.includes('proof.pairing') && (proof.modules ?? []).includes('proof.pairing') && (
          <PairingSection evidence={proof.evidence?.['proof.pairing']} />
        )}
        {proof && withheld.includes('proof.value') && <Withheld id="proof.value" />}
        {proof && !withheld.includes('proof.value') && (proof.modules ?? []).includes('proof.value') && (
          <ValueSection evidence={proof.evidence?.['proof.value']} />
        )}
        {produced && withheld.includes('production.time') && <Withheld id="production.time" />}
        {produced && !withheld.includes('production.time') && (produced.modules ?? []).includes('production.time') && (
          <TimeSection evidence={produced.evidence?.['production.time']} />
        )}
        {day1 && withheld.includes('visibility') && <Withheld id="visibility" />}
        {day1 && showVisibility && (
          <section className="d1-card" aria-label="What Vigil can see">
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.visibility}</h2>
              <InfoTip label="How what Vigil can see is judged" align="start" {...TIP} />
            </div>
            {problems.length > 0 && (
              <div className="d1-rows">
                {problems.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            )}
            {settled.length > 0 && (
              <div className="d1-rows">
                {settled.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            )}
            {sources.length > 0 && (
              <>
                <p className="d1-sub">Sources</p>
                <div className="d1-rows">
                  {sources.map((check) => (
                    <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                  ))}
                </div>
              </>
            )}
            {(day1.switched_off ?? []).length > 0 && (
              <>
                <p className="d1-sub">Switched off</p>
                <div className="d1-rows">
                  {day1.switched_off.map((row) => (
                    <div className="d1-row" key={row.source_id}>
                      <p>
                        {row.source_id}: switched off. Brings {row.brings}.
                      </p>
                    </div>
                  ))}
                </div>
              </>
            )}
            {problems.length === 0 && settled.length === 0 && sources.length === 0 && (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
          </section>
        )}
        {settings.length > 0 && (
          <section className="d1-card" aria-label="Vigil's own settings">
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.settings}</h2>
              <InfoTip label="How Vigil's own settings are judged" align="start" {...SETTINGS_TIP} />
            </div>
            {produced && !produced.compared_at && (
              <p className="d1-quiet">not checked: no Day 1 Report to compare with</p>
            )}
            {settingProblems.length > 0 && (
              <div className="d1-rows">
                {settingProblems.map((check) => (
                  <SettingsRow
                    key={check.id}
                    check={check}
                    comparedAt={settingsComparedAt}
                    since={produced !== null}
                  />
                ))}
              </div>
            )}
            {settingSettled.length > 0 && (
              <div className="d1-rows">
                {settingSettled.map((check) => (
                  <SettingsRow
                    key={check.id}
                    check={check}
                    comparedAt={settingsComparedAt}
                    since={produced !== null}
                  />
                ))}
              </div>
            )}
          </section>
        )}
        {day1 && showDeployment && (
          <DeploymentSection
            checks={deploymentChecks}
            header={recordOf(day1.evidence?.deployment)?.survey}
            canUpload={canUpload}
            onUploaded={run}
            onRefused={() => void refreshUser()}
            notify={notify}
          />
        )}
        {produced && (produced.modules ?? []).includes('production.changes') && (
          <ChangesSection evidence={changesBody} tip={CHANGES_TIP} />
        )}
        {coverageRan && withheld.includes('coverage') && <Withheld id="coverage" />}
        {showCoverage && (
          <section className="d1-card" aria-label="Detection coverage">
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.coverage}</h2>
              <InfoTip label="How detection coverage is judged" align="start" {...COVERAGE_TIP} />
            </div>
            {layers && (
              <CoverageLayers
                body={layers}
                comparison={day1?.coverage_comparison}
                comparedAt={comparedAt}
                preface={day1?.preface}
                hideNames={hideNames}
              />
            )}
            {coverageGrouped.map((group) =>
              group.checks.length === 0 ? null : (
                <Fragment key={group.id}>
                  <p className="d1-sub">{group.title}</p>
                  <div className="d1-rows">
                    {group.checks.map((check) => (
                      <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                    ))}
                  </div>
                </Fragment>
              ),
            )}
            {coverageRest.length > 0 && (
              <div className="d1-rows">
                {coverageRest.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            )}
            {coverageChecks.length === 0 && !layers && <p className="d1-quiet">Nothing to report in this section.</p>}
          </section>
        )}
        {day1 && withheld.includes('history.before') && <Withheld id="history.before" />}
        {day1 && withheld.includes('history.recheck') && <Withheld id="history.recheck" />}
        {day1 && withheld.includes('history.capped_recheck') && <Withheld id="history.capped_recheck" />}
        {day1 && withheld.includes('history.tuning') && <Withheld id="history.tuning" />}
        {day1 && <HistorySections report={day1} />}
        {estateRan && withheld.includes('estate') && <Withheld id="estate" />}
        {showEstate && (
          <section className="d1-card" aria-label="What CrowdStrike, Defender and Wazuh still list">
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.estate}</h2>
              <InfoTip
                label="How hosts CrowdStrike, Defender and Wazuh still list are judged"
                align="start"
                {...ESTATE_TIP}
              />
            </div>
            {estateChecks.length > 0 ? (
              <div className="d1-rows">
                {estateChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
          </section>
        )}
        {securityHubRan && withheld.includes('security_hub') && <Withheld id="security_hub" />}
        {showSecurityHub && (
          <section className="d1-card" aria-label={MODULE_TITLE.security_hub}>
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.security_hub}</h2>
              <InfoTip label="How the reach of AWS Security Hub is judged" align="start" {...SECURITY_HUB_TIP} />
            </div>
            {securityHubChecks.length > 0 ? (
              <div className="d1-rows">
                {securityHubChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
          </section>
        )}
        {kevRan && withheld.includes('kev') && <Withheld id="kev" />}
        {showKev && (
          <section className="d1-card" aria-label={MODULE_TITLE.kev}>
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.kev}</h2>
              <InfoTip label="How known-exploited vulnerabilities are judged" align="start" {...KEV_TIP} />
            </div>
            {kevChecks.length > 0 ? (
              <div className="d1-rows">
                {kevChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
            {day1 && <KevHuntPanel />}
            {day1 && <KevListSection list={day1.kev_list} />}
          </section>
        )}
        {identityRan && withheld.includes('identity') && <Withheld id="identity" />}
        {showIdentity && (
          <section className="d1-card" aria-label={MODULE_TITLE.identity}>
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.identity}</h2>
              <InfoTip label="How admins without MFA, stale accounts and application identities are judged" align="start" {...IDENTITY_TIP} />
            </div>
            {identityChecks.length > 0 ? (
              <div className="d1-rows">
                {identityChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} cited />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
            {day1 && <IdentityFindingsPanel />}
          </section>
        )}
        {siteRan && withheld.includes('site') && <Withheld id="site" />}
        {showSite && (
          <section className="d1-card" aria-label={MODULE_TITLE.site}>
            <div className="d1-card-head">
              <h2>{MODULE_TITLE.site}</h2>
              <InfoTip label="How the declared site is judged" align="start" {...SITE_TIP} />
            </div>
            {siteChecks.length > 0 ? (
              <div className="d1-rows">
                {siteChecks.map((check) => (
                  <CheckRow key={check.id} check={check} comparedAt={comparedAt} cited />
                ))}
              </div>
            ) : (
              <p className="d1-quiet">Nothing to report in this section.</p>
            )}
            {day1 && <SiteItems evidence={day1.evidence?.site} />}
          </section>
        )}
        {day1?.forecast && (day1.modules ?? []).includes('history.forecast') && (
          <ForecastSection forecast={day1.forecast} />
        )}
      </div>
    </div>
  )
}
