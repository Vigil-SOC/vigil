import type { ImportCheck } from '../../services/api'
import { relativeTime } from '../settings/integrationHealth'

export type Stage = 'shadow' | 'live' | 'off'

/** A rule row's rollout fields, as the rule listing sends them (absent on SIEM rules). */
export interface StageFields {
  stage?: Stage | null
  /** When its current stage began (ISO). */
  stage_since?: string | null
  /** Whole days since a shadow stage began. */
  days_in_shadow?: number | null
  /** The stage before the current one, and who made the last move ('system' is Vigil). */
  stage_from?: Stage | null
  stage_actor?: string
  /** Why the last move happened, as its stage row says it. */
  stage_reason?: string
  /** A person's Revert holds it in shadow until a person releases it. */
  held?: boolean
  held_by?: string | null
  /** A live Wazuh copy the manager hasn't loaded yet, so it runs nowhere: where its
   * deploy got (its PR, its file already on the default branch, or the error). */
  waiting?: {
    pr_url?: string
    in_repo?: string
    error?: string
    /** Its PR as the sweep last read it from GitHub (at most hourly); absent before a read. */
    pr_state?: 'open' | 'closed' | 'merged'
  } | null
  /** A shadow copy never shown to fire, and why it stays there (#4212): a quiet week alone
   * never promotes it. */
  unproven?: string | null
  /** Its shadow count came from Vigil's Wazuh sandbox replaying a sample of the archive (#4099). */
  sampled?: SampledCount | null
  /** Named Splunk instance for an overlay Splunk copy; absent/null for base copies. */
  instance?: string | null
  /** A runtime copy (Falco, Tetragon, SecLang) in shadow or live: its sensor's or edge's findings counted since its stage began. */
  sensor?: SensorCounts | null
}

export interface SensorCounts {
  /** Findings that resolve to its version since its stage began, as the last rollout sweep counted them. */
  findings: number
  /** The most on any one day: over the hit limit, a shadow copy waits and a live one goes back to shadow. */
  busiest: number
  /** A person accepted this version unproven by emulation, on its proposal. */
  accepted: { by: string | null; reason: string | null; at: string } | null
}

export interface WaitingNote {
  /** Stands in for the checks count on the rule's line: they are from its shadow runs. */
  text: string
  title: string
  /** The deploy PR, and how the line names it. */
  href?: string
  link?: string
  /** The link leads the line ("PR #57 closed without merging"), not in brackets after it. */
  linkFirst?: boolean
  /** After the bracketed link: "(PR #57 merged)". */
  linkSuffix?: string
  /** Amber: it needs a person, as a PR closed unmerged does. */
  amber?: boolean
  /** Its PR was closed unmerged: a person may deploy it again (#4123). */
  again?: boolean
  /** The History panel's line. */
  panel: string
}

/** What a live Wazuh copy waits for before it runs anywhere; null once the manager runs it.
 * ``canWrite`` false (a viewer): no step they can't take is offered. */
export function waitingNote(r: StageFields, canWrite = true): WaitingNote | null {
  const w = r.stage === 'live' ? r.waiting : null
  if (!w) return null
  const until = 'Live, but not running yet: it runs nowhere until'
  if (w.pr_url) {
    const num = /\/pull\/(\d+)/.exec(w.pr_url)?.[1]
    const link = num ? `PR #${num}` : 'its PR'
    if (w.pr_state === 'closed') {
      const named = num ? link : 'Its PR'
      return {
        text: 'closed without merging',
        title: canWrite
          ? `It runs nowhere: the Wazuh manager won't load it. Deploy it again (a new PR), reopen ${link} on GitHub, or Revert it to shadow.`
          : `It runs nowhere: the Wazuh manager won't load it.`,
        href: w.pr_url,
        link: named,
        linkFirst: true,
        amber: true,
        again: true,
        panel: `Live, but not running: ${link} was closed without merging, so the Wazuh manager won't load it.${canWrite ? ' Deploy again opens a new PR for this version; or reopen the PR on GitHub, or Revert to shadow.' : ''}`,
      }
    }
    if (w.pr_state === 'merged') {
      const why = `${until} the Wazuh manager loads its file: ${link} is merged, and the manager loads it when it restarts.`
      return { text: 'Waiting for Wazuh to load it', title: why, href: w.pr_url, link, linkSuffix: ' merged', panel: why }
    }
    return {
      text: 'Waiting for the PR merge',
      title: `${until} ${link} is merged and the Wazuh manager loads its file.`,
      href: w.pr_url,
      link,
      panel: `${until} ${link} is merged and the Wazuh manager loads its file.${canWrite ? ' Revert to shadow closes the PR.' : ''}`,
    }
  }
  if (w.in_repo) {
    const why = `${until} the Wazuh manager loads its file, already in ${w.in_repo}.`
    return { text: 'Waiting for Wazuh to load it', title: why, panel: why }
  }
  if (w.error) {
    return {
      text: 'Not running yet: its deploy PR failed',
      title: w.error,
      panel: `${until} a deploy PR is merged; opening it failed: ${w.error}. Vigil tries again on its next sweep.`,
    }
  }
  const why = `${until} a deploy PR is merged; Vigil has opened none for this version.`
  return { text: 'Not running yet: no deploy PR', title: why, panel: why }
}

export interface SampledCount {
  /** What counted it: Vigil's Wazuh sandbox, and its logtest release. */
  engine: string
  /** Events replayed and counted, of the archived events with a raw line in the window. */
  events: number
  of: number
  /** Left out: the sandbox decoded them with another decoder than the customer's manager. */
  decoded_differently: number
  /** Left out: logtest refused them. */
  refused: number
  /** The copy's hits in the sample, and scaled to every event in the window (what the hit limit uses). */
  hits?: number
  estimated?: number
}

/** How a sandbox count was made, as the rule's Rollout panel says it. */
export function sampledText(s: SampledCount): string {
  const left = s.decoded_differently + s.refused
  return (
    `Counted by ${s.engine} on a sample: ${s.events.toLocaleString()} of ` +
    `${s.of.toLocaleString()} archived events replayed in its last run` +
    (left ? `, ${left.toLocaleString()} left out (${s.decoded_differently.toLocaleString()} decoded differently than on the customer's manager)` : '') +
    (s.hits == null
      ? '.'
      : `. ${s.hits.toLocaleString()} ${s.hits === 1 ? 'hit' : 'hits'} in the sample, about ${(s.estimated ?? 0).toLocaleString()} across every event: the daily hit limit uses that estimate.`)
  )
}

export interface StageLine {
  text: string
  title: string
  /** Vigil moved it back to shadow in the last 7 days. */
  amber: boolean
  live: boolean
  held: boolean
}

/** The reason Vigil writes when a live rule's new version goes back to shadow for its
 * week: not a Revert of the rule. */
export const NEW_VERSION = 'new version'

/** A runtime copy's ``unproven`` starts so (rollout.NOT_PROVEN), then says why. */
const NOT_PROVEN = 'not proven: '
export const RUNTIME_LANGS = new Set(['falco', 'tetragon', 'seclang'])

/** How long Vigil's own move back to shadow stays amber on the rule's line. */
const RECENT_MS = 7 * 24 * 60 * 60 * 1000
export const STAGE_NAME: Record<Stage, string> = { shadow: 'Shadow', live: 'Live', off: 'Off' }

/** The import check's states in a word; pending, flagged and failed hold a rule from coverage. */
export const IMPORT_STATE: Record<ImportCheck['result'], string> = {
  pending: 'Pending',
  flagged: 'Flagged',
  failed: 'Check failed',
  passed: 'Passed',
  approved: 'Approved',
  unchecked: 'Unchecked',
}
export const IMPORT_HELD = new Set<string>(['pending', 'flagged', 'failed'])
export const who = (actor: string) => (actor === 'system' ? 'Vigil' : actor)
export const dayMonth = (iso: string) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
const days = (d: number) => `${d.toLocaleString()} ${d === 1 ? 'day' : 'days'}`
const findings = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'finding' : 'findings'}`

/** A Vigil rule's stage, as the grey line under its name says it; null for a rule with no stage. */
export function stageLine(r: StageFields): StageLine | null {
  if (!r.stage) return null
  const since = r.stage_since ?? null
  const title = r.stage_actor ? `Last move by ${who(r.stage_actor)}${r.stage_from ? `: ${STAGE_NAME[r.stage_from]} → ${STAGE_NAME[r.stage]}` : ''}` : ''
  const base = { title, amber: false, live: r.stage === 'live', held: !!r.held }
  if (r.stage === 'shadow') {
    const backByVigil = r.stage_from === 'live' && r.stage_actor === 'system' && !r.held
    const recent = !!since && Date.now() - new Date(since).getTime() < RECENT_MS
    if (backByVigil && recent && r.stage_reason === NEW_VERSION) {
      return { ...base, text: 'New version · back in shadow for its week' }
    }
    if (backByVigil && recent) {
      return { ...base, amber: true, text: `Vigil moved it back to shadow ${relativeTime(since)}${r.stage_reason ? `: ${r.stage_reason}` : ''}` }
    }
    if (r.held) return { ...base, text: `In shadow, held by ${r.held_by ? who(r.held_by) : 'a person'}${since ? ` since ${dayMonth(since)}` : ''}` }
    const d = r.days_in_shadow
    const text = d == null ? 'In shadow' : d === 0 ? 'In shadow · since today' : `In shadow · ${days(d)}`
    if (r.sensor) {
      const counted = `${text} · ${findings(r.sensor.findings)}`
      // Amber: it needs emulation to catch it, or a person to accept it, before it can go live.
      if (r.unproven) return { ...base, amber: true, title: sensorNote(r) ?? '', text: `${counted} · not proven` }
      return { ...base, title: sensorNote(r) ?? '', text: r.sensor.accepted ? `${counted} · accepted unproven` : counted }
    }
    // Amber: it needs someone to prove it before it can go live.
    if (r.unproven) return { ...base, amber: true, title: unprovenNote(r) ?? '', text: `${text} · not shown to fire` }
    return { ...base, text }
  }
  if (r.stage === 'live') {
    const text = since ? `Live since ${dayMonth(since)}` : 'Live'
    return r.sensor ? { ...base, title: sensorNote(r) ?? '', text: `${text} · ${findings(r.sensor.findings)}` } : { ...base, text }
  }
  return { ...base, text: since ? `Off since ${dayMonth(since)}` : 'Switched off' }
}

/** Why a shadow copy is not promoted, as the History panel says it; null once it is shown to fire. */
export function unprovenNote(r: StageFields): string | null {
  if (r.stage !== 'shadow' || !r.unproven) return null
  if (r.sensor) return sensorNote(r)
  return `It stays ${r.unproven}: a quiet week alone does not show it can match the attack it was written for. ` +
    (/saved/.test(r.unproven)
      ? 'Save it again with the attack events named by their SIEM ids; Vigil runs it on them, and once it returns one it moves live after 7 quiet days.'
      : 'Once one of its shadow runs hits, Vigil moves it live after 7 quiet days.')
}

/** Where a runtime copy stands on its sensor's or edge's findings, as the Rollout panel and its
 * proposal say it; null for any other rule. */
export function sensorNote(r: StageFields): string | null {
  const c = r.sensor
  if (!c || (r.stage !== 'shadow' && r.stage !== 'live')) return null
  // The sweep keeps its last 14 days of counts (rollout.KEEP_DAYS).
  const old = !!r.stage_since && Date.now() - new Date(r.stage_since).getTime() > 14 * 24 * 60 * 60 * 1000
  const counted = `${findings(c.findings)} ${old ? 'in the last 14 days' : r.stage === 'live' ? 'since it went live' : 'since it entered shadow'}${c.findings ? `, at most ${c.busiest.toLocaleString()} in a day` : ''}`
  if (r.stage === 'live') {
    return `Live: its sensor's or edge's findings reach triage and cases (${counted}). A day over the hit limit, or half its findings judged not real, moves it back to shadow.`
  }
  const proof = r.unproven?.startsWith(NOT_PROVEN)
    ? `Not proven: ${r.unproven.slice(NOT_PROVEN.length)}. It moves live once emulation catches it, or once a person accepts it unproven on its proposal.`
    : c.accepted
      ? `Accepted unproven by ${c.accepted.by ? who(c.accepted.by) : 'a person'}${c.accepted.reason ? `: ${c.accepted.reason}` : ''}. It is still not proven by emulation.`
      : 'Proven: emulation caught it.'
  return `In shadow its sensor or edge runs it in observe mode; Vigil counts the findings that name it and keeps them out of triage and cases (${counted}). ${proof} ` +
    'It goes live after its shadow days with no day over the hit limit and a lint pass.'
}
