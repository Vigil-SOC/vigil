import { DO_NOT_SHARE_NOTE } from '../../shared/doNotShare'
import { reportStamp } from './stamp'

/** The site module's stored body: sources read and each declared item's state. No host is kept. */
type Source = {
  source: string
  state: 'read' | 'not_checked'
  reason?: string
  listed?: number
  undeclared?: number
  checked_at?: string
  // A bound system of record (#5426): its records matched against the sensors read.
  kind?: 'system_of_record'
  unmatched?: number
  matched_against?: string[]
  match_not_checked?: string
  nothing_to_match?: number
}
type Item = {
  kind: 'zone' | 'crown_jewel' | 'owner' | 'blind_spot' | 'administrator' | 'dependency'
  name?: string | null
  // An administrator or dependency entry (#6524): its declared selector; name is its crown jewel's.
  selector?: string
  file?: string
  line?: number
  state: 'matched' | 'declared_not_observed' | 'not_evaluated'
  reason?: string
  source?: string
  heard_at?: string
  seen?: boolean
  place?: string
  owners?: string[]
}
/** Site traffic (#6517): links between declared ends, from the kept daily totals. No address. */
type LinkSource = {
  source: string
  days: number
  connections?: number
  from_machines?: number
  to_machines?: number
  change?: string
  first_day?: string
  first_kept?: string
  first_seen?: string
  last_seen?: string
  other_ports?: number
}
type Link = {
  from: string
  to?: string
  to_many?: string[]
  service?: string
  services?: string[]
  state: 'declared' | 'expected' | 'undeclared' | 'not_expected'
  admin?: boolean
  fails?: boolean
  why?: string
  change?: string
  direction_known?: boolean
  may_overlap?: boolean
  blind_spots?: string[]
  sources: (LinkSource | string)[]
}
type Expected = {
  from: string
  to: string
  service: string | number
  file: string
  line: number
  state: 'seen' | 'not_seen' | 'not_read' | 'cannot_check'
  why?: string
  blind_spots?: string[]
  sources?: { source: string; days: number; of?: number }[]
}
type Traffic = {
  not_checked?: string
  window?: { first: string; last: string; days: number; capped_from?: number }
  sources?: { source: string; read: number; of: number; first_pass_only: number; not_read: Record<string, number> }[]
  links?: Link[]
  blocked?: Link[]
  expected?: Expected[]
  // Declared expected: false (#7206): seen is the notable state.
  not_expected?: Expected[]
  left_out?: number
  blocked_left_out?: number
  nothing_to_compare?: boolean
  no_expected?: boolean
}
/** A declared do-not-share entry (#6958): never observed, only listed. */
type DoNotShare = { selectors: string[]; why: string; file?: string; line?: number }
type Body = {
  not_checked?: string
  checked_at?: string
  sources?: Source[]
  items?: Item[]
  traffic?: Traffic
  do_not_share?: DoNotShare[]
}

const KIND_WORD: Record<Item['kind'], string> = {
  zone: 'Zone',
  crown_jewel: 'Crown jewel',
  owner: 'Owner',
  blind_spot: 'Blind spot',
  administrator: 'Administrator of',
  dependency: 'Dependency of',
}

const ENTRY = new Set<Item['kind']>(['administrator', 'dependency'])

const STATE_WORD: Record<Item['state'], string> = {
  matched: 'Matched',
  declared_not_observed: 'Declared but not observed',
  not_evaluated: 'Not evaluated',
}

/** Each source's word for a host and its caveat, as its estate checks put them. */
const SOURCE_WORDS: Record<string, { noun: string; note?: string }> = {
  Wazuh: { noun: 'agents', note: 'The manager is not counted.' },
  CrowdStrike: { noun: 'endpoints' },
  Defender: {
    noun: 'endpoints',
    note: "Defender's last seen is its last full report, and can be a day behind the console.",
  },
}

/** "Wazuh, CrowdStrike or Defender": the sensors a record was matched against. */
function either(names: string[]): string {
  return names.length < 2 ? (names[0] ?? '') : `${names.slice(0, -1).join(', ')} or ${names[names.length - 1]}`
}

function sourceLine(source: Source): string {
  // A record stored before a source was read carries another state: never shown as read.
  if (source.state !== 'read') return `${source.source}: ${(source.reason ?? 'not read').replace(/\.$/, '')}.`
  if (source.kind === 'system_of_record') {
    const parts = [`records listed ${source.listed ?? 0}`]
    if (typeof source.undeclared === 'number') parts.push(`in no zone ${source.undeclared}`)
    if (typeof source.unmatched === 'number')
      parts.push(`not matched to a host ${either(source.matched_against ?? [])} lists ${source.unmatched}`)
    else if (source.match_not_checked)
      parts.push(`match against sensors' hosts ${source.match_not_checked.replace(/\.$/, '')}`)
    parts.push(`nothing to match on ${source.nothing_to_match ?? 0}`)
    const at = source.checked_at ? ` Read ${reportStamp(source.checked_at)}.` : ''
    return `${source.source}: read; ${parts.join(', ')}.${at}`
  }
  const words = SOURCE_WORDS[source.source] ?? { noun: 'hosts' }
  const parts = [`${words.noun} listed ${source.listed ?? 0}`]
  if (typeof source.undeclared === 'number') parts.push(`in no zone ${source.undeclared}`)
  return `${source.source}: read; ${parts.join(', ')}.${words.note ? ` ${words.note}` : ''}`
}

function itemFacts(item: Item): string {
  const parts = item.selector ? [item.selector] : []
  parts.push(STATE_WORD[item.state] ?? item.state)
  if (item.reason) parts.push(item.reason.replace(/^not checked: /, ''))
  if (item.source) parts.push(item.source)
  if (item.heard_at) parts.push(`Last heard ${reportStamp(item.heard_at)}`)
  if (item.kind === 'crown_jewel' && item.state !== 'not_evaluated') {
    parts.push(item.seen ? 'Heard within 7 days' : 'Not heard within 7 days')
    if (item.place === 'inside') parts.push('In its zone')
    else if (item.place === 'outside') parts.push('Outside its zone')
    else if (item.place && item.seen) parts.push(`Place ${item.place}`)
  }
  if (ENTRY.has(item.kind) && item.state !== 'not_evaluated')
    parts.push(item.seen ? 'Heard within 7 days' : 'Not heard within 7 days')
  if (item.owners) parts.push(item.owners.length > 0 ? `Owner ${item.owners.join(', ')}` : 'No active owner')
  if (item.file) parts.push(`${item.file}:${item.line ?? ''}`)
  return parts.join(' · ')
}

export const NOT_READ_WORD: Record<string, string> = {
  cut_off: 'cut off at the row limit',
  source_failed: 'the source failed',
  no_records: 'no network records',
  no_network_index: 'no network index named',
  no_read_yet: 'no read kept',
}

const LINK_STATE: Record<Link['state'], string> = {
  not_expected: 'Not expected: declared as a link that should not be there',
  undeclared: 'Not declared',
  expected: 'Expected',
  declared: 'Declared administrator',
}

const EXPECTED_STATE: Record<Expected['state'], string> = {
  seen: 'Seen',
  not_seen: 'Not seen',
  not_read: 'Not read',
  cannot_check: 'Cannot be checked from traffic',
}

/** A kept UTC day, "13 Dec", as report times read. */
function dayText(day?: string): string {
  return day ? reportStamp(`${day}T00:00:00Z`).replace(/ 00:00 UTC$/, '') : ''
}

export const FIRST_PASS = 'only crown jewel traffic and admin-type access were read'

function trafficSourceLine(s: NonNullable<Traffic['sources']>[number]): string {
  const parts = [`${s.source}: read ${s.read} of ${s.of} days`]
  if (s.first_pass_only) parts.push(`${s.first_pass_only} first pass only: ${FIRST_PASS}`)
  for (const [reason, n] of Object.entries(s.not_read ?? {})) parts.push(`not read ${n}: ${NOT_READ_WORD[reason] ?? reason}`)
  return `${parts.join('; ')}.`
}

function changeWord(change: string | undefined, day?: string): string | null {
  if (change === 'new') return day ? `New: first seen ${dayText(day)}` : 'New'
  if (change === 'first_seen_partial') return `First seen${day ? ` ${dayText(day)}` : ''}, but earlier days were not all read`
  if (change === 'not_compared') return 'Not compared: an end was declared differently on a kept day'
  if (change === 'nothing_to_compare') return 'Nothing earlier to compare with'
  return null
}

function linkSourceFacts(s: LinkSource, own: boolean): string {
  const parts = [`${s.source}: ${s.days} ${s.days === 1 ? 'day' : 'days'}`]
  if (typeof s.connections === 'number') parts.push(`${s.connections} connections`)
  if (typeof s.from_machines === 'number') parts.push(`about ${s.from_machines} → ${s.to_machines} machines on its busiest day`)
  if (s.other_ports) parts.push(`${s.other_ports} ports`)
  if (s.first_seen) parts.push(`first ${reportStamp(s.first_seen)}`)
  if (s.last_seen) parts.push(`last ${reportStamp(s.last_seen)}`)
  // One source's change is the line's own, said once there with its day.
  const change = s.change === 'seen_before' ? `seen since ${dayText(s.first_kept)}` : own ? null : changeWord(s.change, s.first_day)
  if (change) parts.push(change.charAt(0).toLowerCase() + change.slice(1))
  return parts.join(', ')
}

function linkHead(l: Link): string {
  const to = l.to_many ? `${l.to_many.length} others` : l.to
  const word = (svc?: string) => (svc === 'other' ? 'other services' : svc)
  const service = l.services ? l.services.map(word).join(', ') : word(l.service)
  return `${l.from} → ${to} · ${service}`
}

function linkFacts(l: Link, blocked = false): string {
  const parts = [blocked ? 'Blocked' : LINK_STATE[l.state]]
  if (l.admin) parts.push('Admin-type access to a crown jewel')
  if (l.fails) parts.push('Fails site.admin_access')
  if (l.why) parts.push(l.why.replace(/^not checked: /, ''))
  if (l.direction_known === false && !l.why) parts.push('Direction not known')
  if (l.to_many) parts.push(`To ${l.to_many.join(', ')}`)
  const only = l.sources.length === 1 && typeof l.sources[0] !== 'string' ? (l.sources[0] as LinkSource) : null
  const change = changeWord(l.change, only?.first_day)
  if (l.to_many) parts.push('New')
  else if (change) parts.push(change)
  for (const s of l.sources) parts.push(typeof s === 'string' ? s : linkSourceFacts(s, s === only))
  if (l.may_overlap) parts.push('Seen by more than one source: may overlap, counts not added')
  if (l.blind_spots?.length) parts.push(`Blind spot: ${l.blind_spots.join('; ')}`)
  return parts.join(' · ')
}

function expectedFacts(e: Expected): string {
  const parts = [EXPECTED_STATE[e.state] ?? e.state]
  if (e.why) parts.push(e.why)
  for (const s of e.sources ?? [])
    parts.push(e.state === 'seen' ? `${s.source}: ${s.days} days` : `${s.source}: read ${s.days} of ${s.of} days`)
  if (e.state === 'not_read') parts.push('No source read the days it would have used')
  if (e.blind_spots?.length) parts.push(`Blind spot: ${e.blind_spots.join('; ')}`)
  parts.push(`${e.file}:${e.line}`)
  return parts.join(' · ')
}

function DeclaredLinks({ title, links }: { title: string; links: Expected[] }) {
  if (links.length === 0) return null
  return (
    <>
      <p className="d1-sub">{title}</p>
      <div className="d1-rows">
        {links.map((e) => (
          <div className="d1-row" key={`${e.file}-${e.line}`}>
            <p>
              <b>
                {e.from} → {e.to} · {typeof e.service === 'number' ? `port ${e.service}` : e.service}
              </b>
            </p>
            <p className="d1-facts">{expectedFacts(e)}</p>
          </div>
        ))}
      </div>
    </>
  )
}

function SiteTraffic({ traffic }: { traffic: Traffic }) {
  const links = traffic.links ?? []
  const blocked = traffic.blocked ?? []
  const w = traffic.window
  return (
    <>
      <p className="d1-sub">Site traffic</p>
      {w && (
        <p className="d1-facts">
          {dayText(w.first)} to {dayText(w.last)}, {w.days} {w.days === 1 ? 'day' : 'days'} of kept daily totals
          {w.capped_from ? `; the interval is ${w.capped_from} days, and totals are kept for ${w.days}` : ''}.
        </p>
      )}
      {traffic.not_checked && <p className="d1-quiet">{traffic.not_checked}.</p>}
      {(traffic.sources ?? []).length > 0 && (
        <ul className="d1-gaps">
          {(traffic.sources ?? []).map((s) => (
            <li key={s.source}>{trafficSourceLine(s)}</li>
          ))}
        </ul>
      )}
      {traffic.nothing_to_compare && <p className="d1-facts">No day before this window is kept: nothing to compare with.</p>}
      {traffic.no_expected && <p className="d1-facts">No expected links are declared: no link reads expected.</p>}
      {links.length > 0 && (
        <div className="d1-rows">
          {links.map((l) => (
            <div className="d1-row" key={`${l.from}-${l.to ?? 'many'}-${l.service ?? ''}`}>
              <p>
                <b>{linkHead(l)}</b>
              </p>
              <p className="d1-facts">{linkFacts(l)}</p>
            </div>
          ))}
        </div>
      )}
      {!!traffic.left_out && <p className="d1-facts">And {traffic.left_out} more links, not listed.</p>}
      {blocked.length > 0 && (
        <>
          <p className="d1-sub">Blocked attempts</p>
          <div className="d1-rows">
            {blocked.map((l) => (
              <div className="d1-row" key={`${l.from}-${l.to}-${l.service}`}>
                <p>
                  <b>{linkHead(l)}</b>
                </p>
                <p className="d1-facts">{linkFacts(l, true)}</p>
              </div>
            ))}
          </div>
          {!!traffic.blocked_left_out && <p className="d1-facts">And {traffic.blocked_left_out} more, not listed.</p>}
        </>
      )}
      <DeclaredLinks title="Expected links" links={traffic.expected ?? []} />
      <DeclaredLinks title="Not expected links" links={traffic.not_expected ?? []} />
    </>
  )
}

export function SiteItems({ evidence }: { evidence: unknown }) {
  if (!evidence || typeof evidence !== 'object') return null
  const body = evidence as Body
  const sources = body.sources ?? []
  const items = body.items ?? []
  const doNotShare = body.do_not_share ?? []
  return (
    <>
      {body.not_checked && <p className="d1-quiet">{body.not_checked}.</p>}
      {sources.length > 0 && (
        <>
          <p className="d1-sub">Sources</p>
          <ul className="d1-gaps">
            {sources.map((source) => (
              <li key={source.source}>{sourceLine(source)}</li>
            ))}
          </ul>
        </>
      )}
      {items.length > 0 && (
        <>
          <p className="d1-sub">Declared items</p>
          <div className="d1-rows">
            {items.map((item) => (
              <div className="d1-row" key={`${item.kind}-${item.file}-${item.line}-${item.selector ?? ''}`}>
                <p>
                  <b>{KIND_WORD[item.kind] ?? item.kind}</b>
                  {item.name ? ` ${item.name}` : ''}
                </p>
                <p className="d1-facts">{itemFacts(item)}</p>
              </div>
            ))}
          </div>
        </>
      )}
      {doNotShare.length > 0 && (
        <>
          <p className="d1-sub">Do not share</p>
          <p className="d1-facts">{DO_NOT_SHARE_NOTE}</p>
          <div className="d1-rows">
            {doNotShare.map((d) => (
              <div className="d1-row" key={`${d.file}-${d.line}`}>
                <p>
                  <b>{d.why}</b>
                </p>
                <p className="d1-facts">
                  {[d.selectors.join(', '), d.file ? `${d.file}:${d.line ?? ''}` : ''].filter(Boolean).join(' · ')}
                </p>
              </div>
            ))}
          </div>
        </>
      )}
      {body.traffic && <SiteTraffic traffic={body.traffic} />}
    </>
  )
}
