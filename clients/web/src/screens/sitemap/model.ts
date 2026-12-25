// What the Site map draws, from the shipped read (GET /api/config/site/map).
// Nothing here is classified again: state and skips_level are the server's.
import type { Schema } from '../../services/apiTypes'

export type SiteMap = Schema<'SiteMapResponse'>
export type Zone = Schema<'SiteMapZone'>
export type Line = Schema<'SiteMapLine'>
export type Count = Schema<'SiteMapCount'>

/** Top to bottom, as the epic names them (decision 2). */
export const BANDS: [string, string][] = [
  ['5', 'Enterprise network'],
  ['4', 'Business planning and logistics'],
  ['3.5', 'Industrial DMZ'],
  ['3', 'Site operations'],
  ['2', 'Supervisory control'],
  ['1', 'Basic control'],
  ['0', 'Process'],
]
export const bandName = (level?: string | null) => BANDS.find(([n]) => n === level)?.[1]

/** Above this many lines only the selected zone's and the skip-level ones are drawn: the Day 1 Report's cap. */
export const LINE_LIMIT = 40

export const INTERNET = 'internet'
export const UNDECLARED = 'undeclared'

export const STATE_WORD: Record<Line['state'], string> = {
  expected: 'Expected',
  declared: 'Declared administrator',
  not_expected: 'Not expected',
  undeclared: 'Not declared',
}
export const lineState = (l: Line) => (l.blocked ? 'Blocked' : STATE_WORD[l.state] ?? l.state)
// the line a pair draws as: the most notable of its services
const RANK: Record<Line['state'], number> = { declared: 0, expected: 0, undeclared: 1, not_expected: 2 }

export function endLabel(end: string): string {
  if (end === INTERNET) return 'Internet'
  if (end === UNDECLARED) return 'Undeclared addresses'
  const kind = end.split(':')[0]
  const name = end.slice(kind.length + 1)
  if (kind === 'zone') return name
  if (kind === 'crown_jewel') return `crown jewel ${name}`
  if (kind === 'administrators') return `administrators of ${name}`
  return end
}

/** A count's number, or why it is not shown; never 0 for an unread count. */
export const countText = (c: Count) => (c.count != null ? c.count.toLocaleString() : c.not_shown ?? 'not shown')

export const lineKey = (l: Line) => `${l.from}|${l.to}|${l.service}|${l.blocked ? 'b' : ''}`

/** One per pair of ends (decision 9). `drawn` when both ends are on the map and a line is not blocked. */
export interface Pair {
  key: string
  a: string
  b: string
  lines: Line[]
  state: Line['state']
  skips: boolean
  drawn: boolean
}

export interface Model {
  zones: Zone[]
  /** every line once: links, crown jewel lines, unzoned ones and blocked attempts */
  lines: Line[]
  pairs: Pair[]
  pairOf: Map<string, Pair>
  drawnPairs: Pair[]
  /** lines that skip a level: the read's mark, and the crown jewel lines drawn between zones */
  skipping: Set<string>
}

const LEVELS = ['0', '1', '2', '3', '3.5', '4', '5']
/** The read's skip rule (site_map_read.skips_level), for crown jewel lines the read leaves unmarked
 *  but the map draws to the jewel's zone: more than one band apart, or across 3.5 without ending in it. */
function skips(a?: string | null, b?: string | null): boolean {
  const i = LEVELS.indexOf(a ?? '')
  const j = LEVELS.indexOf(b ?? '')
  if (i < 0 || j < 0) return false
  const [lo, hi] = i < j ? [i, j] : [j, i]
  return hi - lo > 1 || (lo < 4 && 4 < hi)
}

export function buildModel(map: SiteMap): Model {
  const zones = map.zones ?? []
  const levelOf = new Map(zones.map((z) => [`zone:${z.name}`, z.level]))
  const jewelZone = new Map<string, string>()
  for (const z of zones) for (const j of z.crown_jewels ?? []) jewelZone.set(j, z.name)
  // a crown jewel's line draws to the jewel's zone; administrators have no place on the map
  const node = (end: string): string | null => {
    if (end === INTERNET || end === UNDECLARED || end.startsWith('zone:')) return end
    if (end.startsWith('crown_jewel:')) {
      const z = jewelZone.get(end.slice('crown_jewel:'.length))
      return z ? `zone:${z}` : null
    }
    return null
  }
  const seen = new Set<string>()
  const lines: Line[] = []
  for (const l of [
    ...(map.links ?? []),
    ...zones.flatMap((z) => z.jewel_links ?? []),
    ...(map.unzoned_jewel_links ?? []),
    ...(map.blocked ?? []),
  ]) {
    const k = lineKey(l)
    if (seen.has(k)) continue // a line touching two jewels is listed under each
    seen.add(k)
    lines.push(l)
  }
  const pairOf = new Map<string, Pair>()
  const live = new Set<string>() // pairs with a line that is not blocked
  const skipping = new Set<string>()
  for (const l of lines) {
    const na = node(l.from)
    const nb = node(l.to)
    const [a, b] = [na ?? l.from, nb ?? l.to].sort()
    const key = `${a}|${b}`
    let p = pairOf.get(key)
    if (!p) {
      p = { key, a, b, lines: [], state: 'expected', skips: false, drawn: false }
      pairOf.set(key, p)
    }
    p.lines.push(l)
    const jewel = l.from.startsWith('crown_jewel:') || l.to.startsWith('crown_jewel:')
    const skip = l.skips_level || (jewel && !!na && !!nb && skips(levelOf.get(na), levelOf.get(nb)))
    if (skip) skipping.add(lineKey(l))
    if (!l.blocked) {
      if (!live.has(key) || RANK[l.state] > RANK[p.state]) p.state = l.state
      live.add(key)
      p.skips = p.skips || skip
      p.drawn = Boolean(na && nb && na !== nb)
    }
  }
  const pairs = [...pairOf.values()]
  return { zones, lines, pairs, pairOf, drawnPairs: pairs.filter((p) => p.drawn), skipping }
}

/** Lines touching a zone, its crown jewels included, as (direction, other end, line). */
export function zoneTraffic(m: Model, zone: Zone) {
  const mine = (end: string) =>
    end === `zone:${zone.name}` || (end.startsWith('crown_jewel:') && (zone.crown_jewels ?? []).includes(end.slice(12)))
  const out: { dir: 'in' | 'out' | 'within'; other: string; line: Line }[] = []
  for (const l of m.lines) {
    const f = mine(l.from)
    const t = mine(l.to)
    if (f && t) out.push({ dir: 'within', other: l.to, line: l })
    else if (f) out.push({ dir: 'out', other: l.to, line: l })
    else if (t) out.push({ dir: 'in', other: l.from, line: l })
  }
  return out
}

/** Connections over the window; sources that may overlap are listed apart, never added. */
export function connectionsText(l: Line): string {
  const s = l.sources ?? []
  if (s.length === 0) return '—'
  if (s.length === 1) return s[0].connections.toLocaleString()
  return s.map((x) => `${x.source} ${x.connections.toLocaleString()}`).join(' · ')
}

export function daysText(l: Line, of: number): string {
  const s = l.sources ?? []
  if (s.length === 0) return '—'
  return s.map((x) => `${s.length > 1 ? `${x.source} ` : ''}${x.days} of ${of}`).join(' · ')
}
