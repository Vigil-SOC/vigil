// What a finding is about, under its source evidence: the ATT&CK techniques, its
// threat-feed matches, the entities it names, and its rule's investigation guide. Everything here is read from the finding itself.
import { useEffect, useState } from 'react'
import { findingsApi } from '../services/api'
import { NO_CONFIDENCE } from '../data/data'
import { rankTechniques } from '../data/mappers'
import { techniqueName } from '../data/mitre'
import { RuleGuide } from './RuleGuide'
import { PracticeMark } from './PracticeMark'
import { isPracticeSource } from './practice'
import { ruleGuideOf } from './ruleGuideOf'

interface FullFinding {
  finding_id: string
  data_source?: string | null
  entity_context?: Record<string, unknown> | null
  mitre_predictions?: Record<string, unknown> | null
  ai_enrichment?: { enrichment?: { threat_indicators?: Record<string, FeedHit> | null } | null } | null
}

/** A saved feed match. Its text is the feed's own: shown as plain text only. */
interface FeedHit {
  indicator_type?: string
  source?: string
  confidence?: number | null
  labels?: string[]
  name?: string
  stix_id?: string
  description?: string
  opencti_id?: string
}

interface LinkTarget { id?: string; entity_type?: string; name?: string | null }
type FeedLinks =
  | { state: 'links'; relationships: { relationship_type?: string; to?: LinkTarget }[]; incoming: { relationship_type?: string; from?: LinkTarget }[]; objects: LinkTarget[] }
  | { state: 'none' }
  | { state: 'unreadable'; error_kind?: string; detail?: unknown }

const words = (key: string): string => {
  const s = key.replace(/[_.]+/g, ' ').trim()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** Flat label/value rows from an entity context, nested objects as "Parent · child". */
const PLURAL: Record<string, string> = { hostnames: 'hostname', src_ips: 'src_ip', usernames: 'username', dest_ips: 'dest_ip' }

const entityRows = (ctx: Record<string, unknown> | null | undefined, prefix = ''): [string, string][] => {
  if (!ctx) return []
  const rows: [string, string][] = []
  for (const [k, v] of Object.entries(ctx)) {
    // The raw record and the rule guide have their own panels, and the plural lists repeat the singular fields.
    if (k === 'source_evidence' || k === 'rule_guide' || (PLURAL[k] && PLURAL[k] in ctx)) continue
    const label = prefix ? `${prefix} · ${words(k)}` : words(k)
    if (v === null || v === undefined || v === '') continue
    if (Array.isArray(v)) {
      const flat = v.filter((x) => typeof x === 'string' || typeof x === 'number')
      if (flat.length) rows.push([label, flat.join(', ')])
    } else if (typeof v === 'object') {
      rows.push(...entityRows(v as Record<string, unknown>, label))
    } else {
      rows.push([label, String(v)])
    }
  }
  return rows.slice(0, 16)
}

const TYPE_LABEL: Record<string, string> = { ip: 'IP', domain: 'domain', hash_sha256: 'SHA-256', hash_sha1: 'SHA-1', hash_md5: 'MD5' }

const UNREAD: Record<string, string> = {
  disabled: 'the OpenCTI integration is off',
  not_configured: 'OpenCTI is not configured',
  timeout: 'OpenCTI did not answer in time',
  unreachable: 'OpenCTI could not be reached',
  opencti_error: 'OpenCTI returned an error',
}

// OpenCTI's own words where they say more (a refused token, an untrusted certificate); else the kind's.
const unreadText = ({ error_kind: kind, detail }: { error_kind?: string; detail?: unknown }) => {
  const said = typeof detail === 'string' ? detail : ''
  if (said && (kind === 'opencti_error' || kind === 'unreachable')) return said
  return (kind && UNREAD[kind]) || said || 'the request failed'
}

const targetText = (t: LinkTarget | undefined) =>
  [t?.entity_type, t?.name ?? t?.id].filter(Boolean).join(': ') || 'unnamed object'

/** What OpenCTI links to the indicator, read only when asked. */
function FeedLinksRead({ findingId, hitKey }: { findingId: string; hitKey: string }) {
  const [busy, setBusy] = useState(false)
  const [links, setLinks] = useState<FeedLinks | null>(null)
  const read = () => {
    setBusy(true)
    findingsApi.feedLinks(findingId, hitKey)
      .then((r) => setLinks(r.data as FeedLinks))
      .catch((e) => setLinks({ state: 'unreadable', detail: e?.response?.data?.detail ?? 'the request failed' }))
      .finally(() => setBusy(false))
  }
  const lines: string[] = []
  if (links?.state === 'links') {
    for (const r of links.relationships) lines.push(`${r.relationship_type ?? 'related-to'} → ${targetText(r.to)}`)
    for (const r of links.incoming) lines.push(`${targetText(r.from)} → ${r.relationship_type ?? 'related-to'} this indicator`)
    for (const o of links.objects) lines.push(`contains ${targetText(o)}`)
  }
  return (
    <div className="fd-links">
      <button type="button" className="btn ghost" disabled={busy} onClick={read}>
        {busy ? 'Reading OpenCTI links…' : links ? 'Read OpenCTI links again' : 'Show OpenCTI links'}
      </button>
      {links?.state === 'none' && <p>No links returned.</p>}
      {links?.state === 'unreadable' && (
        <p>Links could not be read: {unreadText(links)}.</p>
      )}
      {lines.length > 0 && <ul>{lines.map((l, i) => <li key={i}>{l}</li>)}</ul>}
      {lines.length > 0 && (
        <p className="fd-note">What OpenCTI links to the indicator is context for it, not attribution of this alert.</p>
      )}
    </div>
  )
}

function FeedMatch({ findingId, hitKey, hit }: { findingId: string; hitKey: string; hit: FeedHit }) {
  // The key holds the value as the finding spelled it; the row's own value is normalised.
  const cut = hitKey.indexOf(':')
  const type = hit.indicator_type ?? hitKey.slice(0, cut)
  const value = hitKey.slice(cut + 1)
  const rows: [string, string][] = [
    ['Matched', `${value} (${TYPE_LABEL[type] ?? type})`],
    ['Feed', hit.source ?? 'unknown'],
  ]
  if (typeof hit.confidence === 'number') rows.push(['Confidence', String(hit.confidence)])
  if (hit.labels?.length) rows.push(['Labels', hit.labels.join(', ')])
  if (hit.name) rows.push(['Indicator', hit.name])
  if (hit.stix_id) rows.push(['STIX id', hit.stix_id])
  return (
    <div className="fd-feed">
      <dl className="fd-kv">
        {rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {hit.description && <p className="fd-feed-desc">{hit.description}</p>}
      {hit.source === 'opencti' && hit.opencti_id && <FeedLinksRead findingId={findingId} hitKey={hitKey} />}
    </div>
  )
}

function techniqueChip([id, conf]: [string, number | null]) {
  const name = techniqueName(id)
  const score = conf === null ? NO_CONFIDENCE : `${Math.round(conf * 100)}%`
  const label = [id, name !== id && name, score].filter(Boolean).join(' · ')
  if (!/^T\d{4}(?:\.\d{3})?$/.test(id)) return <span key={id} className="chip">{label}</span>
  return (
    <a key={id} className="chip" href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`} target="_blank" rel="noreferrer">
      {label}
    </a>
  )
}

const FindingDetails = ({ findingId }: { findingId: string }) => {
  const [finding, setFinding] = useState<FullFinding | null>(null)

  useEffect(() => {
    let cancelled = false
    setFinding(null)
    // Through a resolved promise, so an API without this call (an older server, a test double) only skips the panel.
    Promise.resolve()
      .then(() => findingsApi.getById(findingId))
      .then((r) => {
        if (cancelled || !r?.data) return
        setFinding(r.data as FullFinding)
      })
      .catch(() => {})
    return () => { cancelled = true }
  }, [findingId])

  if (!finding) return null
  const techniques = rankTechniques(finding.mitre_predictions)
  const entities = entityRows(finding.entity_context)
  const guide = ruleGuideOf(finding.entity_context?.rule_guide)
  const feedHits = Object.entries(finding.ai_enrichment?.enrichment?.threat_indicators ?? {})
    .filter(([k, h]) => k.includes(':') && h && typeof h === 'object')
  const practice = isPracticeSource(finding.data_source)
  if (!practice && techniques.length === 0 && entities.length === 0 && !guide && feedHits.length === 0) return null

  return (
    <div className="fd">
      {practice && (
        <p className="fd-practice">
          <PracticeMark />
          <span>Practice data. Vigil does not learn from it.</span>
        </p>
      )}
      {techniques.length > 0 && (
        <section className="fd-sec">
          <h4>ATT&amp;CK</h4>
          <div className="fd-chips">{techniques.slice(0, 4).map(techniqueChip)}</div>
          {techniques.length > 4 && (
            <details className="fd-more">
              <summary>More ATT&amp;CK mappings ({techniques.length - 4})</summary>
              <div className="fd-chips">{techniques.slice(4).map(techniqueChip)}</div>
            </details>
          )}
        </section>
      )}

      {feedHits.length > 0 && (
        <section className="fd-sec">
          <h4>Threat-feed {feedHits.length === 1 ? 'match' : 'matches'}</h4>
          {feedHits.map(([k, h]) => <FeedMatch key={k} findingId={finding.finding_id} hitKey={k} hit={h} />)}
        </section>
      )}

      {entities.length > 0 && (
        <section className="fd-sec">
          <h4>Entities</h4>
          <dl className="fd-kv">
            {entities.map(([k, v]) => (
              <div key={k}><dt>{k}</dt><dd title={v}>{v}</dd></div>
            ))}
          </dl>
        </section>
      )}

      {guide && (
        <section className="fd-sec">
          <RuleGuide guide={guide} />
        </section>
      )}
    </div>
  )
}

export default FindingDetails
