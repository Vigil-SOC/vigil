// A finding's threat-feed matches (ai_enrichment.enrichment.threat_indicators): the value
// that matched, the feed, and what the feed's STIX object said when it matched, and for an
// OpenCTI match, what OpenCTI links to the indicator, read only when asked.
// Feed text is written by others: it renders as plain text, never markup or links.
import { useState } from 'react'
import { findingsApi } from '../services/api'
import type { Schema } from '../services/apiTypes'

// As saved; any field can be missing, or of another type in older or hand-edited rows.
export type FeedHit = Record<string, unknown>

const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined)

type Links = Schema<'FeedMatchLinksResponse'>

const TYPE_WORDS: Record<string, string> = {
  ip: 'IP address', domain: 'domain', hash_sha256: 'SHA-256', hash_sha1: 'SHA-1', hash_md5: 'MD5',
}

const DIRECTION: Record<string, string> = { outgoing: 'Indicator →', incoming: '→ Indicator', contained: 'Contains' }

const REASON: Record<string, string> = {
  off: 'the OpenCTI integration is off',
  not_configured: 'the OpenCTI integration is not configured',
  error: 'OpenCTI returned an error',
  unreachable: 'OpenCTI could not be reached',
}

function LinksAnswer({ links }: { links: Links }) {
  if (links.state === 'none') return <p className="fd-note">No links returned.</p>
  if (links.state === 'unreadable') {
    const why = (links.reason && REASON[links.reason]) || 'unknown error'
    return <p className="fd-note">Links could not be read: {why}{links.detail ? ` (${links.detail})` : ''}.</p>
  }
  return (
    <dl className="fd-kv">
      {(links.links ?? []).map((l, i) => (
        <div key={i}>
          <dt>{DIRECTION[l.direction]}{l.relationship_type ? ` ${l.relationship_type}` : ''}</dt>
          <dd>{[l.name, l.entity_type, l.x_mitre_id].filter(Boolean).join(' · ') || l.id}</dd>
        </div>
      ))}
    </dl>
  )
}

function FeedMatch({ findingId, hitKey, hit }: { findingId: string; hitKey: string; hit: FeedHit }) {
  const [links, setLinks] = useState<Links | null>(null)
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)
  const value = str(hit.indicator_value) ?? hitKey.slice(hitKey.indexOf(':') + 1)
  const type = str(hit.indicator_type) ?? hitKey.split(':')[0]
  const labels = Array.isArray(hit.labels) ? hit.labels.filter((x): x is string => typeof x === 'string' && !!x) : []
  const description = str(hit.description)
  const rows: [string, string | undefined][] = [
    ['Matched', `${value} (${TYPE_WORDS[type] ?? type})`],
    ['Feed', str(hit.source)],
    ['Confidence', typeof hit.confidence === 'number' ? String(hit.confidence) : undefined],
    ['Labels', labels.length ? labels.join(', ') : undefined],
    ['Indicator', str(hit.name)],
    ['STIX id', str(hit.stix_id)],
  ]
  const canLink = hit.source === 'opencti' && !!str(hit.opencti_id)

  const ask = () => {
    setLoading(true)
    setFailed(false)
    findingsApi.feedMatchLinks(findingId, hitKey)
      .then((r) => setLinks(r.data))
      .catch(() => setFailed(true))
      .finally(() => setLoading(false))
  }

  return (
    <div className="fd-match">
      <dl className="fd-kv">
        {rows.filter((r): r is [string, string] => !!r[1]).map(([k, v]) => (
          <div key={k}><dt>{k}</dt><dd>{v}</dd></div>
        ))}
      </dl>
      {description && <p className="fd-match-desc">{description}</p>}
      {canLink && (
        <div className="fd-links">
          {!links && (
            <button type="button" className="btn ghost" onClick={ask} disabled={loading}>
              {loading ? 'Reading OpenCTI links…' : 'Show OpenCTI links'}
            </button>
          )}
          {failed && <p className="fd-note">Links could not be read: the request failed.</p>}
          {links && (
            <>
              <LinksAnswer links={links} />
              {links.state === 'links' && (
                <p className="fd-note">Linked campaigns and actors are context for the indicator, not attribution of this alert.</p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

export function FeedMatches({ findingId, hits }: { findingId: string; hits: [string, FeedHit][] }) {
  return (
    <section className="fd-sec">
      <h4>Threat-feed matches</h4>
      {hits.map(([key, hit]) => <FeedMatch key={key} findingId={findingId} hitKey={key} hit={hit} />)}
    </section>
  )
}
