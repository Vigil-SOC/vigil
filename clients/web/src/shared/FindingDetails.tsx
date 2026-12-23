// What a finding is about, under its source evidence: the ATT&CK techniques and
// the entities it names, any threat-feed matches, and its rule's investigation guide. Everything here is read from the finding itself.
import { useEffect, useState } from 'react'
import { findingsApi } from '../services/api'
import { NO_CONFIDENCE } from '../data/data'
import { rankTechniques } from '../data/mappers'
import { techniqueName } from '../data/mitre'
import { RuleGuide } from './RuleGuide'
import { FeedMatches, type FeedHit } from './FeedMatches'
import { ruleGuideOf } from './ruleGuideOf'

interface FullFinding {
  finding_id: string
  entity_context?: Record<string, unknown> | null
  mitre_predictions?: Record<string, unknown> | null
  ai_enrichment?: Record<string, unknown> | null
}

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

/** The hits a finding carries, keyed `<type>:<value>`; anything not an object is skipped. */
const feedHitsOf = (enrichment: unknown): [string, FeedHit][] => {
  const hits = (enrichment as { enrichment?: { threat_indicators?: unknown } } | null)?.enrichment?.threat_indicators
  if (!hits || typeof hits !== 'object' || Array.isArray(hits)) return []
  return Object.entries(hits as Record<string, unknown>).filter(
    (e): e is [string, FeedHit] => !!e[1] && typeof e[1] === 'object' && !Array.isArray(e[1]),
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
  const hits = feedHitsOf(finding.ai_enrichment)
  if (techniques.length === 0 && entities.length === 0 && !guide && hits.length === 0) return null

  return (
    <div className="fd">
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

      {hits.length > 0 && <FeedMatches findingId={finding.finding_id} hits={hits} />}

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
