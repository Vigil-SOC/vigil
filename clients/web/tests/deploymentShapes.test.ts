// node --test: what the console shows for three synthetic install shapes.
// Sources are synthetic (siem_a, edr_b, loglm); addresses are RFC 5737; hosts are example.com.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { SourceCapabilities, SourceProfileSource } from '../src/services/api.ts'
import {
  FALLBACK_CAPABILITIES,
  findingColumnPlan,
  findingsSearchPlaceholder,
  scoredSources,
} from '../src/data/sourceCapabilities.ts'
import { availableDatasets } from '../src/screens/exports/exportDatasets.ts'
import { metricsTabs } from '../src/screens/metrics/metricsTabs.ts'
import { connectSlots } from '../src/screens/overview/connectSlots.ts'
import { exportCsvPath, exportParams } from '../src/services/exportQuery.ts'

const source = (data_source: string, findings: number, scored_share: number | null): SourceProfileSource => ({
  data_source,
  findings,
  last_seen: '2026-01-02T03:04:05Z',
  scored_share,
  enabled: true,
})

interface Shape {
  caps: SourceCapabilities
  sources: SourceProfileSource[]
}

/** LogLM alone: scored network flows, addresses but no hosts or users, no ATT&CK. */
const LOGLM_ONLY: Shape = {
  caps: {
    anomaly_scores: true,
    host_entities: false,
    user_entities: false,
    ip_entities: true,
    mitre_techniques: false,
    source_evidence: true,
    rule_detections: false,
  },
  sources: [source('loglm', 1200, 1)],
}

/** A SIEM and an EDR, no scoring source. */
const SIEM_EDR: Shape = {
  caps: {
    anomaly_scores: false,
    host_entities: true,
    user_entities: true,
    ip_entities: false,
    mitre_techniques: true,
    source_evidence: false,
    rule_detections: true,
  },
  sources: [source('siem_a', 300, 0), source('edr_b', 120, 0)],
}

/** All three: only LogLM scores. */
const ALL_THREE: Shape = {
  caps: {
    anomaly_scores: true,
    host_entities: true,
    user_entities: true,
    ip_entities: true,
    mitre_techniques: true,
    source_evidence: true,
    rule_detections: true,
  },
  sources: [source('siem_a', 300, 0), source('loglm', 1200, 1), source('edr_b', 120, 0)],
}

const everyPermission = () => true
const analyst = (granted: string[]) => (p: string) => granted.includes(p)

describe('findings columns follow the sources', () => {
  test('LogLM only: no empty Host or User columns, IP shown', () => {
    const plan = findingColumnPlan(LOGLM_ONLY.caps)
    assert.deepEqual(plan, { host: false, user: false, ip: true, ipVisible: true })
    assert.equal(findingsSearchPlaceholder(plan), 'Search titles, IPs, techniques…')
  })

  test('SIEM + EDR: Host and User, no IP column', () => {
    const plan = findingColumnPlan(SIEM_EDR.caps)
    assert.deepEqual(plan, { host: true, user: true, ip: false, ipVisible: false })
    assert.equal(findingsSearchPlaceholder(plan), 'Search titles, hosts, users, techniques…')
  })

  test('all three: Host and User lead, IP available but starts hidden', () => {
    const plan = findingColumnPlan(ALL_THREE.caps)
    assert.deepEqual(plan, { host: true, user: true, ip: true, ipVisible: false })
  })

  test('a loaded row with a value keeps its column even outside the profile window', () => {
    const plan = findingColumnPlan(LOGLM_ONLY.caps, [{ host: 'db-01.example.com', user: '—', ip: '192.0.2.4' }])
    assert.equal(plan.host, true)
    assert.equal(plan.user, false)
  })

  test('before the profile is known, the table keeps its old columns', () => {
    assert.deepEqual(findingColumnPlan(FALLBACK_CAPABILITIES), { host: true, user: true, ip: false, ipVisible: false })
    assert.equal(FALLBACK_CAPABILITIES.anomaly_scores, false, 'no score filter until a source is known to score')
  })
})

describe('Metrics tabs', () => {
  test('Scoring only where a source scores', () => {
    assert.deepEqual(metricsTabs(everyPermission, LOGLM_ONLY.caps).map((t) => t.id), ['cases', 'findings', 'scoring'])
    assert.deepEqual(metricsTabs(everyPermission, SIEM_EDR.caps).map((t) => t.id), ['cases', 'findings'])
    assert.deepEqual(metricsTabs(everyPermission, ALL_THREE.caps).map((t) => t.id), ['cases', 'findings', 'scoring'])
  })

  test('without the analytics read, only Cases', () => {
    assert.deepEqual(metricsTabs(analyst(['findings.read', 'cases.read']), ALL_THREE.caps).map((t) => t.id), ['cases'])
  })

  test('the Scoring source filter lists only scoring sources', () => {
    assert.deepEqual(scoredSources(ALL_THREE.sources), ['loglm'])
    assert.deepEqual(scoredSources(SIEM_EDR.sources), [])
    assert.deepEqual(scoredSources([source('loglm', 10, 1), source('edr_b', 40, 0.25)]), ['edr_b', 'loglm'])
  })
})

describe('Exports datasets', () => {
  test('evidence records only where some source evidence exists, of any kind', () => {
    assert.deepEqual(availableDatasets(everyPermission, LOGLM_ONLY.caps).map((d) => d.id), ['findings', 'cases', 'case-metrics', 'evidence'])
    assert.deepEqual(availableDatasets(everyPermission, SIEM_EDR.caps).map((d) => d.id), ['findings', 'cases', 'case-metrics'])
    // a SIEM attaching DNS, HTTP or log records, with no flows anywhere
    const siemWithLogs = { ...SIEM_EDR.caps, source_evidence: true }
    assert.deepEqual(availableDatasets(everyPermission, siemWithLogs).map((d) => d.id), ['findings', 'cases', 'case-metrics', 'evidence'])
  })

  test('cases and case metrics need cases.read', () => {
    assert.deepEqual(availableDatasets(analyst(['findings.read']), ALL_THREE.caps).map((d) => d.id), ['findings', 'evidence'])
  })

  test('a score floor always says whether unscored findings stay', () => {
    assert.deepEqual(exportParams('findings', { min_anomaly_score: 0.7, include_unscored: true, severity: '' }), {
      min_anomaly_score: '0.7',
      include_unscored: 'true',
    })
    assert.deepEqual(exportParams('findings', { max_anomaly_score: 0.2, include_unscored: false }), {
      max_anomaly_score: '0.2',
      include_unscored: 'false',
    })
    assert.deepEqual(exportParams('findings', { data_source: 'siem_a' }), { data_source: 'siem_a' })
  })

  test('unchecking unscored findings asks for scored ones only, with no bound', () => {
    assert.deepEqual(exportParams('findings', { include_unscored: false }), { include_unscored: 'false' })
    assert.deepEqual(exportParams('findings', { include_unscored: true }), {})
    assert.deepEqual(exportParams('evidence', { min_anomaly_score: null, include_unscored: false }), { include_unscored: 'false' })
  })

  test('the excluded-IP view goes with the findings, and include is the default', () => {
    assert.deepEqual(exportParams('findings', { exclusions: 'hide' }), { exclusions: 'hide' })
    assert.deepEqual(exportParams('findings', { exclusions: 'only' }), { exclusions: 'only' })
    assert.deepEqual(exportParams('findings', { exclusions: 'include' }), {})
    assert.deepEqual(exportParams('cases', { exclusions: 'hide' }), {})
  })

  test('case datasets drop the finding filters', () => {
    assert.deepEqual(
      exportParams('cases', { data_source: 'siem_a', severity: 'high', status: 'open', priority: 'high', min_anomaly_score: 0.5 }),
      { status: 'open', priority: 'high' },
    )
  })

  test('the CSV link streams with an optional BOM', () => {
    assert.equal(
      exportCsvPath('evidence', { from: '2026-01-01T00:00:00.000Z' }, { bom: true }),
      '/v1/exports/evidence.csv?from=2026-01-01T00%3A00%3A00.000Z&bom=1',
    )
    assert.equal(exportCsvPath('case-metrics', {}), '/v1/exports/case-metrics.csv')
  })
})

describe('Overview connect slots come from the catalog', () => {
  const catalog = [
    { id: 'siem_x', name: 'SIEM X', category: 'SIEM' },
    { id: 'siem_y', name: 'SIEM Y', category: 'SIEM' },
    { id: 'edr_x', name: 'EDR X', category: 'EDR/XDR' },
    { id: 'idp_x', name: 'IdP X', category: 'Identity & Access' },
    { id: 'model_x', name: 'Model X', category: 'Detection & AI' },
    { id: 'intel_x', name: 'Intel X', category: 'Threat Intelligence' },
  ]

  test('nothing enabled: one slot per kind of alert source, no intel feeds', () => {
    const slots = connectSlots(catalog, [])
    assert.deepEqual(slots.map((s) => s.key), ['SIEM', 'EDR/XDR', 'Identity & Access', 'Detection & AI'])
    assert.equal(slots[0].sub, 'SIEM X or SIEM Y')
  })

  test('kinds already enabled are left out', () => {
    assert.deepEqual(connectSlots(catalog, ['model_x', 'siem_y']).map((s) => s.key), ['EDR/XDR', 'Identity & Access'])
  })

  test('every kind enabled: one slot that points at the sources', () => {
    assert.deepEqual(connectSlots(catalog, ['siem_x', 'edr_x', 'idp_x', 'model_x']).map((s) => s.key), ['check'])
  })
})
