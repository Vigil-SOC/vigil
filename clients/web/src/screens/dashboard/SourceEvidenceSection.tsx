import { SOURCE_TELEMETRY_LABELS, type SourceEvidence } from '../../data/sourceEvidence'
import type { ReactNode } from 'react'
import { format } from 'date-fns'

const EMPTY = '—'

function displayValue(value: unknown): string {
  if (value === null) return 'null'
  if (value === undefined || value === '') return EMPTY
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value)
  } catch {
    return String(value)
  }
}

function endpoint(ip: unknown, port: unknown): string {
  const address = displayValue(ip)
  return port === undefined || port === null || port === '' ? address : `${address}:${displayValue(port)}`
}

function TableRegion({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="source-evidence-table-scroll" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  )
}

// TCP flag bits, in the order an analyst reads a handshake
const TCP_FLAGS: [number, string][] = [[2, 'SYN'], [16, 'ACK'], [8, 'PSH'], [1, 'FIN'], [4, 'RST'], [32, 'URG'], [64, 'ECE'], [128, 'CWR']]
const IP_PROTOCOLS: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6', 132: 'SCTP' }

const asNumber = (value: unknown): number | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) return Number(value)
  return null
}

/** A flags byte as names ("SYN ACK"); a value already in letters is shown as given. */
function tcpFlagsText(value: unknown): string {
  const bits = asNumber(value)
  if (bits === null) return displayValue(value)
  if (bits === 0) return EMPTY
  const names = TCP_FLAGS.filter(([bit]) => bits & bit).map(([, name]) => name)
  return names.length ? names.join(' ') : String(bits)
}

function protocolText(value: unknown): string {
  const number = asNumber(value)
  return number !== null && IP_PROTOCOLS[number] ? IP_PROTOCOLS[number] : displayValue(value)
}

function count(value: unknown): string {
  const number = asNumber(value)
  return number === null ? displayValue(value) : number.toLocaleString()
}

function durationText(value: unknown): string {
  const ms = asNumber(value)
  if (ms === null) return displayValue(value)
  return ms >= 1000 ? `${(ms / 1000).toLocaleString(undefined, { maximumFractionDigits: 2 })} s` : `${ms.toLocaleString()} ms`
}

/** The record's time in the viewer's zone, like every other time in the console; the stored value on hover. */
function recordTime(value: unknown): string {
  const at = typeof value === 'string' || typeof value === 'number' ? new Date(value) : null
  return at && !Number.isNaN(at.getTime()) ? format(at, 'MMM d, HH:mm:ss') : displayValue(value)
}

const filled = (value: unknown) => value !== undefined && value !== null && value !== ''

function anyRecordHas(evidence: SourceEvidence, ...keys: string[]): boolean {
  return evidence.records.some((record) => keys.some((key) => filled(record[key])))
}

function NetFlowTable({ evidence }: { evidence: SourceEvidence }) {
  // A column no record fills is left out: one-way exports carry no reply
  // counters, and many carry no flags or duration.
  const time = anyRecordHas(evidence, 'timestamp')
  const protocol = anyRecordHas(evidence, 'protocol')
  const flags = anyRecordHas(evidence, 'tcp_flags')
  const bothWays = anyRecordHas(evidence, 'backward_packets', 'backward_bytes')
  const packets = anyRecordHas(evidence, 'forward_packets', 'backward_packets')
  const bytes = anyRecordHas(evidence, 'forward_bytes', 'backward_bytes')
  const duration = anyRecordHas(evidence, 'duration_ms')
  const pair = (forward: unknown, backward: unknown) => (bothWays ? `${count(forward)} / ${count(backward)}` : count(forward))
  return (
    <TableRegion label="NetFlow source evidence table">
      <table className="source-evidence-table fit">
        <caption className="sr-only">NetFlow records attached to this finding</caption>
        <thead><tr>
          {time && <th scope="col">Time</th>}
          <th scope="col">Source</th><th scope="col">Destination</th>
          {protocol && <th scope="col">Protocol</th>}
          {flags && <th scope="col">TCP flags</th>}
          {packets && <th scope="col" className="num">{bothWays ? 'Packets out / back' : 'Packets'}</th>}
          {bytes && <th scope="col" className="num">{bothWays ? 'Bytes out / back' : 'Bytes'}</th>}
          {duration && <th scope="col" className="num">Duration</th>}
        </tr></thead>
        <tbody>{evidence.records.map((record, index) => (
          <tr key={`${displayValue(record.timestamp)}-${index}`}>
            {time && <td className="mono" title={displayValue(record.timestamp)}>{recordTime(record.timestamp)}</td>}
            <td className="mono">{endpoint(record.source_ip, record.source_port)}</td>
            <td className="mono">{endpoint(record.destination_ip, record.destination_port)}</td>
            {protocol && <td className="mono" title={displayValue(record.protocol)}>{protocolText(record.protocol)}</td>}
            {flags && <td className="mono" title={displayValue(record.tcp_flags)}>{tcpFlagsText(record.tcp_flags)}</td>}
            {packets && <td className="mono num">{pair(record.forward_packets, record.backward_packets)}</td>}
            {bytes && <td className="mono num">{pair(record.forward_bytes, record.backward_bytes)}</td>}
            {duration && <td className="mono num">{durationText(record.duration_ms)}</td>}
          </tr>
        ))}</tbody>
      </table>
    </TableRegion>
  )
}

function DnsTable({ evidence }: { evidence: SourceEvidence }) {
  return (
    <TableRegion label="DNS source evidence table">
      <table className="source-evidence-table">
        <caption className="sr-only">DNS records attached to this finding</caption>
        <thead><tr>
          <th scope="col">Time</th><th scope="col">Client</th><th scope="col">Server</th>
          <th scope="col">Query</th><th scope="col">Type</th><th scope="col">Answer</th>
          <th scope="col">Rcode</th><th scope="col">TTL</th>
        </tr></thead>
        <tbody>{evidence.records.map((record, index) => (
          <tr key={`${displayValue(record.timestamp)}-${displayValue(record.query)}-${index}`}>
            <td className="mono">{displayValue(record.timestamp)}</td>
            <td className="mono">{displayValue(record.client_ip)}</td>
            <td className="mono">{displayValue(record.server_ip)}</td>
            <td className="mono">{displayValue(record.query)}</td>
            <td className="mono">{displayValue(record.query_type)}</td>
            <td className="mono">{displayValue(record.answer)}</td>
            <td className="mono">{displayValue(record.response_code)}</td>
            <td className="mono">{displayValue(record.ttl)}</td>
          </tr>
        ))}</tbody>
      </table>
    </TableRegion>
  )
}

function recordHeading(record: Record<string, unknown>, index: number): string {
  const parts = [record.timestamp, record.event_type, record.method, record.path, record.message]
    .filter((value) => typeof value === 'string' && value.trim())
    .map(String)
  return parts.join(' · ') || `Record ${index + 1}`
}

function StructuredRecords({ evidence }: { evidence: SourceEvidence }) {
  return (
    <div className="source-evidence-records" aria-label="Structured source evidence records">
      {evidence.records.map((record, index) => (
        <details className="source-evidence-record" key={index}>
          <summary><span className="mono">{recordHeading(record, index)}</span></summary>
          <dl>
            {Object.entries(record).map(([key, value]) => (
              <div key={key}><dt>{key}</dt><dd className="mono">{displayValue(value)}</dd></div>
            ))}
          </dl>
        </details>
      ))}
    </div>
  )
}

const STATUS_MESSAGES: Record<Exclude<SourceEvidence['status'], 'available'>, string> = {
  not_in_artifact: 'Source evidence was not included in the ingested artifact.',
  redacted: 'Source evidence is present but was redacted before ingestion.',
  invalid: 'Source evidence was present but did not match the declared schema.',
}

export function SourceEvidenceSection({ evidence }: { evidence?: SourceEvidence }) {
  if (!evidence) return null
  const kindLabel = SOURCE_TELEMETRY_LABELS[evidence.telemetryKind]

  if (evidence.status !== 'available') {
    return (
      <section className="modal-section source-evidence-status" aria-label="Source evidence">
        <h4>Source evidence</h4>
        <p role="status"><strong>{kindLabel}:</strong> {STATUS_MESSAGES[evidence.status]}</p>
      </section>
    )
  }

  const recordCount = evidence.records.length
  const countLabel = evidence.totalRecords > 0
    ? `${recordCount} of ${evidence.totalRecords} records`
    : evidence.rawText ? 'Raw text' : 'No records'
  return (
    <details className="modal-section source-evidence">
      <summary>
        <span>Source evidence</span>
        <span className="tag">{kindLabel}</span>
        <span className="source-evidence-count">{countLabel}</span>
      </summary>
      <p className="source-evidence-caption">
        {evidence.provenance === 'embedded' ? 'Embedded in the ingested artifact' : 'Joined by the ingestion pipeline'}
        {' · '}schema <span className="mono">{evidence.schemaId}</span>
        {evidence.truncated ? ' · preview truncated' : ''}
      </p>
      {recordCount > 0 && evidence.telemetryKind === 'netflow' && <NetFlowTable evidence={evidence} />}
      {recordCount > 0 && evidence.telemetryKind === 'dns' && <DnsTable evidence={evidence} />}
      {recordCount > 0 && (evidence.telemetryKind === 'http_session' || evidence.telemetryKind === 'generic_log') && (
        <StructuredRecords evidence={evidence} />
      )}
      {evidence.rawText && (
        <div className="source-evidence-raw">
          <h5>Raw source text{evidence.rawTextTruncated ? ' (truncated)' : ''}</h5>
          <pre>{evidence.rawText}</pre>
        </div>
      )}
    </details>
  )
}
