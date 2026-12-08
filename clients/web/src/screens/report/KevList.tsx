import type { Schema } from '../../services/apiTypes'
import { reportStamp } from './stamp'

type KevList = Schema<'KevList'>
type Source = Schema<'KevSourceList'>
type Entry = Schema<'KevEntry'>

function hosts(n: number): string {
  return `${n} ${n === 1 ? 'host' : 'hosts'}`
}

function EntryRow({ entry }: { entry: Entry }) {
  const count = entry.hosts.length
  return (
    <div className="d1-row">
      <p>
        <span className="d1-kev-id">{entry.cve}</span>
        {entry.ransomware ? ' · used in ransomware campaigns (Known)' : ''} · {hosts(count)}
        {entry.state !== 'detected' ? ` · ${entry.state}` : ''}
      </p>
      <details className="d1-facts d1-kev-more">
        <summary>Show {count === 1 ? 'the host' : `the ${count} hosts`}</summary>
        <ul className="d1-kev-hosts">
          {entry.hosts.map((host) => (
            <li key={host.host}>
              <span className="d1-kev-id">{host.host}</span> · short name {host.short_name} · {host.source}
            </li>
          ))}
        </ul>
      </details>
    </div>
  )
}

function SourceList({ source }: { source: Source }) {
  const entries = source.entries ?? []
  const other = source.other ?? []
  return (
    <div className="d1-kev">
      <p className="d1-sub">{source.label}</p>
      {source.not_checked ? (
        // The not-checked reason already carries the unverified label.
        <p className="d1-facts">{source.not_checked}</p>
      ) : (
        <>
          {source.unverified && <p className="d1-facts">{source.unverified[0].toUpperCase() + source.unverified.slice(1)}.</p>}
          <p className="d1-facts">
            Current as of {source.refreshed_at ? reportStamp(source.refreshed_at) : 'its last complete read'}. {source.copy_notes}
          </p>
          <p className="d1-facts">
            {hosts(source.covered ?? 0)} covered.{' '}
            {source.uncovered == null
              ? `Hosts not covered by ${source.label}'s sensor: not counted.`
              : `${hosts(source.uncovered)} not covered by ${source.label}'s sensor.`}
          </p>
          {entries.length > 0 ? (
            <div className="d1-rows">
              {entries.map((entry) => (
                <EntryRow key={entry.cve} entry={entry} />
              ))}
            </div>
          ) : (
            <p className="d1-quiet">No KEV entry detected.</p>
          )}
          {other.length > 0 && (
            <>
              <p className="d1-facts">Not counted as detected, as {source.label} labels them:</p>
              <div className="d1-rows">
                {other.map((entry) => (
                  <EntryRow key={`${entry.cve}-${entry.state}`} entry={entry} />
                ))}
              </div>
            </>
          )}
        </>
      )}
    </div>
  )
}

/** The KEV card's per-entry list and host names, read when viewed. Never on the record. */
export function KevListSection({ list }: { list: KevList | null | undefined }) {
  if (!list) return null
  if (list.needs) {
    return <p className="d1-withheld">The per-entry list and host names are not included. They need {list.needs}.</p>
  }
  return (
    <>
      {(list.sources ?? []).map((source) => (
        <SourceList key={source.source} source={source} />
      ))}
    </>
  )
}
