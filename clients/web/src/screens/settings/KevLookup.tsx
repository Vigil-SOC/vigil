import { useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { kevApi, type KevCveState } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { utcDay, utcDayClock } from '../../shared/utc'
import { TextInput } from '../../shared/ui'
import { addedBy, sourceText } from './kevText'

const LISTED: Record<string, string> = {
  acting: 'Acts: a catalog lists it as confirmed',
  held: 'Held: listed only with another reason, so it is not counted or hunted',
  'not listed': 'No catalog lists it',
}
const when = (iso?: string | null) => (iso ? `${utcDayClock(iso)} UTC` : '')

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="kev-state-part">
      <span className="text-xs font-semibold text-tx-2">{title}</span>
      <div className="text-xs text-tx-2 flex flex-col gap-0.5 [overflow-wrap:anywhere]">{children}</div>
    </div>
  )
}

/** One CVE's state as the server reads it: catalogs, hosts per source (or why a source was not checked),
 * rule and hunt. Rendered as returned; a source not read never reads as no hosts. */
function State({ s }: { s: KevCveState }) {
  return (
    <div className="kev-state">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <span className="font-mono text-sm text-tx">{s.cve}</span>
        <span className="text-xs text-tx-2">{LISTED[s.listed] ?? s.listed}</span>
      </div>
      <Part title="Catalogs">
        {s.catalogs.length ? s.catalogs.map((c) => <span key={c.name}>{`${c.name} · ${c.status}${c.date ? ` · ${utcDay(c.date)}` : ''}`}</span>) : <span>None</span>}
        {s.this_site && (
          <span>
            This site: added by {addedBy(s.this_site)} {when(s.this_site.added_at)} · source {sourceText(s.this_site.source)} · why: {s.this_site.reason}
            {s.this_site.removed && ` · removed by ${s.this_site.removed.by ?? 'unknown'} ${when(s.this_site.removed.at)}, why: ${s.this_site.removed.why}`}
          </span>
        )}
      </Part>
      <Part title="Hosts">
        {s.no_source && <span>{s.no_source}</span>}
        {s.sources.map((src) => (
          <span key={src.source}>
            <span className="text-tx">{src.label}</span>
            {': '}
            {src.not_checked ??
              `${src.hosts ?? 0} ${src.hosts === 1 ? 'host' : 'hosts'}${src.set_aside ? `, ${src.set_aside} set aside by the vendor` : ''} · read ${when(src.read_at)}`}
            {src.host_names?.length ? ` · ${src.host_names.join(', ')}` : ''}
            {src.set_aside_hosts?.length ? ` · set aside: ${src.set_aside_hosts.map((h) => `${h.host} (${h.state.replace(/_/g, ' ')})`).join(', ')}` : ''}
            {src.unverified && <span className="text-tx-3"> · {src.unverified}</span>}
          </span>
        ))}
        {s.needs && <span className="text-tx-3">Counts only: host names take access to read findings.</span>}
      </Part>
      <Part title="Rule">
        <span>{s.rule.not_checked ?? (s.rule.named ? 'A working rule names it' : 'No working rule names it')}</span>
      </Part>
      <Part title="Hunt">
        {s.hunt.not_checked && <span>{s.hunt.not_checked}</span>}
        {s.hunt.by_reason &&
          Object.entries(s.hunt.by_reason).map(([reason, n]) => (
            <span key={reason}>
              {n} {n === 1 ? 'host' : 'hosts'}: {reason}
            </span>
          ))}
        {s.hunt.hosts?.map((h) => (
          <span key={h.host}>
            <span className="text-tx">{h.host}</span>: {h.state}
            {h.result && (
              <>
                {' · '}
                {h.result.link ? <Link to={h.result.link}>{h.result.outcome}</Link> : h.result.outcome}
              </>
            )}
          </span>
        ))}
      </Part>
    </div>
  )
}

/** Look up one CVE's known-exploited state (GET /api/kev/cves/{cve}). */
export default function KevLookup() {
  const { can } = useAuth()
  const canLookup = can('get /api/kev/cves/{cve}')
  const [cve, setCve] = useState('')
  const [busy, setBusy] = useState(false)
  const [state, setState] = useState<KevCveState | null>(null)
  const [failed, setFailed] = useState<string | null>(null)

  const look = async () => {
    setBusy(true)
    setFailed(null)
    try {
      setState((await kevApi.cve(cve.trim().toUpperCase())).data)
    } catch (e) {
      setState(null)
      setFailed(errorText(e, 'Could not read that CVE’s state.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mt-5">
      <h4 className="text-sm font-semibold text-tx mb-1">Look up a CVE</h4>
      {!canLookup ? (
        <p className="text-xs text-tx-3">Looking up a CVE’s state takes access to use Ask Vigil.</p>
      ) : (
        <>
          <p className="text-xs text-tx-3 mb-2">Which catalogs list it, the hosts carrying it per source, whether a working rule names it, and its hunt.</p>
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (cve.trim()) look()
            }}
          >
            <TextInput className="kev-lookup-input" value={cve} placeholder="CVE-2026-12345" spellCheck={false} aria-label="CVE ID" onChange={(e) => setCve(e.target.value)} />
            <button type="submit" className="btn ghost" disabled={busy || !cve.trim()}>
              <Icon name="search" size={14} /> {busy ? 'Reading…' : 'Look up'}
            </button>
          </form>
          {failed && (
            <div className="settings-banner err mt-2" role="alert">
              <Icon name="alert" size={14} />
              <span>{failed}</span>
            </div>
          )}
          {state && <State s={state} />}
        </>
      )}
    </div>
  )
}
