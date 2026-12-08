import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { kevApi, type KevStatus } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { utcDay, utcDayClock } from '../../shared/utc'
import { ConfirmDialog, SettingsCard, Toggle } from '../../shared/ui'
import type { SectionProps } from './types'

const count = (n: number) => n.toLocaleString('en-US')
const ARRIVED: Record<string, string> = { shipped: 'Shipped with Vigil', uploaded: 'Uploaded', downloaded: 'Downloaded from CISA' }
const OUTCOME: Record<string, string> = {
  replaced: 'took a newer release',
  current: 'Vigil already held that release',
  refused: 'refused',
  failed: 'failed',
}

/** Settings › Data & uploads: Vigil's copy of CISA's Known Exploited Vulnerabilities catalog (/api/kev).
 * Read-only without platform.write. */
export default function KevCard({ notify }: SectionProps) {
  const { hasPermission } = useAuth()
  const canEdit = hasPermission('platform.write')
  const [status, setStatus] = useState<KevStatus | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmReturn, setConfirmReturn] = useState(false)
  const file = useRef<HTMLInputElement>(null)

  const load = useCallback(() => {
    setFailed(null)
    kevApi.get().then((res) => setStatus(res.data)).catch((e) => setFailed(errorText(e, 'Could not load the KEV catalog.')))
  }, [])
  useEffect(load, [load])

  const run = async (call: () => Promise<{ data: KevStatus }>, done: (s: KevStatus) => string, fallback: string) => {
    setBusy(true)
    setRefused(null)
    try {
      const res = await call()
      setStatus(res.data)
      notify('ok', done(res.data))
    } catch (e) {
      const reason = errorText(e, fallback)
      setRefused(reason)
      notify('err', reason)
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }

  const choose = (picked?: File) =>
    picked &&
    run(() => kevApi.upload(picked), (s) => `Now using the release of ${utcDay(s.date_released)} (${count(s.count)} entries).`, 'The file was not accepted.')

  const download = status?.download
  // A shipped copy with a stamp is one someone returned to.
  const arrival = status
    ? (status.arrived === 'shipped' && status.arrived_at ? 'Shipped with Vigil · returned to it' : ARRIVED[status.arrived] ?? status.arrived) +
      (status.arrived_by && status.arrived !== 'downloaded' ? ` by ${status.arrived_by}` : '') +
      (status.arrived_at ? ` ${utcDayClock(status.arrived_at)} UTC` : '')
    : ''
  return (
    <SettingsCard
      title="Known exploited vulnerabilities"
      desc="Vigil’s dated copy of CISA’s Known Exploited Vulnerabilities catalog. A copy ships with each release; upload a newer one, or let Vigil download it daily."
    >
      {failed && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed}</span>
        </div>
      )}
      {status?.stale_text && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{status.stale_text}. {canEdit ? 'Upload a newer catalog or switch the daily download on.' : ''}</span>
        </div>
      )}
      <div className="lim-row">
        <span className="lim-row-title">
          Catalog in use
          <span>
            CISA’s <code>known_exploited_vulnerabilities.json</code>, as downloaded. Vigil keeps each entry’s CVE ID, date added and
            ransomware use, and accepts only a newer, well-formed release. Each change is on the audit trail with its counts and SHA-256.
          </span>
        </span>
        <span className="lim-row-tag">{status ? `Released ${utcDay(status.date_released)} · ${status.age_days} days old` : 'Loading…'}</span>
        <span className="lim-row-ctl flex items-center gap-2">
          <input ref={file} type="file" hidden accept=".json,application/json" aria-label="KEV catalog file" onChange={(e) => choose(e.target.files?.[0])} />
          <button className="btn ghost" disabled={busy || !status || !canEdit} onClick={() => file.current?.click()}>
            <Icon name="upload" size={14} /> {busy ? 'Working…' : 'Upload a catalog'}
          </button>
        </span>
      </div>
      {status && (
        <p className="text-xs text-tx-3 mt-1 break-words">
          {count(status.count)} entries · {arrival}
          {status.removed != null ? ` · this copy removed ${count(status.removed)} ${status.removed === 1 ? 'entry' : 'entries'}` : ''}
          {' · '}SHA-256 <span className="font-mono">{status.sha256.slice(0, 12)}</span>
        </p>
      )}
      {refused && (
        <div className="settings-banner err mt-2" role="alert">
          <Icon name="alert" size={14} />
          <span>{refused}</span>
        </div>
      )}
      {status && status.arrived !== 'shipped' && (
        <div className="lim-row mt-3">
          <span className="lim-row-title">
            Return to the shipped copy
            <span>Drop the {status.arrived} copy and use the one this release of Vigil ships with.</span>
          </span>
          <span className="lim-row-tag">Shipped: released {utcDay(status.shipped_date_released)}</span>
          <span className="lim-row-ctl">
            <button className="btn ghost" disabled={busy || !canEdit} onClick={() => setConfirmReturn(true)}>
              Return to shipped
            </button>
          </span>
        </div>
      )}
      {status && (
        <div className="lim-row mt-3">
          <span className="lim-row-title">
            Download daily from CISA
            <span>
              Off by default. Once a day Vigil fetches CISA’s feed over HTTPS and takes it when it is a newer release. Nothing else leaves the
              host.
            </span>
          </span>
          <span className="lim-row-tag">
            {download?.set_by && download.set_at
              ? `Switched ${download.enabled ? 'on' : 'off'} by ${download.set_by} ${utcDayClock(download.set_at)} UTC. `
              : ''}
            {download?.checked_at
              ? `Last check ${utcDayClock(download.checked_at)} UTC: ${OUTCOME[download.outcome ?? ''] ?? download.outcome}${download.error ? ` (${download.error})` : ''}.`
              : ''}
          </span>
          <span className="lim-row-ctl flex justify-end">
            <Toggle
              label="Download daily from CISA"
              checked={!!download?.enabled}
              disabled={busy || !canEdit}
              onChange={(on) =>
                run(() => kevApi.setDownload(on), () => `Daily download switched ${on ? 'on' : 'off'}.`, 'The download switch was not saved.')
              }
            />
          </span>
        </div>
      )}
      {!canEdit && <p className="text-xs text-tx-3 mt-2">Changing the catalog needs the platform.write permission.</p>}
      <ConfirmDialog
        open={confirmReturn}
        title="Return to the shipped copy?"
        body={`Vigil will use the catalog released ${utcDay(status?.shipped_date_released)} that ships with it. The change is on the audit trail.`}
        confirmLabel="Return to shipped"
        busy={busy}
        onConfirm={async () => {
          await run(kevApi.returnToShipped, (s) => `Now using the shipped copy (${count(s.count)} entries).`, 'Could not return to the shipped copy.')
          setConfirmReturn(false)
        }}
        onClose={() => setConfirmReturn(false)}
      />
    </SettingsCard>
  )
}
