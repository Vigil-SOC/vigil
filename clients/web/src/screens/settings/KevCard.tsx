import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { kevApi, type KevStatus } from '../../services/api'
import { AccessNote, readFailure, useWriteFailure } from './access'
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
 * Each control shows only when its route allows it; otherwise its value reads as plain text. */
export default function KevCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canUpload = can('post /api/kev')
  const canReturn = can('delete /api/kev')
  const canDownload = can('put /api/kev/download')
  const [status, setStatus] = useState<KevStatus | null>(null)
  const [failed, setFailed] = useState<{ text: string; refused: boolean } | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmReturn, setConfirmReturn] = useState(false)
  const file = useRef<HTMLInputElement>(null)

  const load = useCallback(() => {
    setFailed(null)
    kevApi.get().then((res) => setStatus(res.data)).catch((e) => setFailed(readFailure(e, 'The catalog in use is not shown: your role can’t read it.', 'Could not load the KEV catalog.')))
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
      // a missing permission re-reads the person, so the control that sent it goes
      const { text } = writeFailure(e, 'Your role can no longer change the KEV catalog.', fallback)
      setRefused(text)
      notify('err', text)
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
      {failed?.refused && <p className="text-sm text-tx-3 mb-3">{failed.text}</p>}
      {failed && !failed.refused && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed.text}</span>
        </div>
      )}
      {status?.stale_text && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{status.stale_text}. {canUpload && canDownload ? 'Upload a newer catalog or switch the daily download on.' : canUpload ? 'Upload a newer catalog.' : ''}</span>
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
        <span className="lim-row-tag">{status ? `Released ${utcDay(status.date_released)} · ${status.age_days} days old` : failed ? '' : 'Loading…'}</span>
        <span className="lim-row-ctl flex items-center gap-2">
          <input ref={file} type="file" hidden accept=".json,application/json" aria-label="KEV catalog file" onChange={(e) => choose(e.target.files?.[0])} />
          {canUpload && (
            <button className="btn ghost" disabled={busy || !status} onClick={() => file.current?.click()}>
              <Icon name="upload" size={14} /> {busy ? 'Working…' : 'Upload a catalog'}
            </button>
          )}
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
      {status && status.arrived !== 'shipped' && canReturn && (
        <div className="lim-row mt-3">
          <span className="lim-row-title">
            Return to the shipped copy
            <span>Drop the {status.arrived} copy and use the one this release of Vigil ships with.</span>
          </span>
          <span className="lim-row-tag">Shipped: released {utcDay(status.shipped_date_released)}</span>
          <span className="lim-row-ctl">
            <button className="btn ghost" disabled={busy} onClick={() => setConfirmReturn(true)}>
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
            {canDownload ? (
              <Toggle
                label="Download daily from CISA"
                checked={!!download?.enabled}
                disabled={busy}
                onChange={(on) =>
                  run(() => kevApi.setDownload(on), () => `Daily download switched ${on ? 'on' : 'off'}.`, 'The download switch was not saved.')
                }
              />
            ) : (
              <span className="text-sm text-tx-2">{download?.enabled ? 'On' : 'Off'}</span>
            )}
          </span>
        </div>
      )}
      {status && (!canUpload || !canReturn || !canDownload) && <AccessNote>Changing the catalog takes access to change platform settings.</AccessNote>}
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
