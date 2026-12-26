import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { kevApi, type KevCatalog, type KevStatus } from '../../services/api'
import { AccessNote, readFailure, useWriteFailure } from './access'
import { Icon } from '../../shared/icons'
import { utcDay, utcDayClock } from '../../shared/utc'
import { ConfirmDialog, Field, Popup, SettingsCard, TextInput, Toggle } from '../../shared/ui'
import KevSiteList from './KevSiteList'
import KevLookup from './KevLookup'
import KevWorth from './KevWorth'
import type { SectionProps } from './types'

const count = (n: number) => n.toLocaleString('en-US')
const CISA = 'CISA KEV'
const SITE = 'This site'
const OUTCOME: Record<string, string> = {
  replaced: 'took a newer copy',
  current: 'Vigil already held that copy',
  refused: 'refused',
  failed: 'failed',
}
const FORMAT: Record<string, string> = { cisa: 'CISA-shaped', 'bcp-07': 'BCP-07' }
// The one client-side check on an address: say why the server will refuse it.
const HTTPS_WHY = 'Vigil downloads only over https://, so this address will be refused.'
const httpsWhy = (url: string) => (url.trim() && !/^https:\/\/[^/\s]/i.test(url.trim()) ? HTTPS_WHY : null)
const when = (iso?: string | null) => (iso ? `${utcDayClock(iso)} UTC` : '')

function arrival(c: KevCatalog) {
  const by = c.arrived_by && c.arrived !== 'downloaded' ? ` by ${c.arrived_by}` : ''
  const at = c.arrived_at ? ` ${when(c.arrived_at)}` : ''
  switch (c.arrived) {
    case 'shipped':
      // A shipped copy with a stamp is one someone returned to.
      return c.arrived_at ? `Shipped with Vigil · returned to it${by}${at}` : 'Shipped with Vigil'
    case 'uploaded':
      return `Uploaded${by}${at}`
    case 'downloaded':
      return `Downloaded from its address${at}`
    case 'added':
      return `Last changed${by}${at}`
    default:
      return 'No copy held yet'
  }
}

/** An address with its inline https:// flag; Save sends it as typed, so a refusal shows the server's reason. */
function AddressField({
  name,
  current,
  busy,
  onSave,
  onReset,
}: {
  name: string
  current?: string | null
  busy: boolean
  onSave: (url: string) => void
  onReset?: () => void
}) {
  const [value, setValue] = useState(current ?? '')
  useEffect(() => setValue(current ?? ''), [current])
  const typed = value.trim()
  return (
    <div className="kev-address">
      <Field label="Address" error={httpsWhy(value)}>
        <TextInput
          value={value}
          spellCheck={false}
          placeholder="https://"
          aria-label={`${name} download address`}
          onChange={(e) => setValue(e.target.value)}
        />
      </Field>
      <div className="flex flex-wrap gap-2">
        <button className="btn ghost" disabled={busy || !typed || typed === current} onClick={() => onSave(typed)}>
          Save address
        </button>
        {onReset && (
          <button className="btn ghost" disabled={busy} onClick={onReset}>
            Reset to CISA’s
          </button>
        )}
      </div>
    </div>
  )
}

/** Settings › Data & uploads: Vigil's known-exploited catalogs (/api/kev): CISA's, those added beside it, and
 * This site's own list, with one CVE's state. Each control shows only when its route allows it; otherwise its
 * value reads as plain text. */
export default function KevCard({ notify }: SectionProps) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canWrite = can('post /api/kev/catalogs')
  const [status, setStatus] = useState<KevStatus | null>(null)
  const [failed, setFailed] = useState<{ text: string; refused: boolean } | null>(null)
  // The last refused change, under the catalog (or the add form) that sent it.
  const [refused, setRefused] = useState<{ where: string; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmReturn, setConfirmReturn] = useState(false)
  const [removing, setRemoving] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  // Whose file the hidden picker is choosing for.
  const [picking, setPicking] = useState<string | null>(null)
  const file = useRef<HTMLInputElement>(null)

  const load = useCallback(() => {
    setFailed(null)
    kevApi
      .get()
      .then((res) => setStatus(res.data))
      .catch((e) => setFailed(readFailure(e, 'The catalogs are not shown: your role can’t read them.', 'Could not load the known-exploited catalogs.')))
  }, [])
  useEffect(load, [load])

  const run = async (where: string, call: () => Promise<{ data: KevStatus }>, done: (s: KevStatus) => string, fallback: string) => {
    setBusy(true)
    setRefused(null)
    try {
      const res = await call()
      setStatus(res.data)
      notify('ok', done(res.data))
      return true
    } catch (e) {
      // a missing permission re-reads the person, so the control that sent it goes
      const { text } = writeFailure(e, 'Your role can no longer change the known-exploited catalogs.', fallback)
      setRefused({ where, text })
      notify('err', text)
      return false
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }

  const choose = (picked?: File) => {
    const name = picking
    setPicking(null)
    if (!picked || !name) return
    if (name === CISA)
      return run(CISA, () => kevApi.upload(picked), (s) => `CISA KEV now uses the release of ${utcDay(s.date_released)} (${count(s.count)} entries).`, 'The file was not accepted.')
    run(name, () => kevApi.replaceCatalog(name, picked), () => `${name} now holds the new file.`, 'The file was not accepted.')
  }
  const pick = (name: string) => {
    setPicking(name)
    file.current?.click()
  }

  const catalogs = status?.catalogs ?? []
  const Refusal = ({ where }: { where: string }) =>
    refused?.where === where ? (
      <div className="settings-banner err mt-2" role="alert">
        <Icon name="alert" size={14} />
        <span>{refused.text}</span>
      </div>
    ) : null

  const row = (c: KevCatalog) => {
    const cisa = c.name === CISA
    const site = c.name === SITE
    const d = c.download
    return (
      <div key={c.name} className="kev-cat">
        <div className="kev-cat-head">
          <span className="text-sm font-semibold text-tx [overflow-wrap:anywhere]">{c.name}</span>
          {c.format && <span className="chip">{site ? 'One CVE at a time' : FORMAT[c.format] ?? c.format}</span>}
          {c.stale && (
            <span className="chip" style={{ color: 'var(--poor)', borderColor: 'var(--poor)' }}>
              Stale
            </span>
          )}
          <span className="grow" />
          {canWrite && !site && (
            <span className="flex flex-wrap gap-2">
              <button className="btn ghost" disabled={busy} aria-label={`${cisa ? 'Upload a newer release of' : 'Replace the file of'} ${c.name}`} onClick={() => pick(c.name)}>
                <Icon name="upload" size={14} /> {cisa ? 'Upload a newer release' : 'Replace the file'}
              </button>
              {cisa && status?.arrived !== 'shipped' && (
                <button className="btn ghost" disabled={busy} onClick={() => setConfirmReturn(true)}>
                  Return to shipped
                </button>
              )}
              {!cisa && (
                <button className="btn ghost" disabled={busy} aria-label={`Remove ${c.name}`} onClick={() => setRemoving(c.name)}>
                  Remove
                </button>
              )}
            </span>
          )}
        </div>
        <p className="text-xs text-tx-3 mt-1 break-words">
          {arrival(c)}
          {c.date && ` · ${cisa || c.format === 'cisa' ? 'Released' : 'Dated'} ${utcDay(c.date)}`}
          {c.newest && ` · newest entry ${utcDay(c.newest)}`}
          {cisa && status && ` · SHA-256 `}
          {cisa && status && <span className="font-mono">{status.sha256.slice(0, 12)}</span>}
        </p>
        <p className="text-xs text-tx-2 mt-0.5 break-words">
          <span className="font-mono">{count(c.acting)}</span> acting · <span className="font-mono">{count(c.held)}</span> held ·{' '}
          <span className="font-mono">{count(c.withdrawn)}</span> withdrawn · <span className="font-mono">{count(c.unmatchable)}</span> unmatchable
          {cisa && status?.removed != null && ` · this copy removed ${count(status.removed)} ${status.removed === 1 ? 'entry' : 'entries'}`}
          {c.site && ` · added by people ${count(c.site.adds_by_people ?? 0)}, by runs ${count(c.site.adds_by_agents ?? 0)} · removed ${count(c.site.removed ?? 0)}`}
        </p>
        {c.stale_text && (
          <p className="text-xs mt-1" style={{ color: 'var(--poor)' }}>
            {c.stale_text}.
          </p>
        )}
        {site ? (
          <p className="text-xs text-tx-3 mt-1">Takes one CVE at a time, below: it has no file, address or download.</p>
        ) : (
          <div className="kev-cat-body">
            {canWrite ? (
              <AddressField
                name={c.name}
                current={c.url}
                busy={busy}
                onSave={(url) =>
                  run(c.name, () => (cisa ? kevApi.setAddress(url) : kevApi.setCatalogAddress(c.name, url)), () => `${c.name} now downloads from ${url}.`, 'The address was not saved.')
                }
                onReset={cisa ? () => run(CISA, kevApi.resetAddress, () => 'CISA KEV downloads from CISA’s feed again.', 'The address was not reset.') : undefined}
              />
            ) : (
              <p className="text-xs text-tx-2 [overflow-wrap:anywhere]">
                Address: <span className="font-mono">{c.url ?? 'none'}</span>
              </p>
            )}
            <div className="kev-download">
              {canWrite ? (
                <Toggle
                  label={`Download ${c.name} daily`}
                  checked={!!d.enabled}
                  disabled={busy}
                  onChange={(on) =>
                    run(
                      c.name,
                      () => (cisa ? kevApi.setDownload(on) : kevApi.setCatalogDownload(c.name, on)),
                      () => `${c.name}’s daily download switched ${on ? 'on' : 'off'}.`,
                      'The download switch was not saved.',
                    )
                  }
                />
              ) : null}
              <span className="text-xs text-tx-3 break-words">
                Daily download{canWrite ? '' : d.enabled ? ': on' : ': off'}{d.set_by && d.set_at ? ` · switched ${d.enabled ? 'on' : 'off'} by ${d.set_by} ${when(d.set_at)}` : ''}
                {d.checked_at
                  ? ` · last check ${when(d.checked_at)}: ${OUTCOME[d.outcome ?? ''] ?? d.outcome}${d.error ? ` (${d.error})` : ''}`
                  : ' · not checked yet'}
              </span>
            </div>
          </div>
        )}
        <Refusal where={c.name} />
      </div>
    )
  }

  return (
    <SettingsCard
      title="Known exploited vulnerabilities"
      desc="The catalogs Vigil reads known-exploited CVEs from: CISA’s, any added beside it, and this site’s own list. A copy of CISA’s ships with each release."
      actions={
        canWrite && status ? (
          <button className="btn ghost" disabled={busy} onClick={() => setAdding(true)}>
            <Icon name="plus" size={14} /> Add a catalog
          </button>
        ) : undefined
      }
    >
      {failed?.refused && <p className="text-sm text-tx-3 mb-3">{failed.text}</p>}
      {failed && !failed.refused && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{failed.text}</span>
        </div>
      )}
      {!status && !failed && <p className="text-sm text-tx-3">Loading…</p>}
      <input ref={file} type="file" hidden accept=".json,application/json" aria-label="Catalog file" onChange={(e) => choose(e.target.files?.[0])} />
      {status && (
        <>
          <h4 className="text-sm font-semibold text-tx mb-1">
            Catalogs <span className="text-tx-3 font-normal">{catalogs.length}</span>
          </h4>
          <p className="text-xs text-tx-3 mb-2">
            Each change is on the audit trail with its counts. A CISA-shaped file is taken only when it is a newer release; a BCP-07 set
            replaces the one held.
          </p>
          <div>{catalogs.map(row)}</div>
          {!canWrite && <AccessNote>Changing the catalogs takes access to change platform settings.</AccessNote>}
        </>
      )}
      {/* Their own reads: shown unless the person can't read the card at all */}
      {(status || (failed && !failed.refused)) && (
        <>
          <KevSiteList notify={notify} onChanged={load} />
          <KevWorth reload={status} />
          <KevLookup />
        </>
      )}
      <AddCatalog
        open={adding}
        busy={busy}
        refused={refused?.where === '+add' ? refused.text : null}
        onClose={() => {
          setAdding(false)
          if (refused?.where === '+add') setRefused(null)
        }}
        onAdd={async (name, picked, url) => {
          if (await run('+add', () => kevApi.addCatalog(name, picked, url), () => `${name} added.`, 'The catalog was not added.')) setAdding(false)
        }}
      />
      <ConfirmDialog
        open={!!removing}
        title={`Remove ${removing ?? ''}?`}
        body={`Its entries leave the merged copy every consumer reads, unless another catalog lists them. The removal is on the audit trail.`}
        confirmLabel="Remove"
        busy={busy}
        onConfirm={async () => {
          const name = removing!
          await run(name, () => kevApi.removeCatalog(name), () => `${name} removed.`, 'The catalog was not removed.')
          setRemoving(null)
        }}
        onClose={() => setRemoving(null)}
      />
      <ConfirmDialog
        open={confirmReturn}
        title="Return to the shipped copy?"
        body={`Vigil will use the CISA catalog released ${utcDay(status?.shipped_date_released)} that ships with it. The change is on the audit trail.`}
        confirmLabel="Return to shipped"
        busy={busy}
        onConfirm={async () => {
          await run(CISA, kevApi.returnToShipped, (s) => `CISA KEV now uses the shipped copy (${count(s.count)} entries).`, 'Could not return to the shipped copy.')
          setConfirmReturn(false)
        }}
        onClose={() => setConfirmReturn(false)}
      />
    </SettingsCard>
  )
}

/** A new catalog: a name, and a file, an address or both. The name is never changed afterwards. */
function AddCatalog({
  open,
  busy,
  refused,
  onClose,
  onAdd,
}: {
  open: boolean
  busy: boolean
  refused: string | null
  onClose: () => void
  onAdd: (name: string, file: File | null, url: string) => void
}) {
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [picked, setPicked] = useState<File | null>(null)
  const input = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (open) {
      setName('')
      setUrl('')
      setPicked(null)
    }
  }, [open])
  const ready = name.trim() && (picked || url.trim())
  return (
    <Popup open={open} onClose={onClose} title="Add a catalog" width={480}>
      <div className="flex flex-col gap-3">
        <Field label="Name" hint="Unique, and never changed afterwards. “CISA KEV” and “This site” are taken.">
          <TextInput value={name} maxLength={64} autoFocus onChange={(e) => setName(e.target.value)} />
        </Field>
        <div className="field">
          <span className="field-label">File</span>
          <div className="flex flex-wrap items-center gap-2">
            <input ref={input} type="file" hidden accept=".json,application/json" aria-label="New catalog file" onChange={(e) => setPicked(e.target.files?.[0] ?? null)} />
            <button className="btn ghost" disabled={busy} onClick={() => input.current?.click()}>
              <Icon name="upload" size={14} /> {picked ? 'Choose another' : 'Choose a file'}
            </button>
            <span className="text-xs text-tx-2 [overflow-wrap:anywhere]">{picked?.name ?? 'A CISA-shaped catalog or a set of BCP-07 assertions.'}</span>
          </div>
        </div>
        <Field label="Address" hint="Where its daily download reads from. Switch the download on once it is added." error={httpsWhy(url)}>
          <TextInput value={url} spellCheck={false} placeholder="https://" onChange={(e) => setUrl(e.target.value)} />
        </Field>
        {refused && (
          <div className="settings-banner err" role="alert">
            <Icon name="alert" size={14} />
            <span>{refused}</span>
          </div>
        )}
      </div>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button className="btn primary" disabled={busy || !ready} onClick={() => onAdd(name.trim(), picked, url.trim())}>
          {busy ? 'Working…' : 'Add catalog'}
        </button>
      </div>
    </Popup>
  )
}
