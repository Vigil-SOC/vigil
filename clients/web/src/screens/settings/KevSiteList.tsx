import { useCallback, useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { kevApi, type KevSiteEntry, type KevSiteSourceKind } from '../../services/api'
import { readFailure, useWriteFailure } from './access'
import { Icon } from '../../shared/icons'
import { utcDayClock } from '../../shared/utc'
import { ConfirmDialog, Field, Select, TextInput } from '../../shared/ui'
import { addedBy, sourceText } from './kevText'
import type { SectionProps } from './types'

const MAX_REASON = 500 // core.kev.MAX_REASON
const KINDS: { value: KevSiteSourceKind; label: string }[] = [
  { value: 'case', label: 'Case' },
  { value: 'finding', label: 'Finding' },
  { value: 'vulnerability record', label: 'Vulnerability record' },
  { value: 'note', label: 'Note' },
]
const when = (iso?: string | null) => (iso ? `${utcDayClock(iso)} UTC` : '')


function Entry({ e, onRemove }: { e: KevSiteEntry; onRemove?: () => void }) {
  return (
    <li className="text-sm text-tx-2 border-b border-line pb-2 last:border-b-0 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-mono text-tx">{e.cve}</span>
        {e.removed && <span className="chip">Removed</span>}
        <span className="grow" />
        {onRemove && (
          <button className="btn ghost" aria-label={`Remove ${e.cve}`} onClick={onRemove}>
            Remove
          </button>
        )}
      </div>
      <div className="text-xs text-tx-3 mt-0.5">
        Added by {addedBy(e)} {when(e.added_at)} · source {sourceText(e.source)}
      </div>
      <div className="text-xs mt-0.5">Why: {e.reason}</div>
      {e.removed && (
        <div className="text-xs text-tx-3 mt-0.5">
          Removed by {e.removed.by ?? 'unknown'} {when(e.removed.at)}. Why: {e.removed.why}
        </div>
      )}
    </li>
  )
}

/** This site's own list: every entry, current and removed, for anyone who reads the card; adding and removing
 * one CVE at a time for those who may (the server checks each). */
export default function KevSiteList({ notify, onChanged }: SectionProps & { onChanged: () => void }) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canAdd = can('post /api/kev/site')
  const canRemove = can('delete /api/kev/site/{cve}')
  const [entries, setEntries] = useState<KevSiteEntry[] | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [cve, setCve] = useState('')
  const [reason, setReason] = useState('')
  const [kind, setKind] = useState<KevSiteSourceKind>('case')
  const [source, setSource] = useState('')
  const [removing, setRemoving] = useState<string | null>(null)
  const [why, setWhy] = useState('')
  const [removeRefused, setRemoveRefused] = useState<string | null>(null)

  const load = useCallback(() => {
    kevApi
      .site()
      .then((res) => (setEntries(res.data), setFailed(null)))
      .catch((e) => setFailed(readFailure(e, 'This site’s list is not shown: your role can’t read it.', 'Could not load This site’s list.').text))
  }, [])
  useEffect(load, [load])

  const write = async (call: () => Promise<unknown>, done: string, fallback: string, onRefused: (t: string) => void) => {
    setBusy(true)
    try {
      await call()
      notify('ok', done)
      load()
      onChanged()
      return true
    } catch (e) {
      const { text } = writeFailure(e, 'Your role can no longer change This site’s list.', fallback)
      onRefused(text)
      notify('err', text)
      return false
    } finally {
      setBusy(false)
    }
  }

  const add = async () => {
    setRefused(null)
    const id = cve.trim().toUpperCase()
    const ok = await write(
      () => kevApi.siteAdd({ cve: id, reason: reason.trim(), source_kind: kind, source: source.trim() }),
      `${id} added to This site’s list.`,
      'The CVE was not added.',
      setRefused,
    )
    if (ok) {
      setCve('')
      setReason('')
      setSource('')
    }
  }

  const current = entries?.filter((e) => !e.removed) ?? []
  const removed = entries?.filter((e) => e.removed) ?? []
  const note = kind === 'note'
  return (
    <div className="mt-5">
      <h4 className="text-sm font-semibold text-tx mb-1">
        This site’s list <span className="text-tx-3 font-normal">{current.length}</span>
      </h4>
      <p className="text-xs text-tx-3 mb-2">
        CVEs this site knows are exploited, one at a time, each with who added it and why. They act as confirmed entries. A person removes one;
        a run never adds back what a person removed.
      </p>
      {failed && <p className="text-xs text-tx-3">{failed}</p>}
      {entries && !entries.length && <p className="text-xs text-tx-3">Nothing has been added yet.</p>}
      {current.length > 0 && (
        <ul className="list-none m-0 p-0 flex flex-col gap-2">
          {current.map((e) => (
            <Entry key={e.cve} e={e} onRemove={canRemove ? () => (setRemoving(e.cve), setWhy(''), setRemoveRefused(null)) : undefined} />
          ))}
        </ul>
      )}
      {removed.length > 0 && (
        <details className="mt-2">
          <summary className="text-xs text-tx-2 cursor-pointer">Removed {removed.length}</summary>
          <ul className="list-none m-0 p-0 mt-2 flex flex-col gap-2">
            {removed.map((e) => (
              <Entry key={e.cve} e={e} />
            ))}
          </ul>
        </details>
      )}
      {canAdd && (
        <div className="kev-site-add">
          <Field label="CVE">
            <TextInput value={cve} placeholder="CVE-2026-12345" spellCheck={false} onChange={(e) => setCve(e.target.value)} />
          </Field>
          <div className="field">
            <span className="field-label">Source</span>
            <Select label="Source kind" value={kind} options={KINDS} onSelect={(v) => setKind(v as KevSiteSourceKind)} />
          </div>
          <Field label={note ? 'Note' : 'Its id'}>
            <TextInput value={source} maxLength={note ? 2000 : 200} onChange={(e) => setSource(e.target.value)} />
          </Field>
          <Field label="Why it is exploited here">
            <TextInput value={reason} maxLength={MAX_REASON} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <button className="btn ghost self-end" disabled={busy || !cve.trim() || !reason.trim() || !source.trim()} onClick={add}>
            <Icon name="plus" size={14} /> Add to the list
          </button>
        </div>
      )}
      {!canAdd && <p className="text-xs text-tx-3 mt-2">Adding to or removing from this list takes access to use Ask Vigil.</p>}
      {refused && (
        <div className="settings-banner err mt-2" role="alert">
          <Icon name="alert" size={14} />
          <span>{refused}</span>
        </div>
      )}
      <ConfirmDialog
        open={!!removing}
        title={`Remove ${removing ?? ''} from This site’s list?`}
        body={
          <>
            <p className="mb-3">It stops acting as a known-exploited entry unless another catalog lists it. A run will not add it back.</p>
            <Field label="Why" error={removeRefused}>
              <textarea className="field-input" rows={3} maxLength={MAX_REASON} value={why} autoFocus onChange={(e) => setWhy(e.target.value)} />
            </Field>
          </>
        }
        confirmLabel="Remove"
        busy={busy}
        confirmDisabled={!why.trim()}
        onConfirm={async () => {
          const id = removing!
          if (await write(() => kevApi.siteRemove(id, why.trim()), `${id} removed from This site’s list.`, 'The CVE was not removed.', setRemoveRefused))
            setRemoving(null)
        }}
        onClose={() => setRemoving(null)}
      />
    </div>
  )
}
