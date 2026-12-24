// integrations/<id>.md is edited in Git; this card shows each declared shipped
// integration, whether its file applied, waits or was skipped, and lets a person
// with integrations.install accept the pending ones (#5812). Styled as Declared sources.
import { useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { configApi, type DeclaredIntegration, type DeclaredIntegrations } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { AccessNote, useWriteFailure } from './access'
import { ConfirmDialog, SettingsCard } from '../../shared/ui'
import type { SectionProps } from './types'

const TITLE = 'Declared integrations'
const DESC = 'Shipped integrations switched on or off, with their non-secret settings, in integrations/ of the declared directory. Edited in Git, not here; secrets stay in Settings or the environment.'
const STATE_COLOR: Record<string, string> = { ok: 'var(--good)', rejected: 'var(--poor)', degraded: 'var(--fair)' }
const STATUS: Record<DeclaredIntegration['status'], [string, string]> = {
  applied: ['Applied', 'var(--good)'],
  pending: ['Pending', 'var(--fair)'],
  skipped: ['Skipped', 'var(--poor)'],
}

const rejectedWhy = (r: NonNullable<DeclaredIntegrations['rejected']>) =>
  r.reason.replace(/^integrations revision \S+ rejected: /, '').replace(`${r.file}:${r.line ?? ''}: `, '')
const shown = (v: unknown) => (v === undefined || v === null || v === '' ? '—' : String(v))

/** What accepting a pending file changes, old against new. */
function Change({ pending }: { pending: NonNullable<DeclaredIntegration['pending']> }) {
  return (
    <div className="src-flag">
      <div>
        {pending.kind === 'new' ? 'Not saved here yet' : 'Changes its saved settings'}; it moves where a set credential goes, so it waits for a person.
      </div>
      {pending.enabled_from !== pending.enabled_to && <div>Switch: {pending.enabled_from === null ? '—' : pending.enabled_from ? 'on' : 'off'} → {pending.enabled_to ? 'on' : 'off'}</div>}
      {pending.fields.map((f) => (
        <div key={f.field}>
          <span className="mono">{f.field}</span> <span className="mono">{shown(f.from)}</span> → <span className="mono">{shown(f.to)}</span>
        </div>
      ))}
      {pending.credentials_deleted.length > 0 && (
        <div>
          Accepting deletes the stored <span className="mono">{pending.credentials_deleted.join(', ')}</span>; enter it again after.
        </div>
      )}
    </div>
  )
}

export default function DeclaredIntegrationsCard({
  notify,
  view,
  onChanged,
}: {
  notify: SectionProps['notify']
  /** the section's GET /api/config/integrations/declared read */
  view: DeclaredIntegrations
  /** after an accept, or a 409 that means the revision moved: the section re-reads */
  onChanged: () => void
}) {
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const { can, hasPermission } = useAuth()
  const writeFailure = useWriteFailure()
  // the route checks integrations.install in its body, where the table can't see it
  const canAccept = can('post /api/config/integrations/accept') && hasPermission('integrations.install')
  const pending = view.integrations.filter((i) => i.status === 'pending')

  const accept = () => {
    if (!view.revision || !view.hash) return
    setBusy(true)
    configApi
      .acceptIntegrations({ revision: view.revision, hash: view.hash, integrations: pending.map((i) => i.id) })
      .then(() => notify('ok', `Accepted ${pending.map((i) => i.id).join(', ')} at revision ${view.revision}.`))
      .catch((e) => {
        const moved = (e as { response?: { status?: number } })?.response?.status === 409
        notify('err', moved
          ? `Nothing was accepted: ${errorText(e, 'the declared integrations changed')}. The card now shows the current revision.`
          : writeFailure(e, 'Your role can no longer accept integrations.', 'The pending integrations were not accepted.').text)
      })
      .finally(() => {
        setBusy(false)
        setAsking(false)
        onChanged()
      })
  }

  return (
    <SettingsCard title={TITLE} desc={DESC} wide>
      <div className="text-xs text-tx-3 mb-3 flex flex-col gap-1 [overflow-wrap:anywhere]">
        <div>
          <span className="mono">{view.directory}</span> at revision <span className="mono">{view.revision ?? 'none'}</span>
          {' · '}
          <span style={{ color: STATE_COLOR[view.state] ?? 'var(--tx2)' }}>{view.state === 'ok' ? 'applied' : view.state}</span>
        </div>
        {view.state === 'degraded' && <div style={{ color: 'var(--fair)' }}>{view.reason}</div>}
      </div>
      {view.rejected && (
        <div className="src-rejected" role="status">
          <div>
            Revision <span className="mono">{view.rejected.revision}</span> was rejected; the last good revision still applies.
          </div>
          <div>
            <span className="mono">
              {view.rejected.file}
              {view.rejected.line != null && `:${view.rejected.line}`}
            </span>{' '}
            — {rejectedWhy(view.rejected)}
          </div>
        </div>
      )}
      {pending.length > 0 && (
        <div className="flex flex-wrap items-center gap-2.5 mb-3">
          <span className="text-sm text-tx-2">
            {pending.length === 1 ? 'An integration waits' : `${pending.length} integrations wait`} for a person:{' '}
            <span className="mono">{pending.map((i) => i.id).join(', ')}</span>
          </span>
          {canAccept && (
            <button className="btn" onClick={() => setAsking(true)}>
              Accept
            </button>
          )}
        </div>
      )}
      {view.integrations.length === 0 ? (
        <p className="text-sm text-tx-3">No integration is declared in {view.directory}/integrations.</p>
      ) : (
        <div className="src-stack">
          {view.integrations.map((i) => (
            <div key={i.id} className="src-row">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono text-tx">{i.id}</span>
                <span className="chip" style={{ color: STATUS[i.status][1] }}>{STATUS[i.status][0]}</span>
                <span className="src-meta mono">{i.file}</span>
              </div>
              <dl className="src-facts">
                <dt>Declared</dt>
                <dd>{i.enabled ? 'On' : 'Off'}{i.servers.length > 0 && <> · server <span className="mono">{i.servers.join(', ')}</span></>}</dd>
                {i.instance_of && (
                  <>
                    <dt>Instance of</dt>
                    <dd className="mono">{i.instance_of}</dd>
                  </>
                )}
                <dt>Fields</dt>
                <dd className="mono">
                  {i.fields === null ? <span className="text-tx-3">not set by the file</span> : Object.entries(i.fields).map(([k, v]) => `${k}: ${String(v)}`).join(', ') || '—'}
                </dd>
                {i.not_copied && (
                  <>
                    <dt>Classes</dt>
                    <dd>Not copied from {i.instance_of}: {i.not_copied}. Its tools ask first.</dd>
                  </>
                )}
                {i.accepted && (
                  <>
                    <dt>Accepted</dt>
                    <dd>
                      by {i.accepted.by_name} at revision <span className="mono">{i.accepted.revision}</span>
                      {i.status === 'pending' && ' (an earlier file)'}
                    </dd>
                  </>
                )}
              </dl>
              {i.status === 'skipped' && i.why && <div className="src-flag">Not applied: {i.why}. Retried every poll.</div>}
              {i.pending && <Change pending={i.pending} />}
            </div>
          ))}
        </div>
      )}
      {!canAccept && pending.length > 0 && <AccessNote>Accepting an integration takes access to install integrations.</AccessNote>}
      <ConfirmDialog
        open={asking}
        title={`Accept revision ${view.revision ?? ''}?`}
        width={520}
        body={
          <>
            <p className="mb-2">These integrations apply once accepted:</p>
            <ul className="text-xs mb-2 [overflow-wrap:anywhere]">
              {pending.map((i) => (
                <li key={i.id} className="mb-1">
                  <span className="mono">{i.id}</span>: {i.enabled ? 'on' : 'off'}
                  {!!i.pending?.fields.length && <>, {i.pending.fields.map((f) => f.field).join(', ')}</>}
                  {!!i.pending?.credentials_deleted.length && ' · its stored credentials are deleted'}
                </li>
              ))}
            </ul>
            <p>Your name and the revision go on the audit trail.</p>
          </>
        }
        confirmLabel="Accept"
        busy={busy}
        onConfirm={accept}
        onClose={() => setAsking(false)}
      />
    </SettingsCard>
  )
}
