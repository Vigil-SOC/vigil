// A remote MCP server that signs in with OAuth (#6679): its grant's status, and
// Connect / Disconnect for a person with integrations.write. Mounted on the
// Declared sources card and in an integration's details drawer.
import { useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { mcpApi, type ServerOAuth } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import { AccessNote, useWriteFailure } from './access'
import { ConfirmDialog, PasswordInput } from '../../shared/ui'
import { UtcTime } from '../../shared/UtcTime'
import type { SectionProps } from './types'

/** What the callback put in the query: ?mcp_oauth=connected|failed&server=&reason= */
export interface OAuthOutcome {
  server: string
  ok: boolean
  reason: string | null
}

const STATE: Record<ServerOAuth['state'], [string, string]> = {
  connected: ['Connected', 'var(--good)'],
  not_connected: ['Not connected', 'var(--fair)'],
  refused: ['Refused', 'var(--poor)'],
}

export default function OAuthSignIn({ server, outcome, notify, onChanged }: {
  server: string
  /** the callback's result for this server, shown once on its block */
  outcome?: OAuthOutcome | null
  notify: SectionProps['notify']
  /** after a Disconnect: the section re-reads servers and health */
  onChanged?: () => void
}) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canConnect = can('post /api/mcp/servers/{server_name}/oauth/connect')
  const canDisconnect = can('delete /api/mcp/servers/{server_name}/oauth')
  // a Connect refused for a missing permission: the form and the typed client stay, without Connect
  const [refused, setRefused] = useState<string | null>(null)
  const [status, setStatus] = useState<ServerOAuth | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [clientId, setClientId] = useState('')
  const [clientSecret, setClientSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [asking, setAsking] = useState(false)

  useEffect(() => {
    let live = true
    mcpApi.getServerOAuth(server).then(
      (r) => {
        if (!live) return
        setStatus(r.data)
        setFailed(null)
      },
      (e) => live && setFailed(refusalOf(e) === 'permission' ? 'Its sign-in is not shown: your role can’t read it.' : `Could not read its sign-in: ${errorText(e, 'the request failed')}`),
    )
    return () => {
      live = false
    }
  }, [server, reloadKey, outcome])

  const connect = async () => {
    setBusy(true)
    try {
      // the server reads a secret only beside a client ID; without one it reuses the saved client
      const id = clientId.trim()
      const body = id ? { client_id: id, client_secret: clientSecret.trim() || undefined } : {}
      const { data } = await mcpApi.connectServerOAuth(server, body)
      // same tab: the binding cookie was set on this response
      window.location.assign(data.authorization_url)
    } catch (e) {
      const failure = writeFailure(e, `Your role can no longer connect ${server}.`, `${server}: the sign-in did not start.`)
      if (failure.refused) setRefused(failure.text)
      notify('err', failure.text)
      setBusy(false)
    }
  }

  const disconnect = async () => {
    setBusy(true)
    try {
      const { data } = await mcpApi.disconnectServerOAuth(server)
      notify('ok', `${server}: disconnected. ${data.revoked ? 'The server revoked the grant.' : 'The grant is deleted here; the server was not asked to revoke it.'} Reads wait until an admin connects it again.`)
      setReloadKey((k) => k + 1)
      onChanged?.()
    } catch (e) {
      notify('err', writeFailure(e, `Your role can no longer disconnect ${server}.`, `${server}: not disconnected.`).text)
    } finally {
      setBusy(false)
      setAsking(false)
    }
  }

  if (failed) return <div className="src-meta">{failed}</div>
  if (!status) return <div className="src-meta">Reading its sign-in…</div>

  const [label, color] = STATE[status.state]
  const connected = status.state === 'connected'
  const client = status.client
  // a "signed in" line goes once the grant it reported is gone (a Disconnect since)
  const said = outcome && !(outcome.ok && !connected) ? outcome : null
  return (
    <div className="flex flex-col gap-2 min-w-0">
      {said && (
        <div className="src-meta" role="status" style={{ color: said.ok ? 'var(--good)' : 'var(--poor)' }}>
          {said.ok ? 'Signed in. Vigil reads it with this grant from now on.' : `The sign-in did not complete: ${said.reason ?? 'no reason was given'}. Nothing was changed.`}
        </div>
      )}
      <dl className="int-detail-kv">
        <dt>State</dt>
        <dd>
          <span className="chip" style={{ color }}>{label}</span>
        </dd>
        {connected ? (
          <>
            <dt>Granted by</dt>
            <dd>{status.granted_by ?? '—'}</dd>
            <dt>Granted</dt>
            <dd><UtcTime at={status.granted_at} utc /></dd>
            <dt>Scopes</dt>
            <dd className="mono">{status.scopes || '—'}</dd>
            <dt>Last renewal</dt>
            <dd><UtcTime at={status.renewed_at} utc fallback="Not renewed yet" /></dd>
          </>
        ) : (
          <>
            <dt>Why</dt>
            <dd className={status.state === 'refused' ? 'poor' : undefined}>{status.reason ?? '—'}</dd>
            {status.refused && (
              <>
                <dt>Refused</dt>
                <dd>
                  <UtcTime at={status.refused.at} utc /> · {status.refused.reason}
                </dd>
              </>
            )}
          </>
        )}
        {client && (
          <>
            <dt>Client</dt>
            <dd>
              <span className="mono">{client.client_id ?? '—'}</span>
              <span className="text-tx-3">
                {' · '}{client.from === 'admin' ? 'entered by an admin' : 'from dynamic registration'}
                {client.has_secret && ' · secret set'}
              </span>
            </dd>
          </>
        )}
        {status.redirect_refused && (
          <>
            <dt>Connect</dt>
            <dd className="poor">{status.redirect_refused}</dd>
          </>
        )}
      </dl>
      {!connected && status.pending && <div className="src-meta">A sign-in was started and has not come back yet.</div>}
      {canDisconnect && connected && (
        <div>
          <button type="button" className="btn" disabled={busy} onClick={() => setAsking(true)}>
            Disconnect
          </button>
        </div>
      )}
      {(canConnect || refused) && !connected && (
        <form
          className="flex flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void connect()
          }}
        >
          <div className="src-fields">
            <label className="field">
              <span className="field-label">Client ID (optional)</span>
              <input
                className="field-input"
                autoComplete="off"
                spellCheck={false}
                placeholder={client?.from === 'admin' ? 'Saved · type to replace' : 'Dynamic registration'}
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
              />
            </label>
            <label className="field">
              <span className="field-label">Client secret (optional)</span>
              <PasswordInput
                autoComplete="off"
                disabled={!clientId.trim()}
                placeholder={clientId.trim() ? 'Optional' : client?.has_secret ? 'Set · kept with the saved client' : 'With a client ID only'}
                value={clientId.trim() ? clientSecret : ''}
                onChange={(e) => setClientSecret(e.target.value)}
              />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            {refused ? (
              <span className="src-meta" role="alert">{refused}</span>
            ) : (
              <>
                <button className="btn primary" type="submit" disabled={busy || !!status.redirect_refused}>
                  {busy ? 'Opening sign-in…' : 'Connect'}
                </button>
                <span className="src-meta">A client ID the vendor issued wins over dynamic registration.</span>
              </>
            )}
          </div>
        </form>
      )}
      {!refused && !(connected ? canDisconnect : canConnect) && <AccessNote>{connected ? 'Disconnecting' : 'Connecting'} it takes access to change integrations.</AccessNote>}
      <ConfirmDialog
        open={asking}
        title={`Disconnect ${server}?`}
        body={
          <>
            <p className="mb-2">
              {status.revocable ? 'The server is asked to revoke the grant, and' : 'The server offers no revocation, so only'} the grant stored here is deleted. Reads wait until an admin connects it again.
            </p>
            <p>Your name goes on the audit trail.</p>
          </>
        }
        confirmLabel="Disconnect"
        busy={busy}
        onConfirm={() => void disconnect()}
        onClose={() => setAsking(false)}
      />
    </div>
  )
}
