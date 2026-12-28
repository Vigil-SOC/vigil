import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { Icon } from '../../shared/icons'
import { EmptyState, TextInput, Toggle } from '../../shared/ui'
import { mcpApi, type RedirectAllowlist, type TrustedClientIds } from '../../services/api'
import { AccessNote, CHANGES_INTEGRATIONS, useWriteFailure } from './access'
import type { SectionProps } from './types'

type Surface = {
  enabled: boolean
  path: string
  // Whether any token that is not revoked or expired exists on the install.
  has_token: boolean
  oauth: OAuth
}

// OAuth on the surface. Every URL is computed from VIGIL_FRONTEND_URL.
type OAuth = {
  enabled: boolean // effective: switched on and nothing refuses it
  requested: boolean // the switch itself
  refusal: string | null
  dynamic_registration: boolean // whether /register is offered
  issuer: string
  resource: string
  authorization_server_metadata: string
  protected_resource_metadata: string | null
}

/**
 * Vigil's own MCP server: whether anything outside Vigil can reach its tools,
 * and, through API tokens, who can open it.
 *
 * Off is the state an install ships in. Turning it on opens another front door
 * into the SOC, so the panel says what that means rather than presenting a
 * switch with a label.
 */
export default function McpSurfacePanel({ notify }: SectionProps) {
  const [surface, setSurface] = useState<Surface | null>(null)
  const [failed, setFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canSurface = can('put /api/mcp/surface')
  const canOAuth = can('put /api/mcp/surface/oauth')
  const canRegistration = can('put /api/mcp/surface/oauth/dynamic-registration')

  const load = useCallback(() => {
    mcpApi
      .getSurface()
      .then((r) => {
        setSurface(r.data)
        setFailed(false)
      })
      .catch(() => {
        setFailed(true)
        notify('err', 'Could not read the MCP surface settings')
      })
  }, [notify])

  useEffect(load, [load])

  const toggle = async (enabled: boolean) => {
    setBusy(true)
    try {
      await mcpApi.setSurfaceEnabled(enabled)
      notify(
        enabled ? 'info' : 'ok',
        enabled
          ? 'MCP surface is on. Vigil’s tools are reachable from the network.'
          : 'MCP surface is off.',
      )
      load()
    } catch (e) {
      notify('err', writeFailure(e, CHANGES_INTEGRATIONS, () => 'Could not change the MCP surface').text)
    } finally {
      setBusy(false)
    }
  }

  const toggleOAuth = async (enabled: boolean) => {
    setBusy(true)
    try {
      await mcpApi.setSurfaceOAuthEnabled(enabled)
      notify('ok', enabled ? 'OAuth for MCP clients is on.' : 'OAuth for MCP clients is off.')
      load()
    } catch (e) {
      notify('err', writeFailure(e, CHANGES_INTEGRATIONS, () => errDetail(e, 'Could not change OAuth for MCP clients')).text)
    } finally {
      setBusy(false)
    }
  }

  const toggleRegistration = async (enabled: boolean) => {
    setBusy(true)
    try {
      await mcpApi.setDynamicRegistration(enabled)
      notify('ok', enabled ? 'Dynamic client registration is on.' : 'Dynamic client registration is off.')
      load()
    } catch (e) {
      notify('err', writeFailure(e, CHANGES_INTEGRATIONS, () => errDetail(e, 'Could not change dynamic client registration')).text)
    } finally {
      setBusy(false)
    }
  }

  if (!surface) {
    return failed ? (
      <EmptyState
        error
        icon="alert"
        title="Couldn’t load the MCP server settings"
        body="Vigil’s MCP surface could not be read, so its state is not shown."
        primary={{ label: 'Retry', onClick: load, icon: 'refresh' }}
      />
    ) : (
      <EmptyState loading icon="link" title="Loading the MCP server…" />
    )
  }

  const noToken = surface.enabled && !surface.has_token

  return (
    <div className="mcp-card">
      <div className="mcp-head">
        <h3>Vigil’s own MCP server</h3>
        <p>
          Vigil’s own tools — findings, cases, the approval queue — served at{' '}
          <code>{surface.path}</code> so callers that are not Vigil can use them. Vigil’s own agent
          reaches the same tools either way, so leaving this off costs nothing internally.
        </p>
      </div>

      <div className="mcp-onoff">
        <span className="mcp-onoff-text">
          <b>{surface.enabled ? 'Reachable from the network' : 'Not served'}</b>
          <span>When off, Vigil’s MCP server is not served at all</span>
        </span>
        <Toggle checked={surface.enabled} label="Vigil MCP server" disabled={busy || !canSurface} onChange={toggle} />
      </div>

      <div className="mcp-onoff">
        <span className="mcp-onoff-text">
          <b>{surface.oauth.enabled ? 'MCP clients sign in with OAuth' : 'OAuth off'}</b>
          <span>Lets MCP clients sign in through Vigil instead of pasting an API token</span>
        </span>
        <Toggle
          checked={surface.oauth.enabled}
          label="OAuth for MCP clients"
          disabled={busy || !canOAuth}
          onChange={toggleOAuth}
        />
      </div>

      <div className="mcp-onoff">
        <span className="mcp-onoff-text">
          <b>Allow dynamic client registration (deprecated)</b>
          <span>
            The MCP spec deprecated dynamic registration on 2026-07-28 in favour of client ID metadata documents.
            It may be removed from the spec no earlier than 2027-07-28. Turning it off stops new registrations.
            Apps already connected keep working.
          </span>
        </span>
        <Toggle
          checked={surface.oauth.dynamic_registration}
          label="Allow dynamic client registration (deprecated)"
          disabled={busy || !canRegistration}
          onChange={toggleRegistration}
        />
      </div>

      {!(canSurface && canOAuth && canRegistration) && <AccessNote>{CHANGES_INTEGRATIONS}</AccessNote>}

      <RedirectAllowlistField notify={notify} />

      <TrustedClientIdsField notify={notify} />

      <dl className="mcp-urls">
        <dt>Issuer</dt>
        <dd><code>{surface.oauth.issuer}</code></dd>
        <dt>Resource</dt>
        <dd><code>{surface.oauth.resource}</code></dd>
        <dt>Server metadata</dt>
        <dd><code>{surface.oauth.authorization_server_metadata}</code></dd>
        <dt>Client IDs</dt>
        <dd>Vigil advertises client ID metadata documents. An app may name the https URL of its document as its client ID.</dd>
        {surface.oauth.protected_resource_metadata && (
          <>
            <dt>Resource metadata</dt>
            <dd><code>{surface.oauth.protected_resource_metadata}</code></dd>
          </>
        )}
      </dl>

      {surface.oauth.requested && surface.oauth.refusal && (
        <div className="mcp-callout" role="status">
          <span>
            <Icon name="alert" size={16} /> OAuth is switched on but not in effect.{' '}
            {surface.oauth.refusal}
          </span>
        </div>
      )}

      {noToken && (
        <div className="mcp-callout" role="status">
          <span>
            <Icon name="alert" size={16} /> The surface is on, but no API token exists, so every
            request is refused. Mint one under <Link className="underline" to="/settings?section=tokens">Settings › System › API tokens</Link>.
          </span>
        </div>
      )}
    </div>
  )
}

const errDetail = (e: unknown, fallback: string) => {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}

/**
 * The redirect URIs a registering MCP client may name beyond loopback (#4789), matched
 * exactly. Registrations refused lately are read from the audit trail, to allow in a click.
 * Hidden from anyone who can't change it (the route answers 403).
 */
function RedirectAllowlistField({ notify }: Pick<SectionProps, 'notify'>) {
  const [list, setList] = useState<RedirectAllowlist | null>(null)
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    mcpApi
      .getRedirectAllowlist()
      .then((r) => setList(r.data))
      .catch(() => setList(null))
  }, [])

  const save = async (uris: string[], done: string) => {
    setBusy(true)
    try {
      setList((await mcpApi.setRedirectAllowlist(uris)).data)
      setDraft('')
      notify('ok', done)
    } catch (e) {
      notify('err', errDetail(e, 'Could not change the redirect allowlist'))
    } finally {
      setBusy(false)
    }
  }

  if (!list) return null
  const add = (uri: string) => save([...list.uris, uri], `Allowed ${uri}. Its next registration goes through.`)
  return (
    <div className="mcp-allow">
      <span className="mcp-onoff-text">
        <b>Redirect URIs allowed</b>
        <span>
          A client registering itself may send people back to a loopback address on any port, or to a URI named
          here exactly. Add a hosted client’s redirect URI to let it register.
        </span>
      </span>

      {list.uris.length > 0 && (
        <ul className="mcp-allow-list">
          {list.uris.map((u) => (
            <li key={u}>
              <code>{u}</code>
              <button
                className="btn ghost"
                disabled={busy}
                aria-label={`Remove ${u}`}
                onClick={() => save(list.uris.filter((x) => x !== u), `Removed ${u}.`)}
              >
                <Icon name="close" size={13} /> Remove
              </button>
            </li>
          ))}
        </ul>
      )}

      <form
        className="mcp-allow-add"
        onSubmit={(e) => {
          e.preventDefault()
          if (draft.trim()) void add(draft.trim())
        }}
      >
        <TextInput
          value={draft}
          maxLength={2000}
          aria-label="Redirect URI to allow"
          placeholder="https://app.example.com/oauth/callback"
          disabled={busy}
          onChange={(e) => setDraft(e.target.value)}
        />
        <button type="submit" className="btn" disabled={busy || !draft.trim()}>
          <Icon name="plus" /> Allow
        </button>
      </form>

      {list.refused.length > 0 && (
        <div className="mcp-allow-refused">
          <span className="text-xs text-tx-3">Refused lately (from the audit trail)</span>
          <ul className="mcp-allow-list">
            {list.refused.map((r) => (
              <li key={r.uri}>
                <code>{r.uri}</code>
                <span className="text-xs text-tx-3 mcp-allow-when" title={new Date(r.at).toLocaleString()}>
                  {new Date(r.at).toLocaleDateString([], { day: 'numeric', month: 'short' })}
                </span>
                <button className="btn ghost" disabled={busy} aria-label={`Allow ${r.uri}`} onClick={() => add(r.uri)}>
                  <Icon name="check2" size={13} /> Allow
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/**
 * Client ID metadata document URLs the operator trusts, matched exactly: a client whose document
 * is published at one may use any https redirect URI it lists. Clients refused lately are read
 * from the audit trail, to trust in a click. Hidden from anyone who can't change it (403).
 */
function TrustedClientIdsField({ notify }: Pick<SectionProps, 'notify'>) {
  const [list, setList] = useState<TrustedClientIds | null>(null)
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    mcpApi
      .getTrustedClientIds()
      .then((r) => setList(r.data))
      .catch(() => setList(null))
  }, [])

  const save = async (ids: string[], done: string) => {
    setBusy(true)
    try {
      setList((await mcpApi.setTrustedClientIds(ids)).data)
      setDraft('')
      notify('ok', done)
    } catch (e) {
      notify('err', errDetail(e, 'Could not change the trusted client IDs'))
    } finally {
      setBusy(false)
    }
  }

  if (!list) return null
  const add = (id: string) => save([...list.client_ids, id], `Trusted ${id}. Its next sign-in goes through.`)
  return (
    <div className="mcp-allow">
      <span className="mcp-onoff-text">
        <b>Trusted client IDs</b>
        <span>
          A client whose metadata document is published at one of these exact https URLs may use any https
          redirect URI its document lists. Loopback redirects and URIs on the redirect allowlist need no entry
          here.
        </span>
      </span>

      {list.client_ids.length > 0 && (
        <ul className="mcp-allow-list">
          {list.client_ids.map((id) => (
            <li key={id}>
              <code>{id}</code>
              <button
                className="btn ghost"
                disabled={busy}
                aria-label={`Remove ${id}`}
                onClick={() => save(list.client_ids.filter((x) => x !== id), `Removed ${id}.`)}
              >
                <Icon name="close" size={13} /> Remove
              </button>
            </li>
          ))}
        </ul>
      )}

      <form
        className="mcp-allow-add"
        onSubmit={(e) => {
          e.preventDefault()
          if (draft.trim()) void add(draft.trim())
        }}
      >
        <TextInput
          value={draft}
          maxLength={2000}
          aria-label="Client ID to trust"
          placeholder="https://app.example.com/oauth/client-metadata.json"
          disabled={busy}
          onChange={(e) => setDraft(e.target.value)}
        />
        <button type="submit" className="btn" disabled={busy || !draft.trim()}>
          <Icon name="plus" /> Trust
        </button>
      </form>

      {list.refused.length > 0 && (
        <div className="mcp-allow-refused">
          <span className="text-xs text-tx-3">Refused lately (from the audit trail)</span>
          <ul className="mcp-allow-list">
            {list.refused.map((r) => (
              <li key={r.client_id}>
                <span className="mcp-allow-what">
                  <code>{r.client_id}</code>
                  <span className="text-xs text-tx-3">{r.reason}</span>
                </span>
                <span className="text-xs text-tx-3 mcp-allow-when" title={new Date(r.at).toLocaleString()}>
                  {new Date(r.at).toLocaleDateString([], { day: 'numeric', month: 'short' })}
                </span>
                <button
                  className="btn ghost"
                  disabled={busy}
                  aria-label={`Trust ${r.client_id}`}
                  onClick={() => add(r.client_id)}
                >
                  <Icon name="check2" size={13} /> Trust
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
