/* Ollama is a host process, not a container: Docker on macOS has no Metal GPU
   passthrough, so a containerized Ollama would be CPU-only. It is therefore
   started but never stopped from here — the running instance is often the
   user's own, and killing it would destroy unrelated state. */
import { useCallback, useEffect, useState } from 'react'
import { Icon } from '../../shared/icons'
import { SettingsCard, ToggleRow } from '../../shared/ui'
import { localServicesApi } from '../../services/api'
import { stepUpDetailOf } from '../../services/stepUp'
import { useAuth, type RouteKey } from '../../contexts/AuthContext'
import { AccessNote, CHANGES_PLATFORM, useWriteFailure } from './access'
import type { SectionProps } from './types'

interface ServiceRow {
  name: string
  kind: 'docker' | 'host'
  running: boolean
  ready: boolean
  installed: boolean
  status: string
  managed_by_vigil: boolean
  startable: boolean
  stoppable: boolean
  required: boolean
  description: string
  detail?: string | null
}

const detailText = (e: unknown, fallback: string) => {
  const msg = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof msg === 'string' && msg ? msg : fallback
}

function StatusPill({ s }: { s: ServiceRow }) {
  const tone = s.running ? 'ok' : s.installed ? 'idle' : 'warn'
  return <span className={`status ${tone === 'ok' ? 'open' : 'closed'}`}>{s.status}</span>
}

// Splunk has routes of its own; every other service takes the generic ones.
const routeOf = (name: string, action: 'start' | 'stop'): RouteKey =>
  name === 'splunk' ? `post /api/services/splunk/${action}` : `post /api/services/{name}/${action}`

export default function ServicesSection({ notify }: SectionProps) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canAutostart = can('put /api/services/autostart')
  const [rows, setRows] = useState<ServiceRow[]>([])
  const [autostart, setAutostart] = useState<string[]>([])
  const [dockerOk, setDockerOk] = useState(true)
  const [dockerDetail, setDockerDetail] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    try {
      const { data } = await localServicesApi.list()
      setRows(data.services || [])
      setAutostart(data.autostart || [])
      setDockerOk(!!data.docker_available)
      setDockerDetail(data.docker_detail || '')
    } catch (e) {
      notify('err', `Couldn't load services: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setLoading(false)
    }
  }, [notify])

  useEffect(() => { void load() }, [load])

  const act = async (name: string, action: 'start' | 'stop' | 'restart') => {
    setBusy(name)
    try {
      const { data } = await localServicesApi[action](name)
      notify(data.already_running ? 'info' : 'ok', data.message || `${name} ${action}ed`)
      // Ollama is only usable once Bifrost knows about it
      if (data.bifrost_synced === false && data.bifrost_sync_error) {
        notify('info', `${name} is up, but the model catalog didn't sync: ${data.bifrost_sync_error}`)
      }
      await load()
    } catch (e) {
      if (stepUpDetailOf(e)) return
      notify('err', writeFailure(e, `Your role can no longer ${action} services. Nothing was changed.`, () => detailText(e, `Couldn't ${action} ${name}`)).text)
    } finally {
      setBusy(null)
    }
  }

  const toggleAutostart = async (name: string, on: boolean) => {
    const next = on ? [...autostart, name] : autostart.filter((n) => n !== name)
    const previous = autostart
    setAutostart(next)  // optimistic
    try {
      const { data } = await localServicesApi.setAutostart(next)
      setAutostart(data.services)
    } catch (e) {
      setAutostart(previous)
      if (stepUpDetailOf(e)) return
      notify('err', writeFailure(e, 'Your role can no longer change what starts automatically. Nothing was saved.', () => detailText(e, "Couldn't save the autostart list")).text)
    }
  }

  return (
    <>
      {!dockerOk && (
        <SettingsCard
          title="Docker isn't running"
          desc={dockerDetail || 'Container services can’t start until the Docker daemon is reachable. ./start.sh launches Docker Desktop for you.'}
        >
          <span />
        </SettingsCard>
      )}

      <SettingsCard
        title="Services"
        desc="Start local services on demand. Vigil starts Ollama natively rather than in Docker so it keeps GPU acceleration."
        actions={<button className="btn ghost icon" title="Refresh" onClick={() => void load()}><Icon name="refresh" /></button>}
        wide
      >
        {loading ? (
          <p className="muted">Loading services…</p>
        ) : (
          <div className="svc-list">
            {rows.map((s) => (
              <div key={s.name} className="svc-row" style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 0' }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <strong>{s.name}</strong>
                    <StatusPill s={s} />
                    {s.kind === 'host' && <span className="tag">host</span>}
                    {s.running && !s.managed_by_vigil && s.kind === 'host' && (
                      <span className="muted" style={{ fontSize: 12 }}>started outside Vigil</span>
                    )}
                  </div>
                  <span className="muted" style={{ fontSize: 12 }}>
                    {s.detail || s.description}
                  </span>
                </div>
                {can(routeOf(s.name, 'start')) && (
                  <button
                    className="btn primary"
                    disabled={busy === s.name || s.running || !s.startable || !s.installed}
                    onClick={() => void act(s.name, 'start')}
                  >
                    {busy === s.name ? 'Starting…' : s.running ? 'Running' : 'Start'}
                  </button>
                )}
                {s.stoppable && can(routeOf(s.name, 'stop')) && (
                  <button
                    className="btn ghost"
                    disabled={busy === s.name || !s.running}
                    onClick={() => void act(s.name, 'stop')}
                  >Stop</button>
                )}
              </div>
            ))}
          </div>
        )}
        {rows.some((s) => !can(routeOf(s.name, 'start'))) && <AccessNote>{CHANGES_PLATFORM}</AccessNote>}
      </SettingsCard>

      <SettingsCard
        title="Start automatically"
        desc="Services ./start.sh brings up on boot. Heavy ones (Splunk, Kafka, observability) are off by default so startup stays fast."
        wide
      >
        {rows.map((s) => canAutostart ? (
          <ToggleRow
            key={s.name}
            label={s.name}
            // the server enforces this too; the disabled toggle just makes it
            // visible instead of silently bouncing back
            hint={s.required ? `${s.description} · required, always on` : s.description}
            checked={s.required || autostart.includes(s.name)}
            disabled={s.required}
            onChange={(v) => void toggleAutostart(s.name, v)}
          />
        ) : (
          // can't be saved, so plain text rather than a switch that would only be refused
          <div key={s.name} className="toggle-row">
            <div className="toggle-row-text">
              <span className="toggle-row-label">{s.name}</span>
              <span className="toggle-row-hint">{s.required ? `${s.description} · required, always on` : s.description}</span>
            </div>
            <span className="muted">{s.required || autostart.includes(s.name) ? 'On' : 'Off'}</span>
          </div>
        ))}
        {!canAutostart && <AccessNote>{CHANGES_PLATFORM}</AccessNote>}
      </SettingsCard>
    </>
  )
}
