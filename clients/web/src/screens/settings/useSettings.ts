import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { readFailure } from './access'
import api, {
  aiConfigApi,
  analyticsApi,
  autonomyApi,
  budgetsApi,
  configApi,
  detectionRulesApi,
  federationApi,
  ingestionApi,
  integrationHealthApi,
  kafkaApi,
  localServicesApi,
  mcpApi,
  orchestratorApi,
  storageApi,
  workflowApi,
  type AIConfigResponse,
  type AIModelInfo,
  type BudgetQuotaResponse,
  type Emulation,
  type BudgetSettings,
  type Ceiling,
  type ComponentAssignment,
  type EffectClass,
  type FederationSourceView,
  type IngestionJob,
  type IntegrationHealthSource,
  type LoglmStatus,
  type PlatformDatabaseProxyConfig,
  type ToolBindingBody,
  type ToolClass,
  type AgentAgreement,
  type StepScoreTally,
  type TargetHoldTally,
  type WorkflowAgreement,
} from '../../services/api'
import type { ApiWorkflow } from '../../data/mappers'
import type { Schema } from '../../services/apiTypes'
import type { RecordedCall } from '../workflows/runRead'
import { loadCustomIntegrations } from '../../config/integrations'
import { errorText } from '../../shared/errorText'
import { refusalOf } from '../../shared/decisionOffer'
import type { LastTest } from './integrationHealth'
import { notifyAgentModelsChanged } from './modelPrompt'
import type { IntegrationMetadata } from '../../config/integrationSchema'

export type Phase = 'loading' | 'ready' | 'error'

export interface GeneralConfig {
  show_notifications: boolean
  enable_keyring: boolean
}

const DEFAULT_GENERAL: GeneralConfig = {
  show_notifications: false,
  enable_keyring: false,
}

export function useGeneralSettings() {
  const [config, setConfig] = useState<GeneralConfig>(DEFAULT_GENERAL)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  // the read was refused for a missing permission: said as such, with no retry
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    setRefused(false)
    configApi
      .getGeneral()
      .then((res) => {
        if (cancelled) return
        const d = (res.data || {}) as Partial<GeneralConfig>
        setConfig({
          show_notifications: Boolean(d.show_notifications),
          enable_keyring: Boolean(d.enable_keyring),
        })
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setRefused(refusalOf(e) === 'permission')
        setError(errorText(e, 'Failed to load general settings'))
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback(
    (next: GeneralConfig) => configApi.setGeneral(next).then(() => setConfig(next)),
    [],
  )

  return { config, setConfig, phase, error, refused, reload, save }
}

export type ProxyType = 'none' | 'pgbouncer' | 'ssh_tunnel'

interface PlatformDbForm {
  proxy_type: ProxyType
  proxy_host: string
  proxy_port: number
  proxy_username: string
  proxy_password: string
  ssh_private_key_path: string
  ssh_key_passphrase: string
  ssh_host_key: string
  verify_proxy_tls: boolean
  database_password: string
}

const EMPTY_PLATFORM_DB: PlatformDbForm = {
  proxy_type: 'none',
  proxy_host: '',
  proxy_port: 0,
  proxy_username: '',
  proxy_password: '',
  ssh_private_key_path: '',
  ssh_key_passphrase: '',
  ssh_host_key: '',
  verify_proxy_tls: true,
  database_password: '',
}

export function usePlatformDatabase() {
  const [form, setForm] = useState<PlatformDbForm>(EMPTY_PLATFORM_DB)
  const [hasPassword, setHasPassword] = useState(false)
  const [hasPassphrase, setHasPassphrase] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    configApi
      .getPlatformDatabase()
      .then((res) => {
        if (cancelled) return
        const d = res.data as PlatformDatabaseProxyConfig
        const proxyType = (
          ['none', 'pgbouncer', 'ssh_tunnel'].includes(d.proxy_type) ? d.proxy_type : 'none'
        ) as ProxyType
        setForm({
          proxy_type: proxyType,
          proxy_host: d.proxy_host || '',
          proxy_port: Number(d.proxy_port) || 0,
          proxy_username: d.proxy_username || '',
          proxy_password: '',
          ssh_private_key_path: d.ssh_private_key_path || '',
          ssh_key_passphrase: '',
          ssh_host_key: d.ssh_host_key || '',
          verify_proxy_tls: d.verify_proxy_tls ?? true,
          database_password: '',
        })
        setHasPassword(Boolean(d.has_proxy_password))
        setHasPassphrase(Boolean(d.has_ssh_key_passphrase))
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError((e as { message?: string })?.message || 'Failed to load platform DB proxy config')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback(
    (f: PlatformDbForm) =>
      configApi
        .setPlatformDatabase({
          proxy_type: f.proxy_type,
          proxy_host: f.proxy_host,
          proxy_port: f.proxy_port || 0,
          proxy_username: f.proxy_username,
          proxy_password: f.proxy_password,
          ssh_private_key_path: f.ssh_private_key_path,
          ssh_key_passphrase: f.ssh_key_passphrase,
          ssh_host_key: f.ssh_host_key,
          verify_proxy_tls: f.verify_proxy_tls,
          database_password: f.database_password,
        })
        .then(() => {
          // clear secret inputs so a later save doesn't overwrite with stale UI state
          if (f.proxy_password) setHasPassword(true)
          if (f.ssh_key_passphrase) setHasPassphrase(true)
          setForm((prev) => ({
            ...prev,
            proxy_password: '',
            ssh_key_passphrase: '',
            database_password: '',
          }))
        }),
    [],
  )

  return { form, setForm, hasPassword, hasPassphrase, phase, error, reload, save }
}

/** GET /api/integration-health. `failed` is a failed read (including 503), never an empty healthy list. */
export function useIntegrationHealth() {
  const [sources, setSources] = useState<IntegrationHealthSource[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    integrationHealthApi
      .get()
      .then((res) => {
        if (cancelled) return
        const list = res.data?.sources
        if (!Array.isArray(list)) {
          setSources(null)
          setFailed(true)
          setPhase('error')
          return
        }
        setSources(list)
        setFailed(false)
        setPhase('ready')
      })
      .catch(() => {
        if (cancelled) return
        setSources(null)
        setFailed(true)
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  return { sources, failed, phase, reload }
}

/** LogLM's one status (#6089); null until read or when the read failed. */
export function useLoglmStatus() {
  const [status, setStatus] = useState<LoglmStatus | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  useEffect(() => {
    let cancelled = false
    configApi.getLoglmStatus().then(
      (res) => !cancelled && setStatus(res.data),
      () => !cancelled && setStatus(null),
    )
    return () => {
      cancelled = true
    }
  }, [reloadKey])
  return { status, reload }
}

export function useFederation() {
  const [sources, setSources] = useState<FederationSourceView[]>([])
  const [globalEnabled, setGlobalEnabled] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const { refreshUser } = useAuth()

  useEffect(() => {
    let cancelled = false
    let wasRefused = false
    const load = (initial: boolean) => {
      if (initial) setPhase('loading')
      federationApi
        .listSources()
        .then((res) => {
          if (cancelled) return
          setSources(res.data.sources || [])
          setGlobalEnabled(Boolean(res.data.global?.enabled))
          wasRefused = false
          setRefused(false)
          setPhase('ready')
        })
        .catch((e) => {
          if (cancelled) return
          const f = readFailure(e, 'Alert collection is not shown because your role can’t read it.', () => (e as { message?: string })?.message || 'Failed to load federation sources')
          // a refusal while open is never left as stale rows, and re-reads who the person is once
          if (f.refused) {
            setSources([])
            if (!wasRefused) void refreshUser()
            wasRefused = true
          } else if (!initial) return
          setError(f.text)
          setRefused(f.refused)
          setPhase('error')
        })
    }
    load(true)
    // 10s, so last_success_at advances
    const t = setInterval(() => load(false), 10_000)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [reloadKey, refreshUser])

  const setGlobal = useCallback(
    async (enabled: boolean) => {
      setGlobalEnabled(enabled)
      try {
        await federationApi.setSettings(enabled)
      } catch (e) {
        setGlobalEnabled(!enabled)
        throw e
      }
    },
    [],
  )

  const patchSource = useCallback(
    async (sourceId: string, patch: Parameters<typeof federationApi.updateSource>[1]) => {
      const res = await federationApi.updateSource(sourceId, patch)
      // the PATCH response has no lag, so keep the row's until the re-read below
      setSources((prev) => prev.map((s) => (s.source_id === sourceId ? { ...s, ...res.data } : s)))
      // quiet depends on the interval just changed
      federationApi.listSources().then((r) => setSources(r.data.sources || [])).catch(() => {})
    },
    [],
  )

  const pollNow = useCallback((sourceId: string) => federationApi.pollNow(sourceId), [])

  return {
    sources,
    globalEnabled,
    phase,
    error,
    refused,
    reload,
    setGlobal,
    patchSource,
    pollNow,
  }
}

export type AccountStatus = 'active' | 'locked' | 'deactivated' | 'deleted' | 'erased'
/** A sign-in method type, named once. Details stay on the Sign-in methods dialog. */
export type MfaMethodType = 'authenticator_app' | 'security_key' | 'recovery_codes'
/** list_users' status filter: "current" is every account not deleted or erased */
export type AccountFilter = 'current' | 'all' | AccountStatus

export interface User {
  user_id: string
  status: AccountStatus
  /** open cases the account owns, shown before a deactivate or delete */
  open_cases: number
  /** of those, restricted cases the viewer can't read: counted, not linked */
  open_cases_hidden?: number
  username: string
  email: string
  full_name: string
  /** the Slack member ID an admin bound to the account (#7102) */
  slack_user_id?: string | null
  role_id: string
  is_active: boolean
  is_verified: boolean
  mfa_enabled: boolean
  /** method types this account has, in dialog order; empty when it has none */
  mfa_method_types: MfaMethodType[]
  /** signs in with a password, and/or through the SSO provider (a linked subject) */
  has_password: boolean
  has_sso: boolean
  /** a directory-managed account nobody signed in to and no case or task names: Remove frees its names */
  unused_sync?: boolean
  last_login: string | null
  login_count: number
  principal_kind: 'person' | 'service_account'
  managed_by_medic: boolean
  /** marked break-glass at the host; shown, never changed here */
  break_glass?: boolean
  /** a service account's purpose, and the person answerable for it (never Medic's) */
  purpose: string | null
  accountable: { user_id: string; username: string; full_name: string } | null
  /** that person is deactivated, deleted or erased: reassign */
  accountable_gone: boolean
  /** sign-in is refused now; locked_until is empty for a lock until an Unlock or a reset link */
  locked: boolean
  locked_until: string | null
  locked_at: string | null
  locked_from: string | null
  /** when an idle account will be deactivated, once inside the warning window */
  deactivating_at: string | null
  /** sync, person or dormancy; null when the account was deactivated before this was kept */
  deactivation_route: 'sync' | 'person' | 'dormancy' | null
  /** person-only keys the role holds; stored, no effect for a non-person */
  no_effect: string[]
}

export interface Role {
  role_id: string
  name: string
  description: string
  permissions: Record<string, boolean>
  is_system_role: boolean
  /** a wall display role (#7119) */
  is_display?: boolean
  kind: 'builtin' | 'custom' | 'legacy'
  /** built-in edited in this install's database; diff is per key */
  modified?: boolean
  diff?: Record<string, { catalog: boolean | null; role: boolean | null }>
  unrecognised: string[]
  holders: number
  /** directory sync's role: not granted, edited or deleted */
  reserved?: boolean
}

export interface RolePreset {
  key: string
  name: string
  description: string
  permissions: Record<string, boolean>
}

export interface RolesMeta {
  presets: RolePreset[]
  permissions: string[]
  platform_equivalent: string[]
  /** person-only keys: no effect for a service account */
  person_only: string[]
  /** new-capability permissions no custom or legacy role holds */
  new_permissions_unheld: string[]
  nobody_can_manage_roles: boolean
}

export interface RolePayload {
  name: string
  description: string
  permissions: Record<string, boolean>
  /** A wall display: replies hide every IP, the sign-in lasts up to 24 hours (#7119). */
  is_display?: boolean
}

const EMPTY_ROLES_META: RolesMeta = {
  presets: [],
  permissions: [],
  platform_equivalent: [],
  person_only: [],
  new_permissions_unheld: [],
  nobody_can_manage_roles: false,
}

export interface UserPayload {
  username: string
  email: string
  full_name: string
  role_id: string
  slack_user_id?: string
}

export interface UsersQuery {
  search: string
  status: AccountFilter
  skip: number
  limit: number
  /** false: the role can't read them, so nothing is asked and they read as refused */
  enabled?: boolean
}

/** The accounts matching ``query``, one page, searched and filtered by the server. */
export function useUsers({ search, status, skip, limit, enabled = true }: UsersQuery) {
  const [users, setUsers] = useState<User[]>([])
  const [total, setTotal] = useState(0)
  // restricted cases with no active reader, install-wide: a count only
  const [restrictedNoReader, setRestrictedNoReader] = useState(0)
  // the server's answer on "Sign everyone out", install-wide, not from the listed page
  const [canEndAllSignIns, setCanEndAllSignIns] = useState(false)
  const [roles, setRoles] = useState<Role[]>([])
  const [rolesMeta, setRolesMeta] = useState<RolesMeta>(EMPTY_ROLES_META)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  // a refused read: said as refused, never as an empty list (#7041)
  const [refused, setRefused] = useState(false)
  const { refreshUser } = useAuth()
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    if (!enabled) return
    let cancelled = false
    // a new page or search keeps the table on screen while it loads
    setPhase((p) => (p === 'ready' ? p : 'loading'))
    setError(null)
    const params = { status, skip, limit, search: search.trim() || undefined }
    Promise.all([api.get('/users/', { params }), api.get('/users/roles/list')])
      .then(([usersRes, rolesRes]) => {
        if (cancelled) return
        const u = usersRes.data?.users
        const r = rolesRes.data?.roles
        if (!Array.isArray(u) || !Array.isArray(r)) throw new Error('Invalid users/roles data')
        setUsers(u)
        setTotal(usersRes.data?.total ?? u.length)
        setRestrictedNoReader(usersRes.data?.restricted_no_reader ?? 0)
        setCanEndAllSignIns(!!usersRes.data?.can_end_all_sign_ins)
        setRoles(r)
        const d = rolesRes.data
        setRolesMeta({
          presets: d.presets ?? [],
          permissions: d.permissions ?? [],
          platform_equivalent: d.platform_equivalent ?? [],
          person_only: d.person_only ?? [],
          new_permissions_unheld: d.new_permissions_unheld ?? [],
          nobody_can_manage_roles: !!d.nobody_can_manage_roles,
        })
        setRefused(false)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        if (refusalOf(e) === 'permission') {
          setRefused(true)
          void refreshUser()
        }
        setError(e?.response?.data?.detail || e?.message || 'Failed to load users')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey, search, status, skip, limit, refreshUser, enabled])

  const updateUser = useCallback(
    (userId: string, patch: Partial<UserPayload>) => api.put(`/users/${userId}`, patch).then(() => reload()),
    [reload],
  )
  const createRole = useCallback(
    (payload: RolePayload) => api.post('/users/roles', payload).then(() => reload()),
    [reload],
  )
  const updateRole = useCallback(
    (roleId: string, payload: RolePayload) =>
      api.put(`/users/roles/${roleId}`, payload).then(() => reload()),
    [reload],
  )
  const deleteRole = useCallback(
    (roleId: string) => api.delete(`/users/roles/${roleId}`).then(() => reload()),
    [reload],
  )

  return {
    users,
    total,
    restrictedNoReader,
    canEndAllSignIns,
    roles,
    rolesMeta,
    phase,
    error,
    // a role given read access again is asked afresh: the effect re-runs as enabled turns true
    refused: !enabled || (refused && phase === 'error'),
    reload,
    updateUser,
    createRole,
    updateRole,
    deleteRole,
  }
}

export interface OrchestratorConfig {
  enabled: boolean
  dry_run: boolean
  max_concurrent_agents: number
  max_iterations_per_agent: number
  max_runtime_per_investigation: number
  max_cost_per_investigation: number
  max_total_hourly_cost: number
  loop_interval: number
  stale_threshold: number
  storm_threshold: number
  case_review_threshold: number
  unclaimed_alarm_minutes: number
  workdir_base: string
}

export interface InvestigationProfileValues {
  max_concurrent_agents: number
  max_iterations_per_agent: number
  max_runtime_per_investigation: number
  max_cost_per_investigation: number
  max_total_hourly_cost: number
}

export interface InvestigationProfile {
  label: string
  recommended: boolean
  values: InvestigationProfileValues
}

export type InvestigationProfiles = Record<string, InvestigationProfile>

/** Inclusive range and scrub step of one numeric setting, served by GET /config/orchestrator. */
export interface OrchestratorBound {
  min: number
  max: number
  step: number
}

export type OrchestratorBounds = Partial<Record<keyof OrchestratorConfig, OrchestratorBound>>

/**
 * GET /config/orchestrator carries profiles, defaults and bounds for the screens.
 * They are not stored.
 */
export function stripOrchestratorProfiles<T>(
  data: T & { profiles?: unknown; defaults?: unknown; bounds?: unknown; paging_on?: unknown },
): T {
  const rest = { ...data }
  delete rest.profiles
  delete rest.defaults
  delete rest.bounds
  delete rest.paging_on
  return rest
}

const LIMIT_FIELDS = [
  'max_cost_per_investigation',
  'max_iterations_per_agent',
  'max_runtime_per_investigation',
  'max_concurrent_agents',
  'max_total_hourly_cost',
] as const satisfies readonly (keyof InvestigationProfileValues)[]

export const raisesLimit = (prev: OrchestratorConfig, next: OrchestratorConfig) =>
  LIMIT_FIELDS.some((field) => next[field] > prev[field])

export const matchesProfile = (cfg: OrchestratorConfig, values: InvestigationProfileValues) =>
  (Object.entries(values) as [keyof InvestigationProfileValues, number][]).every(
    ([k, v]) => cfg[k] === v,
  )

/** Setup's fallback before the server answers; Settings shows the served `defaults`. */
export const ORCHESTRATOR_DEFAULTS: OrchestratorConfig = {
  enabled: true,
  dry_run: false,
  max_concurrent_agents: 3,
  max_iterations_per_agent: 50,
  max_runtime_per_investigation: 3600,
  max_cost_per_investigation: 5.0,
  max_total_hourly_cost: 20.0,
  loop_interval: 60,
  stale_threshold: 300,
  storm_threshold: 20,
  case_review_threshold: 50,
  unclaimed_alarm_minutes: 30,
  workdir_base: 'data/investigations',
}

export function useOrchestrator() {
  // null until the server has answered: there is no client-side default to show
  const [config, setConfig] = useState<OrchestratorConfig | null>(null)
  const [defaults, setDefaults] = useState<OrchestratorConfig | null>(null)
  const [bounds, setBounds] = useState<OrchestratorBounds>({})
  const [profiles, setProfiles] = useState<InvestigationProfiles>({})
  // Whether an untaken confirmed attack pages PagerDuty (#7020); served, not stored
  const [pagingOn, setPagingOn] = useState(true)
  const [phase, setPhase] = useState<Phase>('loading')
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    configApi
      .getOrchestrator()
      .then((cfgRes) => {
        if (cancelled) return
        const { profiles: nextProfiles, defaults: nextDefaults, bounds: nextBounds, paging_on, ...rest } =
          cfgRes.data as OrchestratorConfig & {
            profiles?: InvestigationProfiles
            defaults?: OrchestratorConfig
            bounds?: OrchestratorBounds
            paging_on?: boolean
          }
        setPagingOn(paging_on !== false)
        setProfiles(nextProfiles ?? {})
        setDefaults(nextDefaults ?? null)
        setBounds(nextBounds ?? {})
        setConfig(rest)
        setPhase('ready')
      })
      .catch(() => {
        if (!cancelled) setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback((next: OrchestratorConfig) => configApi.setOrchestrator(next), [])
  const purgeAll = useCallback(
    () => orchestratorApi.purgeAll().then((res) => (res.data?.deleted ?? 0) as number),
    [],
  )

  return { config, setConfig, defaults, bounds, profiles, pagingOn, phase, reload, save, purgeAll }
}

export const AUTONOMY_CHANGED = 'vigil:autonomy-changed'

/** Tells the header autonomy badge to re-read, e.g. after Ask first / Act is saved. */
export const notifyAutonomyChanged = () => window.dispatchEvent(new Event(AUTONOMY_CHANGED))

export const DEMO_MODE_CHANGED = 'vigil:demo-mode-changed'

/** Tells the shell's demo banner to re-read, e.g. after demo data is turned off. */
export const notifyDemoModeChanged = () => window.dispatchEvent(new Event(DEMO_MODE_CHANGED))

export const EXAMPLE_CHANGED = 'vigil:example-changed'

/** Tells the shell's example banner to re-read, after the example is loaded or cleared. */
export const notifyExampleChanged = () => window.dispatchEvent(new Event(EXAMPLE_CHANGED))

export function useCeiling() {
  const [ceiling, setCeiling] = useState<Ceiling | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')

  useEffect(() => {
    let cancelled = false
    autonomyApi
      .get()
      .then(({ data }) => {
        if (cancelled) return
        setCeiling(data)
        setPhase('ready')
      })
      // no default: showing Assist or Act would claim a ceiling never read
      .catch(() => !cancelled && setPhase('error'))
    return () => {
      cancelled = true
    }
  }, [])

  const apply = useCallback(<T extends Ceiling>(next: T) => {
    setCeiling(next)
    notifyAutonomyChanged()
    return next
  }, [])

  // after a failure too: a 409 may mean the lock came on, a failed kill may have stored the stop
  const refresh = useCallback(
    () => autonomyApi.get().then(({ data }) => apply(data)).catch(() => null),
    [apply],
  )

  const save = useCallback(
    async (patch: Schema<'CeilingBody'>) => {
      try {
        return apply((await autonomyApi.update(patch)).data)
      } catch (err) {
        refresh()
        throw err
      }
    },
    [apply, refresh],
  )
  // kill sets stopped, turns automatic investigation off and fails in-flight runs
  const stop = useCallback(async () => {
    try {
      await orchestratorApi.kill()
    } finally {
      await refresh()
    }
  }, [refresh])
  // The answer carries which interrupted runs started again and which did not
  const resume = useCallback(
    async (restartInterrupted = false, caseIds?: string[]) => {
      // case_ids: the cases the person was offered; one that no longer waits comes back with why
      const { data } = await autonomyApi.resume({ restart_interrupted: restartInterrupted, case_ids: caseIds })
      apply(data)
      return data
    },
    [apply],
  )
  const releaseHeld = useCallback(
    async (actionId: string) => {
      try {
        return apply((await autonomyApi.releaseHeld(actionId)).data)
      } catch (err) {
        refresh()
        throw err
      }
    },
    [apply, refresh],
  )
  const releaseAllHeld = useCallback(async () => {
    try {
      return apply((await autonomyApi.releaseAllHeld()).data)
    } catch (err) {
      refresh()
      throw err
    }
  }, [apply, refresh])
  const setWorkflow = useCallback(
    async (id: string, body: Schema<'WorkflowAutonomyBody'>) => {
      try {
        return apply((await autonomyApi.setWorkflow(id, body)).data)
      } catch (err) {
        refresh()
        throw err
      }
    },
    [apply, refresh],
  )

  return { ceiling, phase, save, stop, resume, refresh, setWorkflow, releaseHeld, releaseAllHeld }
}

export interface InvestigateWorkflow {
  id: string
  name: string
  agreement: WorkflowAgreement | undefined
  /** Its step scores and holds over the same 30 days, by step. */
  steps: Record<string, StepScoreTally> | undefined
  /** Its containments a hold on unnamed targets would have held, over the same 30 days. */
  targetHolds: TargetHoldTally | undefined
}

/** Investigate-kind workflows, the only ones with their own tier, with their 30-day agreement. */
export function useInvestigateWorkflows() {
  const [workflows, setWorkflows] = useState<InvestigateWorkflow[] | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')

  useEffect(() => {
    let cancelled = false
    Promise.all([
      workflowApi.listAll(),
      analyticsApi
        .getAgreement('30d')
        .catch((): Pick<AgentAgreement, 'by_workflow' | 'step_scores' | 'target_holds'> => ({ by_workflow: [], step_scores: {}, target_holds: {} })),
    ])
      .then(([res, agreement]) => {
        if (cancelled) return
        // re-decision is an investigate workflow the live intake list does not offer.
        const listed = ((res.data?.workflows ?? []) as ApiWorkflow[]).filter(
          (w) => w.run_kind === 'investigate' && w.id !== 're-decision',
        )
        setWorkflows(
          listed.map((w) => ({
            id: w.id,
            name: w.name || w.id,
            agreement: agreement.by_workflow.find((row) => row.workflow_id === w.id),
            steps: agreement.step_scores[w.id],
            targetHolds: agreement.target_holds[w.id],
          })),
        )
        setPhase('ready')
      })
      .catch(() => !cancelled && setPhase('error'))
    return () => {
      cancelled = true
    }
  }, [])

  return { workflows, phase }
}

/** Every outside tool, those nobody has confirmed first: withdrawn, then unclassified or stored as
 * read_unverified. With the capabilities a person may bind one to (#5312). */
export function useOutsideTools() {
  const [tools, setTools] = useState<ToolClass[] | null>(null)
  const [capabilities, setCapabilities] = useState<string[]>([])
  const [phase, setPhase] = useState<Phase>('loading')
  const latest = useRef(0)

  // only the newest request lands: two quick classifies must not restore an older list
  const load = useCallback(() => {
    const seq = ++latest.current
    return autonomyApi
      .tools()
      .then(({ data }) => {
        if (seq !== latest.current) return
        const rank = (t: ToolClass) =>
          t.withdrawn ? 0 : t.effect_class == null || t.effect_class === 'read_unverified' ? 1 : 2
        setTools([...data].sort((a, b) => rank(a) - rank(b)))
        setPhase('ready')
      })
      .catch(() => seq === latest.current && setPhase('error'))
  }, [])
  useEffect(() => {
    load()
    autonomyApi.capabilities().then(
      ({ data }) => setCapabilities(data),
      () => setCapabilities([]),
    )
  }, [load])

  // refetch after a failure too: a 409 may mean someone stopped meanwhile
  const classify = useCallback(
    async (name: string, effectClass: EffectClass, definitionHash?: string | null) => {
      try {
        await autonomyApi.classifyTool(name, effectClass, definitionHash)
      } finally {
        await load()
      }
    },
    [load],
  )
  const bind = useCallback(
    async (name: string, binding: ToolBindingBody | null) => {
      try {
        await autonomyApi.bindTool(name, binding)
      } finally {
        await load()
      }
    },
    [load],
  )

  return { tools, capabilities, phase, classify, bind }
}

interface StorageInfo {
  backend?: string
}
interface StorageHealthInfo {
  findings_count?: number
  cases_count?: number
}

export function useStorage() {
  const [status, setStatus] = useState<StorageInfo | null>(null)
  const [health, setHealth] = useState<StorageHealthInfo | null>(null)
  const [configured, setConfigured] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  // The status read was refused for lack of access: said so, and a retry would only be refused again.
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    setRefused(false)
    Promise.all([
      storageApi.getStatus(),
      storageApi.getHealth(),
      configApi.getPostgreSQL().catch(() => ({ data: { configured: false } })),
    ])
      .then(([s, h, pg]) => {
        if (cancelled) return
        setStatus(s.data as StorageInfo)
        setHealth(h.data as StorageHealthInfo)
        setConfigured(Boolean((pg.data as { configured?: boolean })?.configured))
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        const f = readFailure(e, 'Your role doesn’t allow reading storage status.', () => (e as { message?: string })?.message || 'Failed to load storage status')
        setError(f.text)
        setRefused(f.refused)
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const reconnect = useCallback(() => storageApi.reconnect().then(() => reload()), [reload])
  const savePostgres = useCallback(
    (connectionString: string) => configApi.setPostgreSQL(connectionString).then(() => reload()),
    [reload],
  )

  return { status, health, configured, phase, error, refused, reload, reconnect, savePostgres }
}

interface SplunkStatus {
  running?: boolean
  web_url?: string
  hec_url?: string
  username?: string
  note?: string
}

export function useSplunk() {
  const [status, setStatus] = useState<SplunkStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    localServicesApi
      .getSplunkStatus()
      .then((res) => {
        if (!cancelled) setStatus(res.data as SplunkStatus)
      })
      .catch(() => {
        if (!cancelled) setStatus(null)
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  // Splunk state takes a moment to settle
  const run = useCallback(
    (fn: () => Promise<unknown>, delayMs: number) => {
      setBusy(true)
      return fn()
        .then(() => new Promise((r) => setTimeout(r, delayMs)))
        .then(() => reload())
        .finally(() => setBusy(false))
    },
    [reload],
  )

  const start = useCallback(() => run(() => localServicesApi.startSplunk(), 2000), [run])
  const stop = useCallback(() => run(() => localServicesApi.stopSplunk(), 1000), [run])
  const restart = useCallback(() => run(() => localServicesApi.restartSplunk(), 2000), [run])

  return { status, busy, reload, start, stop, restart }
}

export function useModelAssignment() {
  const [components, setComponents] = useState<string[]>([])
  const [assignments, setAssignments] = useState<Record<string, ComponentAssignment>>({})
  const [models, setModels] = useState<AIModelInfo[]>([])
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    Promise.all([aiConfigApi.getConfig(), aiConfigApi.listModels()])
      .then(([cfg, mdl]) => {
        if (cancelled) return
        const c = cfg.data as AIConfigResponse
        setComponents(c.components)
        setAssignments(c.assignments)
        setModels(mdl.data.models)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError(e?.response?.data?.detail || e?.message || 'Failed to load AI config')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  // The PUT replaces `settings` whole, so callers carry the keys they keep. The
  // response is what was stored, so the row mirrors the server's call.
  const assign = useCallback(
    (component: string, providerId: string, modelId: string, settings: Record<string, unknown> = {}) =>
      aiConfigApi
        .setComponent(component, { provider_id: providerId, model_id: modelId, settings })
        .then((res) => {
          setAssignments((prev) => ({ ...prev, [component]: res.data }))
          notifyAgentModelsChanged()
        }),
    [],
  )

  const clearAssign = useCallback(
    (component: string) =>
      aiConfigApi.clearComponent(component).then(() => {
        setAssignments((prev) => {
          const copy = { ...prev }
          delete copy[component]
          return copy
        })
        notifyAgentModelsChanged()
      }),
    [],
  )

  return { components, assignments, models, phase, error, reload, assign, clearAssign }
}

export function useBudgets() {
  const [settings, setSettings] = useState<BudgetSettings>({ default_vk: '' })
  const [quota, setQuota] = useState<BudgetQuotaResponse | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    Promise.all([budgetsApi.get(), budgetsApi.getQuota().catch(() => ({ data: null }))])
      .then(([s, q]) => {
        if (cancelled) return
        setSettings(s.data)
        setQuota(q.data as BudgetQuotaResponse | null)
        setPhase('ready')
      })
      .catch(() => {
        if (!cancelled) setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback(async (payload: BudgetSettings) => {
    const res = await budgetsApi.set(payload)
    setSettings(res.data)
    const q = await budgetsApi.getQuota().catch(() => ({ data: null }))
    setQuota(q.data as BudgetQuotaResponse | null)
    return res.data
  }, [])

  return { settings, setSettings, quota, phase, reload, save }
}

export interface ToggleResult {
  ok: boolean
  error?: string | null
  /** refused for a missing permission */
  refused?: boolean
}

/** What a server waits on before it can start, and the action that provides it. */
export interface McpSetup {
  reason: string
  action?: string
}

export function useMcpServers() {
  const [servers, setServers] = useState<string[]>([])
  const [statuses, setStatuses] = useState<Record<string, string>>({})
  const [enabled, setEnabled] = useState<Record<string, boolean>>({})
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [missingCredentials, setMissingCredentials] = useState<Record<string, string[]>>({})
  const [setups, setSetups] = useState<Record<string, McpSetup>>({})
  // remote servers that sign in with OAuth, connected or not
  const [signsIn, setSignsIn] = useState<Record<string, boolean>>({})
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  // the read was refused for a missing permission: said as such, with no retry
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  // silent refreshes keep the grid mounted
  const fetchAll = useCallback((initial: boolean) => {
    if (initial) {
      setPhase('loading')
      setRefused(false)
    }
    return Promise.all([mcpApi.listServers(), mcpApi.getStatuses()])
      .then(([s, st]) => {
        setServers(s.data.servers || [])
        const statusList = st.data.statuses || []
        const statusDict: Record<string, string> = {}
        const enabledDict: Record<string, boolean> = {}
        const errorDict: Record<string, string> = {}
        const missingDict: Record<string, string[]> = {}
        const setupDict: Record<string, McpSetup> = {}
        const signsInDict: Record<string, boolean> = {}
        if (Array.isArray(statusList)) {
          statusList.forEach((item: {
            name?: string
            status?: string
            enabled?: boolean
            error?: string
            missing_credentials?: string[]
            setup?: string
            setup_action?: string
            oauth?: boolean
          }) => {
            if (item.name && item.status) statusDict[item.name] = item.status
            if (item.name) enabledDict[item.name] = !!item.enabled
            if (item.name && item.error) errorDict[item.name] = item.error
            if (item.name && item.missing_credentials?.length) {
              missingDict[item.name] = item.missing_credentials
            }
            if (item.name && item.setup) {
              setupDict[item.name] = { reason: item.setup, action: item.setup_action }
            }
            if (item.name && item.oauth) signsInDict[item.name] = true
          })
        }
        setStatuses(statusDict)
        setEnabled(enabledDict)
        setErrors(errorDict)
        setMissingCredentials(missingDict)
        setSetups(setupDict)
        setSignsIn(signsInDict)
        setPhase('ready')
      })
      .catch((e) => {
        if (initial) {
          setRefused(refusalOf(e) === 'permission')
          setError((e as { message?: string })?.message || 'Failed to load MCP servers')
          setPhase('error')
        }
      })
  }, [])

  useEffect(() => {
    let cancelled = false
    setError(null)
    fetchAll(true).finally(() => {
      if (cancelled) return
    })
    return () => {
      cancelled = true
    }
  }, [fetchAll, reloadKey])

  // enabling also triggers a connect; a failed connect reverts, so UI and
  // backend stay in lockstep
  const setServerEnabled = useCallback(
    async (name: string, want: boolean): Promise<ToggleResult> => {
      try {
        const res = await mcpApi.setServerEnabled(name, want)
        const { connected, error: connErr } = (res?.data || {}) as {
          connected?: boolean | null
          error?: string | null
        }
        if (want && connected === false) {
          mcpApi.setServerEnabled(name, false).catch(() => {})
          setEnabled((prev) => ({ ...prev, [name]: false }))
          return { ok: false, error: connErr }
        }
        setEnabled((prev) => ({ ...prev, [name]: want }))
        fetchAll(false)
        return { ok: true }
      } catch (e) {
        // the server's reason, e.g. the 409 naming the integrations/<id>.md that keeps it off
        return { ok: false, error: errorText(e, 'request failed'), refused: refusalOf(e) === 'permission' }
      }
    },
    [fetchAll],
  )

  return { servers, statuses, enabled, errors, missingCredentials, setups, signsIn, phase, error, refused, reload, setServerEnabled }
}

export type CostTimeRange = '24h' | '7d' | '30d' | 'all'
/** A deep link's window (ISO instants), in place of a range tab. */
export interface CostWindow { start: string; end: string }

/** One group's spend (#5905). `cost_usd` sums priced calls only: unpriced and
 *  usage-not-reported calls are counted beside it, never as $0 (#1115). Request
 *  times are each request's own, median and slowest tenth; null with none timed. */
interface CostTotals {
  calls: number
  failed_calls: number
  stopped_calls: number
  /** written before calls carried an outcome: not known to be ok */
  unrecorded_calls: number
  unpriced_calls: number
  unreported_calls: number
  input_tokens: number
  output_tokens: number
  cache_read_tokens: number
  cache_creation_tokens: number
  cost_usd: number
  cache_hit_rate: number
  p50_ms: number | null
  p90_ms: number | null
}

export interface CostModelRow extends CostTotals {
  model: string
  provider_type: string
  pricing_source: 'exact' | 'zero' | 'unknown'
}

/** `run` = an agent run kind, from the ledger; `call` = the router's own callers. */
export interface CostCallerRow extends CostTotals {
  caller: string
  source: 'run' | 'call'
}

export interface CostPoint {
  at: string
  calls: number
  failed_calls: number
  cost_usd: number
  p50_ms: number | null
  p90_ms: number | null
}

export interface CostData {
  window: { start: string; end: string; bucket: 'hour' | 'day' }
  totals: CostTotals
  by_model: CostModelRow[]
  by_caller: CostCallerRow[]
  /** Points only where calls were made; `buckets` lists every bucket of the window.
   *  by_caller is keyed `${source}:${caller}`. */
  trend: { buckets: string[]; overall: CostPoint[]; by_model: Record<string, CostPoint[]>; by_caller: Record<string, CostPoint[]> }
  not_counted: { replay: boolean; skill_scanner_model: string | null }
}

const costParams = (timeRange: CostTimeRange, window: CostWindow | null) =>
  window ? { start: window.start, end: window.end } : { time_range: timeRange }

export function useCostAnalytics(timeRange: CostTimeRange, window: CostWindow | null = null) {
  const [data, setData] = useState<CostData | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const start = window?.start
  const end = window?.end

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    api
      .get<CostData>('/analytics/cost', { params: costParams(timeRange, start && end ? { start, end } : null) })
      .then((res) => {
        if (cancelled) return
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError(errorText(e, 'request failed'))
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [timeRange, start, end, reloadKey])

  return { data, phase, error, reload }
}

/** Per workflow, version, role and model figures from GET /analytics/cost/roles (#7739). */
export interface CostRoleFigures {
  model_calls: { count: number; share: number | null }
  tokens: {
    input: number
    output: number
    total: number
    share: number | null
    not_reported_calls: number
  }
  model_time: {
    ms: number | null
    share: number | null
    timed_calls: number
    not_recorded_calls: number
  }
  dollars: {
    cost_usd: number | null
    share: number | null
    priced_calls: number
    not_priced_calls: number
    usage_not_reported_calls: number
    local_calls_no_dollar_figure: number
  }
}

export interface CostRoleRow extends CostRoleFigures {
  role: string
  models: string[]
  model_note: string | null
  runs: number
  judged: boolean
  note: string | null
  tool_sequences: {
    runs_with_calls: number
    distinct: number
    most_common_runs: number
    most_common_share: number | null
  }
  reversals: {
    containment: number
    phase_declined: number
  }
}

export interface CostWorkflowRow {
  workflow_id: string
  workflow_version: number | null
  version_note: string | null
  runs: number
  judged: boolean
  totals: CostRoleFigures
  reversals: {
    containment: number
    case: number
  }
  roles: CostRoleRow[]
}

export interface CostRolesData {
  window: { start: string; end: string }
  floor: number
  runs: {
    counted: number
    left_out: {
      not_finished: number
      no_ledger: number
      no_run_record: number
    }
  }
  workflows: CostWorkflowRow[]
}

export function useCostRoles(timeRange: CostTimeRange, window: CostWindow | null = null) {
  const [data, setData] = useState<CostRolesData | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const start = window?.start
  const end = window?.end

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    api
      .get<CostRolesData>('/analytics/cost/roles', { params: costParams(timeRange, start && end ? { start, end } : null) })
      .then((res) => {
        if (cancelled) return
        setData(res.data)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError(errorText(e, 'request failed'))
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [timeRange, start, end, reloadKey])

  return { data, phase, error, reload }
}

export type CostCall = RecordedCall

export interface CostCallsFilter {
  caller?: string
  source?: 'run' | 'call'
  model?: string
  outcome?: 'failed'
}

/** The newest calls of the window for one caller, model or outcome; null filter reads nothing. */
export function useCostCalls(timeRange: CostTimeRange, window: CostWindow | null, filter: CostCallsFilter | null) {
  const [calls, setCalls] = useState<CostCall[]>([])
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])
  const key = filter && JSON.stringify([timeRange, window, filter])

  useEffect(() => {
    if (!key) return
    const [range, win, f] = JSON.parse(key) as [CostTimeRange, CostWindow | null, CostCallsFilter]
    let cancelled = false
    setPhase('loading')
    setError(null)
    api
      .get<{ calls: CostCall[] }>('/analytics/cost/calls', { params: { ...costParams(range, win), ...f } })
      .then((res) => {
        if (cancelled) return
        setCalls(res.data.calls)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setError(errorText(e, 'request failed'))
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [key, reloadKey])

  return { calls, phase, error, reload }
}

export interface IntegrationsConfig {
  enabled_integrations: string[]
  integrations: Record<string, Record<string, unknown>>
  // Per-integration {secretField: isSet} — booleans only, never the values.
  secrets_set: Record<string, Record<string, boolean>>
  // Result of the last Test per integration; untested ids are absent.
  last_test: Record<string, LastTest>
  // Instance id -> the integration it is an instance of (#5353).
  instances: Record<string, string>
  // Per integration: whether it offers another instance, and why not.
  instances_allowed: Record<string, { allowed: boolean; reason?: string | null }>
}

/** POST /config/integrations: what a save that created instances copied to each. */
export interface InstanceCreated {
  classes: number
  bindings: number
  not_copied?: string
}

export function useIntegrationsConfig() {
  const [config, setConfig] = useState<IntegrationsConfig>({
    enabled_integrations: [],
    integrations: {},
    secrets_set: {},
    last_test: {},
    instances: {},
    instances_allowed: {},
  })
  const [custom, setCustom] = useState<IntegrationMetadata[] | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    // custom-integration metadata first, so getAllIntegrations() is complete
    loadCustomIntegrations()
      .then((list) => {
        if (cancelled) return
        setCustom(list)
        configApi
          .getIntegrations()
          .then((res) => {
            if (cancelled) return
            const d = res.data as Partial<IntegrationsConfig> & { error?: string }
            setConfig({
              enabled_integrations: d.enabled_integrations || [],
              integrations: d.integrations || {},
              secrets_set: d.secrets_set || {},
              last_test: d.last_test || {},
              instances: d.instances || {},
              instances_allowed: d.instances_allowed || {},
            })
            // the endpoint answers 200 with an `error` when it could not read the store
            setPhase(d.error ? 'error' : 'ready')
          })
          .catch(() => {
            if (!cancelled) setPhase('error')
          })
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const saveIntegration = useCallback(
    async (integrationId: string, fieldConfig: Record<string, unknown>) => {
      const integrations = { ...config.integrations, [integrationId]: fieldConfig }
      // extensions keep configure/enable separate: saving must not flip the gate
      const isExtension = Object.prototype.hasOwnProperty.call(fieldConfig, 'connectorUrl')
      const enabled_integrations =
        isExtension || config.enabled_integrations.includes(integrationId)
          ? config.enabled_integrations
          : [...config.enabled_integrations, integrationId]
      const { data: saved } = await configApi.setIntegrations({ enabled_integrations, integrations })
      // refetch, so no plaintext lingers and a just-entered secret reads as "set"
      try {
        const res = await configApi.getIntegrations()
        const d = res.data as Partial<IntegrationsConfig>
        setConfig({
          enabled_integrations: d.enabled_integrations ?? enabled_integrations,
          integrations: d.integrations ?? {},
          secrets_set: d.secrets_set ?? config.secrets_set,
          last_test: d.last_test ?? config.last_test,
          instances: d.instances ?? config.instances,
          instances_allowed: d.instances_allowed ?? config.instances_allowed,
        })
      } catch {
        setConfig({ ...config, enabled_integrations, integrations })
      }
      return (saved as { instances_created?: Record<string, InstanceCreated> } | undefined)?.instances_created
    },
    [config],
  )

  // re-POSTing the redacted config is safe: blank secrets are kept server-side
  // writeRow: store an empty row when none is saved, so the switch holds (LogLM intake, #6089)
  const setIntegrationEnabled = useCallback(
    async (integrationId: string, enabled: boolean, writeRow = false) => {
      const enabled_integrations = enabled
        ? Array.from(new Set([...config.enabled_integrations, integrationId]))
        : config.enabled_integrations.filter((id) => id !== integrationId)
      const integrations =
        writeRow && !config.integrations[integrationId] ? { ...config.integrations, [integrationId]: {} } : config.integrations
      await configApi.setIntegrations({ enabled_integrations, integrations })
      setConfig({ ...config, enabled_integrations, integrations })
    },
    [config],
  )

  const reloadCustom = () => loadCustomIntegrations().then(setCustom)

  return { config, custom, reloadCustom, phase, reload, saveIntegration, setIntegrationEnabled }
}

export interface S3Config {
  bucket_name: string
  region: string
  auth_method: string
  aws_profile: string
  access_key_id: string
  secret_access_key: string
  session_token: string
  parquet_prefix: string
  configured: boolean
}

const S3_DEFAULTS: S3Config = {
  bucket_name: '',
  region: 'us-east-1',
  auth_method: 'credentials',
  aws_profile: '',
  access_key_id: '',
  secret_access_key: '',
  session_token: '',
  parquet_prefix: '',
  configured: false,
}

export function useS3() {
  const [config, setConfig] = useState<S3Config>(S3_DEFAULTS)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  // the read was refused for a missing permission: said as such, with no retry
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    setRefused(false)
    configApi
      .getS3()
      .then((res) => {
        if (cancelled) return
        setConfig((prev) => ({ ...prev, ...(res.data as Partial<S3Config>) }))
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setRefused(refusalOf(e) === 'permission')
        setError((e as { message?: string })?.message || 'Failed to load S3 config')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback(
    (next: S3Config) => configApi.setS3(next).then(() => setConfig({ ...next, configured: true })),
    [],
  )

  return { config, setConfig, phase, error, refused, reload, save }
}

export interface KafkaConfig {
  enabled: boolean
  bootstrap_servers: string
  consumer_group: string
  topics: string[]
  auto_offset_reset: string
  security_protocol: string
  sasl_mechanism: string | null
  sasl_username: string | null
  max_poll_records: number
  session_timeout_ms: number
}

interface KafkaStats {
  connected: boolean
  messages_consumed: number
  messages_enqueued: number
  duplicates_skipped: number
  last_message_at: string | null
  last_error: string | null
}

const KAFKA_DEFAULTS: KafkaConfig = {
  enabled: false,
  bootstrap_servers: 'localhost:9092',
  consumer_group: 'vigil-soc',
  topics: [],
  auto_offset_reset: 'latest',
  security_protocol: 'PLAINTEXT',
  sasl_mechanism: null,
  sasl_username: null,
  max_poll_records: 500,
  session_timeout_ms: 30000,
}

export function useKafka() {
  const [config, setConfig] = useState<KafkaConfig>(KAFKA_DEFAULTS)
  const [stats, setStats] = useState<KafkaStats | null>(null)
  const [daemonReachable, setDaemonReachable] = useState(false)
  const [phase, setPhase] = useState<Phase>('loading')
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  const loadStatus = useCallback(() => {
    return kafkaApi
      .getStatus()
      .then((res) => {
        const data = res.data as { daemon_reachable?: boolean; stats?: KafkaStats }
        setDaemonReachable(!!data.daemon_reachable)
        setStats(data.stats || null)
      })
      .catch(() => setDaemonReachable(false))
  }, [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    // a failed config read is an error, not an empty config; a failed status read is only "daemon unreachable"
    let failed = false
    setRefused(false)
    kafkaApi
      .getConfig()
      .then((res) => {
        if (!cancelled) setConfig((prev) => ({ ...prev, ...(res.data as Partial<KafkaConfig>) }))
      })
      .catch((e) => {
        failed = true
        if (!cancelled) setRefused(refusalOf(e) === 'permission')
      })
      .finally(() => {
        if (!cancelled) {
          loadStatus().finally(() => !cancelled && setPhase(failed ? 'error' : 'ready'))
        }
      })
    const t = setInterval(() => !cancelled && loadStatus(), 5000)
    return () => {
      cancelled = true
      clearInterval(t)
    }
  }, [loadStatus, reloadKey])

  const save = useCallback(
    (next: KafkaConfig) =>
      kafkaApi
        .setConfig({
          ...next,
          sasl_mechanism: next.sasl_mechanism || null,
          sasl_username: next.sasl_username || null,
        })
        .then(() => loadStatus()),
    [loadStatus],
  )

  return { config, setConfig, stats, daemonReachable, phase, refused, reload, save }
}

export interface DarktraceConfig {
  enabled: boolean
  url: string
  max_body_kb: number
  webhook_secret: string
  configured: boolean
}

const DARKTRACE_DEFAULTS: DarktraceConfig = {
  enabled: false,
  url: '',
  max_body_kb: 1024,
  webhook_secret: '',
  configured: false,
}

export function useDarktrace() {
  const [config, setConfig] = useState<DarktraceConfig>(DARKTRACE_DEFAULTS)
  const [phase, setPhase] = useState<Phase>('loading')
  const [refused, setRefused] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setRefused(false)
    configApi
      .getDarktrace()
      .then((res) => {
        if (cancelled) return
        setConfig((prev) => ({ ...prev, ...(res.data as Partial<DarktraceConfig>), webhook_secret: '' }))
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setRefused(refusalOf(e) === 'permission')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const save = useCallback((next: DarktraceConfig) => {
    // a blank webhook_secret would overwrite the stored one
    const base = { enabled: next.enabled, url: next.url, max_body_kb: next.max_body_kb }
    const payload = next.webhook_secret
      ? { ...base, webhook_secret: next.webhook_secret }
      : base
    return configApi.setDarktrace(payload).then(() => setConfig((prev) => ({ ...prev, webhook_secret: '', configured: prev.configured || Boolean(next.webhook_secret) })))
  }, [])

  return { config, setConfig, phase, refused, reload, save }
}

export interface DetectionSource {
  id: string
  name: string
  type: 'git' | 'local'
  git_url: string
  format: string
  subdirectory: string
  story_subdirectory: string
  rule_count: number
  last_updated: string | null
  status: string
  /** Vigil opens pull requests for its live rules of this format here */
  deploy_target?: boolean
  /** A vendor repo Vigil ships as a source: never a deploy target */
  vendor_repo?: boolean
  /** The person said this non-github.com host is GitHub Enterprise */
  github_enterprise?: boolean
  /** A rule library's branch or tag, and the commit its files were taken at */
  ref?: string
  commit?: string | null
}

interface DetectionStats {
  total_rules: number
  sources_count: number
  by_format: Record<string, number>
}

export interface AddSourcePayload {
  name: string
  source_type: 'git' | 'local'
  format: 'sigma' | 'splunk' | 'elastic' | 'kql' | 'falco' | 'tetragon' | 'seclang' | 'auto'
  url?: string
  path?: string
  subdirectory?: string
  story_subdirectory?: string
  deploy_target?: boolean
  github_enterprise?: boolean
}

export function useDetectionRules() {
  const [sources, setSources] = useState<DetectionSource[]>([])
  const [stats, setStats] = useState<DetectionStats | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  // why the server refuses source writes on this deployment (a per-pod State Directory)
  const [writesRefused, setWritesRefused] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    setPhase('loading')
    setError(null)
    setRefused(false)
    Promise.all([detectionRulesApi.listSources(), detectionRulesApi.getStats()])
      .then(([s, st]) => {
        if (cancelled) return
        setSources((s.data.sources || []) as DetectionSource[])
        setWritesRefused(s.data.writes_refused || null)
        setStats(st.data as DetectionStats)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        setRefused(refusalOf(e) === 'permission')
        setError(e?.response?.data?.detail || e?.message || 'Failed to load detection rules')
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey])

  const addSource = useCallback(
    (data: AddSourcePayload) => detectionRulesApi.addSource(data).then(() => reload()),
    [reload],
  )
  const removeSource = useCallback(
    (id: string, deleteFiles: boolean) =>
      detectionRulesApi.removeSource(id, deleteFiles).then(() => reload()),
    [reload],
  )
  const updateSource = useCallback(
    (id: string) => detectionRulesApi.updateSource(id).then(() => reload()),
    [reload],
  )
  const setDeployTarget = useCallback(
    (id: string, on: boolean, githubEnterprise?: boolean) =>
      detectionRulesApi.setDeployTarget(id, on, githubEnterprise).then(() => reload()),
    [reload],
  )
  // A rule library's reads and imports are detectionRulesApi.readLibrary/importLibrary (the dialogs).
  const removeLibrary = useCallback(
    (id: string) => detectionRulesApi.removeLibrary(id).then(() => reload()),
    [reload],
  )
  const updateAll = useCallback(
    () =>
      detectionRulesApi.updateAll().then((res) => {
        reload()
        return (res.data?.results || []) as { success: boolean }[]
      }),
    [reload],
  )

  return { sources, stats, phase, error, refused, writesRefused, reload, addSource, removeSource, removeLibrary, updateSource, updateAll, setDeployTarget }
}

const JOB_POLL_MS = 1000

// History imports and finding/case uploads each show only their own jobs.
const isHistory = (dataType: string) => dataType === 'history'

export function useIngestionJob(dataType: 'finding' | 'history' = 'finding') {
  const [job, setJob] = useState<IngestionJob | null>(null)
  const [attaching, setAttaching] = useState(true)

  useEffect(() => {
    let cancelled = false
    ingestionApi
      .listJobs()
      .then((res) => {
        if (cancelled) return
        const jobs = (res.data || []).filter((j) => isHistory(j.data_type) === isHistory(dataType))
        setJob(jobs.find((j) => j.status === 'running') || jobs[0] || null)
      })
      .catch(() => undefined)
      .finally(() => {
        if (!cancelled) setAttaching(false)
      })
    return () => {
      cancelled = true
    }
  }, [dataType])

  useEffect(() => {
    if (job?.status !== 'running') return
    let cancelled = false
    const timer = setInterval(() => {
      ingestionApi
        .getJob(job.job_id)
        .then((res) => {
          if (!cancelled) setJob(res.data)
        })
        .catch(() => undefined)
    }, JOB_POLL_MS)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [job?.job_id, job?.status])

  const upload = useCallback(
    (file: File, sourceSystem?: string) =>
      ingestionApi.uploadFile(file, dataType, sourceSystem).then((res) => setJob(res.data)),
    [dataType],
  )

  // any other request that answers with a job (a connected-source import)
  const start = useCallback(
    (request: Promise<{ data: IngestionJob }>) => request.then((res) => setJob(res.data)),
    [],
  )

  return { job, attaching, upload, start }
}

/** The hosts emulators may run on (GET/PUT /api/autonomy/emulation). */
export function useEmulation() {
  const [data, setData] = useState<Emulation | null>(null)
  const [failed, setFailed] = useState(false)
  // only the newest read or save lands: a slow re-read must not undo a save that answered first
  const latest = useRef(0)
  const load = useCallback(() => {
    const seq = ++latest.current
    return autonomyApi
      .emulation()
      .then((r) => {
        if (seq !== latest.current) return
        setData(r.data)
        setFailed(false)
      })
      .catch(() => seq === latest.current && setFailed(true))
  }, [])
  useEffect(() => {
    void load()
  }, [load])
  // refetch after a failure too: a 409 may mean someone stopped or edited meanwhile
  const save = useCallback(
    async (body: Parameters<typeof autonomyApi.updateEmulation>[0]) => {
      const seq = ++latest.current
      try {
        const { data: saved } = await autonomyApi.updateEmulation(body)
        if (seq === latest.current) setData(saved)
      } catch (err) {
        await load()
        throw err
      }
    },
    [load],
  )
  // blocked reads the ceiling and the tools' classes: re-read when either changes
  return { data, failed, save, reload: load }
}
