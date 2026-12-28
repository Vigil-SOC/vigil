/* ============================================================
   Settings · AI models · Keys

   Bifrost holds one provider per upstream and any number of keys under it,
   each with its own weight, model allow-list and health. That is the shape
   here: one row per key, the provider named under it, and a key is the unit you edit.

   There is no separate "test connection" — Bifrost validates a credential
   upstream when it accepts the write and reports the verdict as the key's
   `status`, so saving is testing.
   ============================================================ */
import { useEffect, useMemo, useRef, useState } from 'react'
import { Icon } from '../../shared/icons'
import {
  ConfirmDialog,
  EmptyState,
  Field,
  NumberInput,
  PasswordInput,
  Popup,
  Select,
  SettingsCard,
  TextInput,
  Toggle,
} from '../../shared/ui'
import { LevelBadge } from '../../shared/LevelBadge'
import { useBifrostProviders, useProviderModels, bifrostError, gatewayFailure } from './useBifrost'
import {
  bifrostApi,
  keyRefusal,
  refusalText,
  isMasked,
  secretText,
  secretEnvRef,
  COMMON_PROVIDERS,
  BASE_URL_PROVIDERS,
  CUSTOM_PROVIDER_NAME,
  type BifrostProvider,
  type KeyVerdict,
  type BifrostKey,
  type BifrostKeyWrite,
} from '../../services/bifrostApi'
import { aiConfigApi } from '../../services/api'
import type { SectionProps } from './types'
import { urlIsLoopback } from '../../shared/loopback'
import {
  AGENT_MODELS_CHANGED,
  KEY_SAVED_UNSET,
  MODEL_UNSET_NOTE,
  chatModelUnset,
  requestAgentModelPick,
} from './modelPrompt'
import './aiModels.css'
import { providerLabel } from './providerLabels'

export const KEYS_CARD_ID = 'ai-keys'

// Lemonade is not a Bifrost built-in: the preset fills the custom form with
// the route-profile name and Lemonade's default Docker-host address.
const LEMONADE_PROVIDER = 'lemonade'
const LEMONADE_BASE_URL = 'http://host.docker.internal:13305/v1'
type AddProviderKind = 'built-in' | 'custom' | 'lemonade'
// the built-in picker's escape hatch to a free-text identifier Bifrost validates
const OTHER_BUILT_IN = '__other__'

// Only the two outcomes a check actually decided are a level: routable is
// Good, rejected is Poor. A probe that could not run is a chip, never Fair,
// and no verdicts at all (the check failed) draws nothing.
function KeyHealth({ status, description, verdict }: {
  status?: string
  description?: string
  verdict?: KeyVerdict
}) {
  const why = verdict?.description || description || status
  if (verdict?.health === 'healthy') return <LevelBadge variant="pill" level="good" />
  if (verdict?.health === 'rejected') {
    return (
      <span title={why}>
        <LevelBadge variant="pill" level="poor" />
      </span>
    )
  }
  if (verdict?.health === 'disabled') return <span className="chip">Disabled</span>
  if (verdict?.health === 'not_checked') {
    return <span className="chip" title={why || "Couldn't reach Vertex to check this key."}>Not checked</span>
  }
  if (verdict?.health === 'unverifiable') return <span className="chip" title={why}>Unverifiable</span>
  return <span className="chip" title={verdict ? why : status}>Unverified</span>
}

/** An express key carries an API key in `value`. A service account does not. */
function isExpressKey(key: BifrostKey): boolean {
  return Boolean(secretText(key.value)) && !secretText(key.vertex_key_config?.auth_credentials)
}

/** Healthy, not-yet-checked, unlistable, or a probe that could not run
    (`not_checked`, a Vertex express key). A refused, disabled, or seed key is not. */
function keyCanTakeModel(verdict?: KeyVerdict) {
  const health = verdict?.health
  return (
    health === 'healthy' ||
    health === 'unverified' ||
    health === 'unverifiable' ||
    health === 'not_checked'
  )
}

interface AiProvidersPanelProps extends SectionProps {
  /** the page head's Add provider asked for the dialog; the panel opens it once, then calls onAddProviderOpened */
  addProviderRequested?: boolean
  onAddProviderOpened?: () => void
  /** a provider card's gear asked for that provider's keys; opened once, then onManageKeysOpened */
  manageKeysRequested?: string | null
  onManageKeysOpened?: () => void
}

export default function AiProvidersPanel({
  notify,
  addProviderRequested,
  onAddProviderOpened,
  manageKeysRequested,
  onManageKeysOpened,
}: AiProvidersPanelProps) {
  const {
    providers,
    shown,
    keys,
    seeds,
    verdicts,
    phase,
    error,
    down,
    reload,
    saveKey,
    removeKey,
    addProvider,
    setBaseUrl,
    removeProvider,
  } = useBifrostProviders()
  const [editing, setEditing] = useState<{ provider: string; key: BifrostKey | null } | null>(null)
  // a first key takes the place of the provider's unset seed key rather than sitting beside it
  const targetId = (e: { provider: string; key: BifrostKey | null }) =>
    e.key?.id || ((keys[e.provider] || []).length === 0 ? (seeds[e.provider] || [])[0]?.id : undefined) || null
  // The header "Add key" picks the provider first when there is more than one.
  const [pickProvider, setPickProvider] = useState<string | null>(null)
  const [addingProvider, setAddingProvider] = useState(false)
  useEffect(() => {
    if (!addProviderRequested) return
    setAddingProvider(true)
    onAddProviderOpened?.()
  }, [addProviderRequested, onAddProviderOpened])
  // The provider whose key list is open (from a card's gear); its Edit and Add key hand off to KeyDialog.
  const [keyProvider, setKeyProvider] = useState<string | null>(null)
  useEffect(() => {
    if (!manageKeysRequested) return
    setKeyProvider(manageKeysRequested)
    onManageKeysOpened?.()
  }, [manageKeysRequested, onManageKeysOpened])
  const [newProvider, setNewProvider] = useState('')
  const [newBaseUrl, setNewBaseUrl] = useState('')
  const [newProviderKind, setNewProviderKind] = useState<AddProviderKind>('built-in')
  const [newKeyLess, setNewKeyLess] = useState(false)
  // the built-in Select's value: a listed name, OTHER_BUILT_IN, or '' for none yet
  const [builtInChoice, setBuiltInChoice] = useState('')
  const newCustom = newProviderKind !== 'built-in'
  const lemonadePreset = newProviderKind === 'lemonade'
  const lemonadeHeld = providers.some((p) => p.name === LEMONADE_PROVIDER)
  const [editingProvider, setEditingProvider] = useState<BifrostProvider | null>(null)
  const [confirmDel, setConfirmDel] = useState<
    { kind: 'key'; provider: string; key: BifrostKey } | { kind: 'provider'; provider: string } | null
  >(null)
  const [busy, setBusy] = useState(false)
  const [rechecking, setRechecking] = useState<string | null>(null)
  const recheck = async (keyId: string) => {
    setRechecking(keyId)
    try {
      await bifrostApi.recheckKey(keyId)
      reload()
    } catch (e) {
      notify('err', bifrostError(e, 'Could not check this key.'))
    } finally {
      setRechecking(null)
    }
  }
  // null until the assignment read lands, so the prompt does not flash on load
  const [unset, setUnset] = useState<boolean | null>(null)
  const [askModel, setAskModel] = useState(false)
  // A key save and a model save both read assignments. A slower earlier read
  // must not put the banner back after Chat has been set.
  const assignGen = useRef(0)

  const readAssignments = () => {
    const mine = ++assignGen.current
    return aiConfigApi
      .getConfig()
      .then(({ data }) => {
        const open = chatModelUnset(data.assignments)
        if (mine === assignGen.current) setUnset(open)
        return open
      })
      .catch(() => {
        if (mine === assignGen.current) setUnset(null)
        return null
      })
  }

  useEffect(() => {
    let live = true
    const load = () => {
      const mine = ++assignGen.current
      aiConfigApi
        .getConfig()
        .then(({ data }) => {
          if (live && mine === assignGen.current) setUnset(chatModelUnset(data.assignments))
        })
        .catch(() => {
          if (live && mine === assignGen.current) setUnset(null)
        })
    }
    load()
    window.addEventListener(AGENT_MODELS_CHANGED, load)
    return () => {
      live = false
      window.removeEventListener(AGENT_MODELS_CHANGED, load)
    }
  }, [phase])

  // A refused key is not something to assign from. The seeded Ollama URL that
  // nothing answers at is Poor, and prompting there would send the person to
  // pick a model the gateway has already refused.
  const canAssign =
    !!verdicts &&
    shown.some(
      (p) =>
        !!p.custom_provider_config?.is_key_less ||
        (keys[p.name] || []).some((k) => keyCanTakeModel(verdicts.keys[k.id])),
    )
  const needsModel = unset === true && canAssign

  // a key-less custom provider has nothing to add a key to
  const keyable = providers.filter((p) => !p.custom_provider_config?.is_key_less)
  const addKey = () => {
    if (keyable.length === 1) setEditing({ provider: keyable[0].name, key: null })
    else if (keyable.length > 1) setPickProvider(keyable[0].name)
  }

  const closeAddProvider = () => {
    setAddingProvider(false)
    setNewProvider('')
    setNewBaseUrl('')
    setNewProviderKind('built-in')
    setNewKeyLess(false)
    setBuiltInChoice('')
  }

  const chooseProviderKind = (kind: AddProviderKind) => {
    if (kind === newProviderKind) return
    setBuiltInChoice('')
    if (kind === 'lemonade') {
      setNewProviderKind(kind)
      setNewProvider(LEMONADE_PROVIDER)
      setNewBaseUrl(LEMONADE_BASE_URL)
      setNewKeyLess(true)
      return
    }
    if (kind === 'built-in') {
      // The picker starts empty, so no name or host from another type carries over.
      setNewProvider('')
      setNewBaseUrl('')
      setNewKeyLess(false)
    }
    setNewProviderKind(kind)
  }

  const customName = newProvider.trim().toLowerCase()
  const builtInOptions = useMemo(
    () => [
      ...COMMON_PROVIDERS.filter((n) => !providers.some((p) => p.name === n)).map((n) => ({ value: n, label: n })),
      { value: OTHER_BUILT_IN, label: 'Other built-in provider…' },
    ],
    [providers],
  )
  const customInvalid = newCustom && (!CUSTOM_PROVIDER_NAME.test(customName) || !newBaseUrl.trim())

  const handleAddProvider = async () => {
    const name = newProvider.trim().toLowerCase()
    if (!name) return
    const held = providers.some((p) => p.name === name)
    if (newCustom && held) {
      // never reuse a name: creating over a built-in must not be possible
      notify('err', `A provider called ${name} already exists.`)
      return
    }
    const baseUrl = newCustom || BASE_URL_PROVIDERS.includes(name) ? newBaseUrl.trim() : ''
    setBusy(true)
    try {
      if (newCustom) {
        // the URL rides on the create: a custom provider has no default host to fall back to
        await addProvider(name, {
          network_config: { base_url: baseUrl },
          custom_provider_config: { base_provider_type: 'openai', is_key_less: newKeyLess },
        })
      } else if (!held) {
        // Bifrost may already hold it, seeded but not set up: no create, then
        // straight to its key
        await addProvider(name)
      }
    } catch (e) {
      notify('err', bifrostError(e, 'Bifrost rejected that provider name.'))
      setBusy(false)
      return
    }
    // The URL is a second write, so the provider can exist without it.
    let urlError: string | null = null
    if (baseUrl && !newCustom) {
      try {
        await setBaseUrl(name, baseUrl)
      } catch (e) {
        urlError = bifrostError(e, 'Bifrost rejected that base URL.')
      }
    }
    setBusy(false)
    closeAddProvider()
    if (urlError) notify('err', `Provider ${name} added, but its base URL was not saved: ${urlError}`)
    else if (newCustom && newKeyLess) notify('ok', `Provider ${name} added. It needs no key.`)
    else if (!held) notify('ok', `Provider ${name} added. Add a key to make it routable.`)
    if (held) setEditing({ provider: name, key: null })
  }

  const handleDelete = async () => {
    if (!confirmDel) return
    setBusy(true)
    try {
      if (confirmDel.kind === 'key') {
        await removeKey(confirmDel.provider, confirmDel.key.id)
        notify('ok', `Deleted key ${confirmDel.key.name}.`)
      } else {
        await removeProvider(confirmDel.provider)
        notify('ok', `Deleted provider ${confirmDel.provider}.`)
      }
      setConfirmDel(null)
    } catch (e) {
      notify('err', bifrostError(e, 'Delete failed.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <SettingsCard
      wide
      id={KEYS_CARD_ID}
      title="Keys"
      desc="A provider can hold several keys; traffic is shared by weight and moves to another key if one is rejected. Saving a key tests it."
      actions={
        <button className="btn ghost" disabled={keyable.length === 0} onClick={addKey}>
          <Icon name="plus" /> Add key
        </button>
      }
    >
      {phase === 'loading' && <EmptyState loading compact icon="sparkle" title="Loading gateway config…" />}
      {phase === 'error' && (
        <EmptyState
          error
          compact
          icon="alert"
          title={gatewayFailure(down)}
          body={error}
          primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }}
        />
      )}
      {phase === 'ready' && verdicts === null && (
        <EmptyState
          error
          compact
          icon="alert"
          title="Couldn’t check whether these keys can route"
          body="Health is left blank rather than guessed: the gateway's own status cannot tell a refused credential from one it was unable to check."
          primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }}
        />
      )}
      {phase === 'ready' && shown.length === 0 && (
        <EmptyState
          compact
          icon="sparkle"
          title="No providers configured"
          body="Add a provider and give it a key before using AI analysis, workflow generation, or agent chat."
          primary={{ label: 'Add provider', onClick: () => setAddingProvider(true), icon: 'plus' }}
        />
      )}
      {phase === 'ready' && needsModel && (
        <div className="aim-banner aim-prompt" role="status">
          <Icon name="info" size={17} />
          <span>{MODEL_UNSET_NOTE}</span>
          <button type="button" className="btn primary" onClick={requestAgentModelPick}>
            Pick a model
          </button>
        </div>
      )}
      {phase === 'ready' && shown.length > 0 && (
        <div className="table-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th style={{ minWidth: 'var(--col-main-min)' }}>
                  Key
                  <span className="col-low-note">Credential, share and models allowed are hidden while Ask Vigil is open</span>
                </th>
                <th className="col-low">Credential</th><th className="col-low">Share</th><th className="col-low">Models allowed</th><th>Health</th>
                <th className="col-act" style={{ textAlign: 'right' }}>Edit</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((p) => {
                const pk = keys[p.name] || []
                const live = pk.filter((k) => k.enabled !== false)
                const totalWeight = live.reduce((n, k) => n + (Number(k.weight) || 0), 0)
                if (pk.length === 0) {
                  return (
                    <tr key={p.name}>
                      <td>
                        <div className="flex flex-col">
                          <span className="font-medium">{p.name}</span>
                          <span className="text-xs text-tx-3 truncate" style={{ maxWidth: 220 }}>
                            {p.custom_provider_config
                              ? 'Custom provider'
                              : p.provider_status && p.provider_status !== 'active' ? p.provider_status : 'Provider'}
                            <BaseUrlTag provider={p} />
                          </span>
                        </div>
                      </td>
                      <td colSpan={4} className="text-sm text-tx-3">
                        <span className="inline-flex items-center gap-1.5">
                          {p.custom_provider_config?.is_key_less
                            ? 'No API key needed — this provider routes without one'
                            : 'No key — this provider cannot route'}
                          {needsModel && p.custom_provider_config?.is_key_less && (
                            <button
                              type="button"
                              className="chip aim-model-chip"
                              title="Chat has no model yet. Agents without their own use it."
                              onClick={requestAgentModelPick}
                            >
                              No model
                            </button>
                          )}
                        </span>
                      </td>
                      <td className="col-act" style={{ textAlign: 'right' }}>
                        <div className="inline-flex gap-1.5">
                          <EditProviderButton provider={p} onEdit={setEditingProvider} />
                          {!p.custom_provider_config?.is_key_less && (
                            <button className="btn ghost" onClick={() => setEditing({ provider: p.name, key: null })}>
                              <Icon name="plus" size={14} /> Add key
                            </button>
                          )}
                          <button
                            className="btn ghost icon"
                            title="Delete provider"
                            onClick={() => setConfirmDel({ kind: 'provider', provider: p.name })}
                          >
                            <Icon name="trash" size={15} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                }
                return pk.map((k) => (
                  <tr key={`${p.name}/${k.id}`}>
                    <td>
                      <div className="flex flex-col">
                        <span className="font-medium">{k.name}</span>
                        <span className="text-xs text-tx-3 truncate" style={{ maxWidth: 220 }}>
                          {p.name}{k.enabled === false ? ' · Disabled' : ''}
                          <BaseUrlTag provider={p} />
                        </span>
                      </div>
                    </td>
                    {/* text in a span: a utility font-size on the cell would hold a hidden column open */}
                    <td className="col-low">
                      {!secretText(k.value) &&
                      k.bedrock_key_config &&
                      !secretText(k.bedrock_key_config.access_key) ? (
                        // A workload key holds no credential: the gateway's AWS role signs.
                        <span className="text-xs">Workload IAM role</span>
                      ) : (
                        <span className="font-mono text-xs">
                          {secretText(k.value) || (k.ollama_key_config ? secretText(k.ollama_key_config.url) : '—')}
                        </span>
                      )}
                    </td>
                    <td className="col-low">
                      {k.enabled !== false && totalWeight > 0
                        ? `${Math.round(((Number(k.weight) || 0) / totalWeight) * 100)}%`
                        : '—'}
                    </td>
                    <td className="col-low">
                      <span className="text-xs">{k.models?.includes('*') ? 'All models' : `${k.models?.length || 0} allowed`}</span>
                    </td>
                    <td>
                      <span className="inline-flex items-center gap-1.5">
                        {verdicts && <KeyHealth status={k.status} description={k.description} verdict={verdicts.keys[k.id]} />}
                        {needsModel && keyCanTakeModel(verdicts?.keys[k.id]) && (
                          <button
                            type="button"
                            className="chip aim-model-chip"
                            title="Chat has no model yet. Agents without their own use it."
                            onClick={requestAgentModelPick}
                          >
                            No model
                          </button>
                        )}
                      </span>
                    </td>
                    <td className="col-act" style={{ textAlign: 'right' }}>
                      <div className="inline-flex gap-1.5">
                        {p.name === 'vertex' && isExpressKey(k) && (
                          <button
                            className="btn ghost"
                            disabled={rechecking === k.id}
                            onClick={() => recheck(k.id)}
                          >
                            Test again
                          </button>
                        )}
                        <EditProviderButton provider={p} onEdit={setEditingProvider} />
                        <button
                          className="btn ghost"
                          title="Edit"
                          onClick={() => setEditing({ provider: p.name, key: k })}
                        >
                          Edit
                        </button>
                        <button
                          className="btn ghost icon"
                          title="Delete key"
                          onClick={() => setConfirmDel({ kind: 'key', provider: p.name, key: k })}
                        >
                          <Icon name="trash" size={15} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              })}
            </tbody>
          </table>
        </div>
      )}

      <Popup open={addingProvider} onClose={closeAddProvider} title="Add provider" width={440}>
        <Field
          label="Type"
          hint={
            lemonadePreset
              ? 'AMD Lemonade Server on hardware you control, through its OpenAI-compatible API.'
              : newCustom
                ? 'A server of your own that speaks the OpenAI API (vLLM, LM Studio, a LAN gateway), under a name you choose.'
                : 'A provider Bifrost already knows by name.'
          }
        >
          <Select
            label="Type"
            value={newProviderKind}
            options={[
              { value: 'built-in', label: 'Built-in' },
              // DropOption has no disabled state: a held lemonade simply isn't offered
              ...(lemonadeHeld ? [] : [{ value: 'lemonade', label: 'Lemonade (AMD)' }]),
              { value: 'custom', label: 'Custom (OpenAI-compatible)' },
            ]}
            onSelect={(v) => chooseProviderKind(v as AddProviderKind)}
          />
        </Field>
        <div className="mt-3.5">
          <Field
            label="Provider name"
            hint={
              lemonadePreset
                ? 'Fixed by the preset: models route as lemonade/model, and the shipped route profile applies to that name.'
                : newCustom
                  ? 'Lowercase letters, digits and dashes. Models are routed as name/model, and the name cannot be a built-in provider.'
                  : "Bifrost's own identifier for the upstream. It validates the name and reports back if it doesn't know it."
            }
            error={newCustom && newProvider.trim() && !CUSTOM_PROVIDER_NAME.test(customName)
              ? 'Use lowercase letters, digits and dashes only (40 at most).'
              : null}
          >
            {newCustom ? (
              <TextInput
                value={newProvider}
                disabled={lemonadePreset}
                onChange={(e) => setNewProvider(e.target.value)}
                placeholder={lemonadePreset ? LEMONADE_PROVIDER : 'lan-vllm'}
              />
            ) : (
              <div className="flex flex-col gap-2">
                <Select
                  label="Provider name"
                  value={builtInChoice}
                  placeholder="Select a provider"
                  searchable
                  options={builtInOptions}
                  onSelect={(v) => {
                    if (v === builtInChoice) return
                    setBuiltInChoice(v)
                    setNewProvider(v === OTHER_BUILT_IN ? '' : v)
                    setNewBaseUrl('')
                  }}
                />
                {builtInChoice === OTHER_BUILT_IN && (
                  <TextInput
                    aria-label="Built-in provider identifier"
                    value={newProvider}
                    onChange={(e) => setNewProvider(e.target.value)}
                    placeholder="e.g. groq"
                    autoFocus
                  />
                )}
              </div>
            )}
          </Field>
        </div>
        {(newCustom || BASE_URL_PROVIDERS.includes(newProvider.trim().toLowerCase())) && (
          <div className="mt-3.5">
            <BaseUrlField
              value={newBaseUrl}
              onChange={setNewBaseUrl}
              required={newCustom}
              hint={
                lemonadePreset
                  ? 'Resolved by the gateway, not your browser. The preset host is Lemonade on the Docker host; replace it with a LAN address or Kubernetes service for another host. Lemonade must listen on an interface the gateway can reach.'
                  : undefined
              }
              placeholder={lemonadePreset ? LEMONADE_BASE_URL : undefined}
            />
          </div>
        )}
        {newCustom && (
          <div className="mt-3.5">
            <Field
              label="No API key"
              hint={
                lemonadePreset
                  ? 'On only when LEMONADE_API_KEY is unset. If it is set, turn this off, add the provider, then add that key. Use a key when Lemonade is reachable beyond this host.'
                  : 'The server takes no credential. The provider can route without a key.'
              }
            >
              <Toggle checked={newKeyLess} onChange={setNewKeyLess} label="No API key" />
            </Field>
          </div>
        )}
        {lemonadePreset && (
          <p className="text-xs text-tx-3 mt-3">
            Use a plain chat model with Lemonade&apos;s tool-calling label, loaded with at least
            64k context. Avoid Omni/router collections: Vigil should run the tools itself. After
            adding it, state it self-hosted on its provider card if it runs on hardware you
            control.
          </p>
        )}
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn ghost" onClick={closeAddProvider}>Cancel</button>
          <button className="btn primary" disabled={!newProvider.trim() || customInvalid || busy} onClick={handleAddProvider}>
            <Icon name="check2" /> {busy ? 'Adding…' : 'Add'}
          </button>
        </div>
      </Popup>

      <Popup open={pickProvider !== null} onClose={() => setPickProvider(null)} title="Add key" width={440}>
        <Field label="Provider" hint="The key is added under this provider.">
          <Select
            value={pickProvider || ''}
            options={keyable.map((p) => ({ value: p.name, label: p.name }))}
            onSelect={setPickProvider}
          />
        </Field>
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn ghost" onClick={() => setPickProvider(null)}>Cancel</button>
          <button
            className="btn primary"
            onClick={() => { setEditing({ provider: pickProvider!, key: null }); setPickProvider(null) }}
          >
            Continue
          </button>
        </div>
      </Popup>

      <Popup
        open={keyProvider !== null}
        onClose={() => setKeyProvider(null)}
        title={`Keys · ${providerLabel(keyProvider || '')}`}
        width={440}
      >
        <div className="aim-key-list">
          {keyProvider && (keys[keyProvider] || []).length === 0 && (
            <p className="aim-key-row text-sm text-tx-3">No keys yet. This provider cannot route until it has one.</p>
          )}
          {keyProvider &&
            (keys[keyProvider] || []).map((key) => (
              <div key={key.id} className="aim-key-row">
                <span>{key.name}</span>
                <button
                  type="button"
                  className="btn ghost"
                  aria-label={`Edit key ${key.name}`}
                  onClick={() => {
                    setKeyProvider(null)
                    setEditing({ provider: keyProvider, key })
                  }}
                >
                  Edit
                </button>
              </div>
            ))}
        </div>
        <div className="flex justify-end gap-2.5 mt-5">
          <button
            type="button"
            className="btn primary"
            onClick={() => {
              if (!keyProvider) return
              setKeyProvider(null)
              setEditing({ provider: keyProvider, key: null })
            }}
          >
            <Icon name="plus" size={14} /> Add key
          </button>
        </div>
      </Popup>

      {editingProvider && (
        <ProviderDialog
          provider={editingProvider}
          onClose={() => setEditingProvider(null)}
          onSave={async (url) => {
            await setBaseUrl(editingProvider.name, url)
            setEditingProvider(null)
            notify('ok', url ? `Base URL for ${editingProvider.name} saved.` : `${editingProvider.name} is back on its default host.`)
          }}
        />
      )}

      {editing && (
        <KeyDialog
          provider={editing.provider}
          existing={editing.key}
          onClose={() => setEditing(null)}
          onSave={async (data) => {
            const adding = editing.key === null
            const saved = await saveKey(editing.provider, targetId(editing), data)
            setEditing(null)
            const refusal = await keyRefusal(saved?.id)
            // an edit that leaves the URL alone omits it from the write
            const url = data.ollama_key_config?.url || editing.key?.ollama_key_config?.url
            if (refusal) {
              notify('err', refusalText(editing.provider, refusal, url))
              return
            }
            // A disabled key and an unresolved seed are stored, not usable. Only a
            // key the gateway did not refuse is worth asking to assign.
            let usable: boolean
            try {
              const { data: verdictsNow } = await bifrostApi.routability()
              usable = keyCanTakeModel(saved?.id ? verdictsNow.keys?.[saved.id] : undefined)
            } catch {
              usable = false
            }
            const open = usable && (await readAssignments())
            if (open) {
              notify('ok', KEY_SAVED_UNSET)
              // the banner and chip stay either way; the dialog is the prompt the add skipped
              if (adding) setAskModel(true)
            } else {
              notify('ok', 'Key saved.')
            }
          }}
        />
      )}

      <ConfirmDialog
        open={askModel}
        danger={false}
        title="Pick a model"
        body={`The key is saved. ${MODEL_UNSET_NOTE}`}
        confirmLabel="Pick a model"
        onConfirm={() => {
          setAskModel(false)
          requestAgentModelPick()
        }}
        onClose={() => setAskModel(false)}
      />

      <ConfirmDialog
        open={!!confirmDel}
        title={confirmDel?.kind === 'provider' ? 'Delete provider?' : 'Delete key?'}
        body={
          confirmDel?.kind === 'provider'
            ? `Delete "${confirmDel.provider}" and all of its keys? Any component assigned to one of its models will stop resolving.`
            : confirmDel
              ? `Delete key "${confirmDel.key.name}"? Its stored credential is removed too. ${
                  (keys[confirmDel.provider] || []).length === 1
                    ? `It is the only key on ${confirmDel.provider}, which will leave that provider unable to route.`
                    : ''
                }`
              : ''
        }
        confirmLabel="Delete"
        busy={busy}
        onConfirm={handleDelete}
        onClose={() => setConfirmDel(null)}
      />
    </SettingsCard>
  )
}

/* ---------------- Provider base URL ---------------- */
function BaseUrlTag({ provider }: { provider: BifrostProvider }) {
  const url = provider.network_config?.base_url
  return url ? <span className="font-mono" title={url}> · {url}</span> : null
}

function EditProviderButton({
  provider,
  onEdit,
}: {
  provider: BifrostProvider
  onEdit: (p: BifrostProvider) => void
}) {
  if (!provider.custom_provider_config && !BASE_URL_PROVIDERS.includes(provider.name)) return null
  return (
    <button className="btn ghost icon" title="Edit provider" onClick={() => onEdit(provider)}>
      <Icon name="gear" size={15} />
    </button>
  )
}

function BaseUrlField({
  value,
  onChange,
  required,
  hint,
  placeholder,
}: {
  value: string
  onChange: (v: string) => void
  /** a custom provider has no host of its own to fall back to */
  required?: boolean
  hint?: string
  placeholder?: string
}) {
  // The gateway resolves this, and the shipped compose runs it in a container.
  const loopback = urlIsLoopback(value)
  return (
    <Field
      label={required ? 'Base URL' : 'Base URL (optional)'}
      hint={
        hint ??
        (required
          ? 'Where the server answers, e.g. a LAN vLLM. Resolved by the gateway, not by your browser.'
          : "A self-hosted OpenAI-compatible server, a LAN gateway or a regional endpoint. Leave blank for the provider's own host. Resolved by the gateway, not by your browser.")
      }
    >
      <TextInput
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder ?? 'https://llm.internal.example:8000/v1'}
        autoComplete="off"
        spellCheck={false}
      />
      {loopback && (
        <p className="text-xs mt-1.5" style={{ color: 'var(--high)' }}>
          The gateway runs in a container, so loopback is the container itself, not this
          machine. A server on the host is <code>http://host.docker.internal:&lt;port&gt;</code>.
        </p>
      )}
    </Field>
  )
}

/* ---------------- Provider editor ---------------- */
function ProviderDialog({
  provider,
  onClose,
  onSave,
}: {
  provider: BifrostProvider
  onClose: () => void
  onSave: (baseUrl: string) => Promise<void>
}) {
  const stored = provider.network_config?.base_url || ''
  const custom = !!provider.custom_provider_config
  const [url, setUrl] = useState(stored)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const submit = async () => {
    setSaving(true)
    setErr(null)
    try {
      await onSave(url.trim())
    } catch (e) {
      setErr(bifrostError(e, 'Save failed.'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Popup open onClose={onClose} title={`Edit provider · ${provider.name}`} width={440}>
      {err && <div className="settings-banner err mb-3"><Icon name="alert" size={14} /> {err}</div>}
      <BaseUrlField value={url} onChange={setUrl} required={custom} />
      <p className="text-xs text-tx-3 mt-2">
        Shown without a trailing <code>/v1</code>: the gateway adds that itself. Saving a host lets the
        gateway reach private and LAN addresses for this provider.
      </p>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={saving}>Cancel</button>
        <button className="btn primary" disabled={saving || url.trim() === stored || (custom && !url.trim())} onClick={submit}>
          <Icon name="check2" /> {saving ? 'Saving…' : 'Save'}
        </button>
      </div>
    </Popup>
  )
}

/* ---------------- Key editor ---------------- */
function isHttpsUrl(v: string): boolean {
  try {
    const u = new URL(v)
    return u.protocol === 'https:' && !!u.hostname
  } catch {
    return false
  }
}

export function KeyDialog({
  provider,
  existing,
  onClose,
  onSave,
}: {
  provider: string
  existing: BifrostKey | null
  onClose: () => void
  onSave: (data: BifrostKeyWrite) => Promise<void>
}) {
  // Vertex takes either a bare API key or a service-account JSON, both scoped
  // by project/region — so it gets a mode switch and its own fields.
  const isVertex = provider === 'vertex'
  const isOllama = provider === 'ollama'
  const isBedrock = provider === 'bedrock'
  const isAzure = provider === 'azure'
  const storedUrl = secretText(existing?.ollama_key_config?.url)
  const storedToken = secretText(existing?.value)
  const storedUrlEnv = secretEnvRef(existing?.ollama_key_config?.url)
  const storedProject = secretText(existing?.vertex_key_config?.project_id)
  const storedRegion = secretText(existing?.vertex_key_config?.region)
  // The mode is whichever credential the key holds: a service account reads
  // back a masked `auth_credentials`, an express key a masked `value`.
  const [vertexAuth, setVertexAuth] = useState<'service_account' | 'api_key'>(
    secretText(existing?.vertex_key_config?.auth_credentials) ? 'service_account' : 'api_key',
  )
  // A key Bifrost holds no token for reads back as an empty `value`, which is
  // the unauthenticated case — the common one, so it leads.
  const [ollamaAuth, setOllamaAuth] = useState<'none' | 'api_key'>(
    storedToken ? 'api_key' : 'none',
  )
  // Bedrock: a stored block beside an empty value is a workload key, signed
  // by the gateway's own AWS role (IRSA or EKS Pod Identity).
  const storedBedrockRegion = secretText(existing?.bedrock_key_config?.region)
  // Static AWS keys set outside Vigil also read back with an empty value; they
  // are not workload keys, and the console cannot round-trip them.
  const storedStatic =
    !!secretText(existing?.bedrock_key_config?.access_key) ||
    !!secretText(existing?.bedrock_key_config?.secret_key)
  const storedWorkload = !!existing?.bedrock_key_config && !storedToken && !storedStatic
  // An ARN set outside Vigil is sent back, or the whole-key PUT drops it.
  const storedArn = secretText(existing?.bedrock_key_config?.arn)
  const keepArn = storedArn && !isMasked(storedArn) ? { arn: storedArn } : {}
  const [bedrockAuth, setBedrockAuth] = useState<'api_key' | 'workload'>(
    storedWorkload ? 'workload' : 'api_key',
  )
  const [bedrockRegion, setBedrockRegion] = useState(storedBedrockRegion)
  // Azure: the endpoint reads back unmasked. An api_version set outside Vigil
  // is sent back, or the whole-key PUT drops it.
  const storedAzureEndpoint = secretText(existing?.azure_key_config?.endpoint)
  const storedApiVersion = secretText(existing?.azure_key_config?.api_version)
  const keepApiVersion =
    storedApiVersion && !isMasked(storedApiVersion) ? { api_version: storedApiVersion } : {}
  const [azureEndpoint, setAzureEndpoint] = useState(storedAzureEndpoint)
  const [aliases, setAliases] = useState<[string, string][]>(
    Object.entries(existing?.aliases || {}),
  )

  const [name, setName] = useState(existing?.name || `${provider}-key`)
  const [secret, setSecret] = useState('')
  // Bifrost masks every stored field on read and stores a mask echoed back,
  // so a masked field starts blank behind its own mask.
  const [url, setUrl] = useState(
    existing ? (isMasked(storedUrl) ? '' : storedUrl) : 'env.OLLAMA_URL',
  )
  // The gateway resolves this URL, and the shipped compose runs it in a
  // container — so a loopback host names the container, not the machine the
  // operator typed it on. The field hint says so and gets typed past anyway,
  // which is what a hint under a text box is worth; this says it where the
  // mistake is, and only then.
  const loopback = urlIsLoopback(url)
  const [projectId, setProjectId] = useState(isMasked(storedProject) ? '' : storedProject)
  const [region, setRegion] = useState(isMasked(storedRegion) ? '' : storedRegion)
  const [weight, setWeight] = useState(existing?.weight ?? 1)
  const [enabled, setEnabled] = useState(existing?.enabled ?? true)
  const [allowAll, setAllowAll] = useState(existing ? existing.models?.includes('*') !== false : true)
  const [chosen, setChosen] = useState<string[]>((existing?.models || []).filter((m) => m !== '*'))
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const submit = async () => {
    setSaving(true)
    setErr(null)
    try {
      const base: BifrostKeyWrite = {
        name: name.trim(),
        weight: Number(weight) || 1,
        enabled,
        models: allowAll ? ['*'] : chosen,
      }
      if (isOllama) {
        // Always sent, even empty: Bifrost blanks an endpoint the write omits.
        base.ollama_key_config = { url: url.trim() || storedUrlEnv }
        // An empty `value` is no credential; an omitted one keeps the stored token.
        if (ollamaAuth === 'none') base.value = ''
        else if (secret.trim()) base.value = secret.trim()
      } else if (isVertex) {
        // Both modes carry the scope — Bifrost skips a vertex key without it.
        // Every field is omitted when left blank; the backend substitutes its
        // stored copy.
        const sa = vertexAuth === 'service_account'
        base.vertex_key_config = {
          ...(projectId.trim() ? { project_id: projectId.trim() } : {}),
          ...(region.trim() ? { region: region.trim() } : {}),
          ...(sa && secret.trim() ? { auth_credentials: secret.trim() } : {}),
        }
        if (!sa && secret.trim()) base.value = secret.trim()
      } else if (isBedrock) {
        const region = bedrockRegion.trim()
        if (bedrockAuth === 'workload') {
          // Empty value + region: Bifrost uses the AWS default credential chain.
          base.value = ''
          base.bedrock_key_config = { region, ...keepArn }
        } else {
          if (region) base.bedrock_key_config = { region, ...keepArn }
          if (secret.trim()) base.value = secret.trim()
        }
      } else if (isAzure) {
        // Always sent: Bifrost refuses an Azure key without its endpoint.
        base.azure_key_config = { endpoint: azureEndpoint.trim(), ...keepApiVersion }
        if (secret.trim()) base.value = secret.trim()
      } else if (secret.trim()) {
        // Omitted when left blank: the backend substitutes the stored
        // credential, since Bifrost has no models-only update.
        base.value = secret.trim()
      }
      // The key PUT replaces the whole key: aliases not sent are dropped.
      if (isBedrock || isAzure) {
        base.aliases = Object.fromEntries(
          aliases.map(([k, v]) => [k.trim(), v.trim()] as const).filter(([k, v]) => k && v),
        )
      } else if (existing?.aliases) {
        base.aliases = existing.aliases
      }
      await onSave(base)
    } catch (e) {
      setErr(bifrostError(e, 'Save failed.'))
    } finally {
      setSaving(false)
    }
  }

  // A create needs a credential; a vertex create also needs project + region.
  const bedrockWorkload = isBedrock && bedrockAuth === 'workload'
  // A Bedrock API key is reused only for the region it was entered for, and a
  // workload key holds none, so either change needs the key typed again.
  const bedrockKeyNeeded =
    isBedrock &&
    !bedrockWorkload &&
    !!existing &&
    (storedWorkload || storedStatic || bedrockRegion.trim() !== storedBedrockRegion)
  // Likewise a stored Azure key goes only to the endpoint it was entered for.
  const trimSlash = (u: string) => u.trim().replace(/\/+$/, '')
  const azureKeyNeeded =
    isAzure && !!existing && trimSlash(azureEndpoint) !== trimSlash(storedAzureEndpoint)
  const badAzureEndpoint = isAzure && !isHttpsUrl(azureEndpoint.trim())
  const missingCredential =
    (!existing && !bedrockWorkload && !(isOllama ? url.trim() : secret.trim())) ||
    ((bedrockKeyNeeded || azureKeyNeeded) && !secret.trim())
  const missingBedrockRegion = bedrockWorkload && !bedrockRegion.trim()
  const missingOllamaToken =
    isOllama && ollamaAuth === 'api_key' && !existing && !secret.trim()
  const missingVertexScope =
    isVertex && !existing && (!projectId.trim() || !region.trim())

  return (
    <Popup open onClose={onClose} title={existing ? `Edit key · ${provider}` : `Add key · ${provider}`}>
      {err && <div className="settings-banner err mb-3"><Icon name="alert" size={14} /> {err}</div>}
      <div className="flex flex-col gap-3.5">
        <Field label="Key name" hint="Must be unique across the gateway.">
          <TextInput value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {isOllama ? (
          <>
            <Field
              label="Authentication"
              hint="Ollama takes no credential of its own. Pick API key only when something in front of the endpoint below asks for one; the gateway sends it as a bearer token."
            >
              <div className="inline-flex gap-1.5">
                {(
                  [
                    ['none', 'None'],
                    ['api_key', 'API key'],
                  ] as const
                ).map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    className={`btn ${ollamaAuth === mode ? 'primary' : 'ghost'}`}
                    onClick={() => {
                      setOllamaAuth(mode)
                      setSecret('')
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </Field>
            <Field
              label="Server URL"
              hint={
                storedUrl
                  ? `Leave blank to keep the stored endpoint${storedUrlEnv ? ` (${storedUrlEnv})` : ''}.`
                  : 'Resolved by the gateway, not by your browser. env.OLLAMA_URL defers to whatever the deployment already set.'
              }
            >
              <TextInput
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={storedUrlEnv || storedUrl || 'env.OLLAMA_URL'}
                autoComplete="off"
                spellCheck={false}
              />
              {loopback && (
                <p className="text-xs mt-1.5" style={{ color: 'var(--high)' }}>
                  The gateway resolves this, and it runs in a container — so
                  loopback is the container itself, not this machine. Ollama on
                  the host is <code>http://host.docker.internal:11434</code>, or
                  leave <code>env.OLLAMA_URL</code> to use whatever the
                  deployment set. Loopback is right only if the gateway runs
                  outside Docker.
                </p>
              )}
            </Field>
            {ollamaAuth === 'api_key' && (
              <Field
                label="API key"
                hint={
                  storedToken
                    ? 'Leave blank to keep the stored token.'
                    : 'Whatever the proxy in front of Ollama expects. Stored encrypted in Vigil’s secret store and pushed to the gateway.'
                }
              >
                <PasswordInput
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={storedToken ? '•••••••• (unchanged)' : ''}
                  autoComplete="new-password"
                />
              </Field>
            )}
          </>
        ) : isVertex ? (
          <>
            <Field
              label="Authentication"
              hint="An API key only works against Vertex express mode, which reaches Gemini models only — Claude and other partner models on Vertex need a service account. An AI Studio key belongs under the gemini provider instead. A service account is what a standard Vertex project takes."
            >
              <div className="inline-flex gap-1.5">
                {(
                  [
                    ['api_key', 'API key'],
                    ['service_account', 'Service account'],
                  ] as const
                ).map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    className={`btn ${vertexAuth === mode ? 'primary' : 'ghost'}`}
                    onClick={() => {
                      setVertexAuth(mode)
                      setSecret('')
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </Field>
            <div className="settings-grid-2" style={{ gridTemplateColumns: 'minmax(0,1fr) minmax(0,1fr)' }}>
              <Field
                label="Project ID"
                hint={
                  storedProject
                    ? 'Leave blank to keep the stored project.'
                    : 'The GCP project that owns the Vertex AI endpoint.'
                }
              >
                <TextInput
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                  placeholder={storedProject || 'my-gcp-project'}
                />
              </Field>
              <Field
                label="Region"
                hint={
                  storedRegion
                    ? 'Leave blank to keep the stored region.'
                    : 'Vertex location, e.g. us-central1.'
                }
              >
                <TextInput
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder={storedRegion || 'us-central1'}
                />
              </Field>
            </div>
            {vertexAuth === 'service_account' ? (
              <>
                <Field
                  label="Service account JSON"
                  hint={
                    existing
                      ? 'Leave blank to keep the stored service account — paste a new one only to rotate it.'
                      : 'The service-account key file — the one whose "type" is "service_account". A gcloud application-default login file is also accepted, but it is your own login and stops working on your org’s reauth schedule. Stored encrypted in Vigil’s secret store and pushed to the gateway.'
                  }
                >
                  <textarea
                    className="field-input font-mono text-xs"
                    rows={6}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    placeholder={existing ? '•••••••• (unchanged)' : '{\n  "type": "service_account",\n  ...\n}'}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </Field>
              </>
            ) : (
              <Field
                label="API key"
                hint={
                  existing
                    ? 'Leave blank to keep the stored credential.'
                    : 'Stored encrypted in Vigil’s secret store and pushed to the gateway.'
                }
              >
                <PasswordInput
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={existing ? '•••••••• (unchanged)' : ''}
                  autoComplete="new-password"
                />
              </Field>
            )}
          </>
        ) : isBedrock ? (
          <>
            <Field
              label="Authentication"
              hint="A workload IAM role signs calls with the gateway's own AWS identity (IRSA or EKS Pod Identity on its service account), so no key is stored. An API key is a Bedrock API key."
            >
              <div className="inline-flex gap-1.5">
                {(
                  [
                    ['api_key', 'API key'],
                    ['workload', 'Workload IAM role'],
                  ] as const
                ).map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    className={`btn ${bedrockAuth === mode ? 'primary' : 'ghost'}`}
                    onClick={() => {
                      setBedrockAuth(mode)
                      setSecret('')
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </Field>
            <Field
              label="Region"
              hint={
                bedrockWorkload
                  ? 'The AWS region the gateway calls Bedrock in.'
                  : existing && !storedWorkload && !storedStatic
                    ? 'Changing it means typing the key again: a stored key is not sent to another region.'
                    : 'Optional. The AWS region the gateway calls Bedrock in.'
              }
            >
              <TextInput
                value={bedrockRegion}
                onChange={(e) => setBedrockRegion(e.target.value)}
                placeholder="us-east-1"
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
            {!bedrockWorkload && (
              <Field
                label="API key"
                hint={
                  bedrockKeyNeeded
                    ? storedStatic
                      ? 'This key signs with AWS access keys set outside Vigil. Saving here replaces them: enter a Bedrock API key, or pick Workload IAM role.'
                      : storedWorkload
                      ? 'This key holds no API key yet; enter one.'
                      : 'Enter the key again for this region.'
                    : existing
                      ? 'Leave blank to keep the stored credential.'
                      : 'Stored encrypted in Vigil’s secret store and pushed to the gateway.'
                }
              >
                <PasswordInput
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={existing && !bedrockKeyNeeded ? '•••••••• (unchanged)' : ''}
                  autoComplete="new-password"
                />
              </Field>
            )}
          </>
        ) : (
          <>
            {isAzure && (
              <Field
                label="Endpoint"
                hint={
                  existing
                    ? 'Changing it means typing the key again: a stored key is not sent to another endpoint.'
                    : 'Your Azure resource’s https endpoint, e.g. https://<resource>.openai.azure.com or https://<resource>.services.ai.azure.com.'
                }
              >
                <TextInput
                  value={azureEndpoint}
                  onChange={(e) => setAzureEndpoint(e.target.value)}
                  placeholder="https://my-resource.openai.azure.com"
                  autoComplete="off"
                  spellCheck={false}
                />
                {azureEndpoint.trim() && badAzureEndpoint && (
                  <p className="text-xs mt-1.5" style={{ color: 'var(--high)' }}>
                    Enter a full https:// URL.
                  </p>
                )}
              </Field>
            )}
            <Field
              label="API key"
              hint={
                azureKeyNeeded
                  ? 'Enter the key again for this endpoint.'
                  : existing
                    ? 'Leave blank to keep the stored credential — a key configured directly in Bifrost has none held here yet, and saving will ask for it.'
                    : 'Stored encrypted in Vigil’s secret store and pushed to the gateway.'
              }
            >
              <PasswordInput
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={existing && !azureKeyNeeded ? '•••••••• (unchanged)' : ''}
                autoComplete="new-password"
              />
            </Field>
          </>
        )}
        <div className="settings-grid-2" style={{ gridTemplateColumns: 'minmax(0,1fr) minmax(0,1fr)' }}>
          <Field label="Weight" hint="Share of traffic when a provider has several keys.">
            <NumberInput value={weight} min={0} step={0.1} onChange={(e) => setWeight(Number(e.target.value))} />
          </Field>
          <Field label="Enabled" hint="A disabled key is kept but never selected.">
            <Toggle checked={enabled} onChange={setEnabled} label="Key enabled" />
          </Field>
        </div>
        <Field
          label="Model allow-list"
          hint="Bifrost refuses any model not on this key's list. Allow all unless you need to fence a key to specific models."
        >
          <Toggle checked={allowAll} onChange={setAllowAll} label="Allow all models" />
        </Field>
        {!allowAll && (
          <ModelAllowList
            provider={provider}
            chosen={chosen}
            onChange={setChosen}
            aliasNames={aliases.map(([k]) => k.trim()).filter(Boolean)}
          />
        )}
        {(isBedrock || isAzure) && (
          <AliasList kind={isAzure ? 'azure' : 'bedrock'} aliases={aliases} onChange={setAliases} />
        )}
      </div>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={saving}>Cancel</button>
        <button
          className="btn primary"
          disabled={
            saving ||
            !name.trim() ||
            missingCredential ||
            missingVertexScope ||
            missingOllamaToken ||
            missingBedrockRegion ||
            badAzureEndpoint
          }
          onClick={submit}
        >
          <Icon name="check2" /> {saving ? 'Saving…' : 'Save'}
        </button>
      </div>
    </Popup>
  )
}

/* ---------------- Key aliases (Bedrock profiles, Azure deployments) ---------------- */
/* Bifrost's key-level `aliases`: the model name callers use -> the id the gateway
   sends upstream. Bedrock models that need an inference profile are refused
   on-demand under their bare foundation id; Azure addresses a model by the
   deployment name the operator chose. */
const ALIAS_COPY = {
  bedrock: {
    label: 'Inference profiles',
    namePh: 'claude-sonnet-4',
    targetPh: 'us.anthropic.claude-sonnet-4-20250514-v1:0',
    targetLabel: 'Inference profile ID or ARN',
    noun: 'profile',
    hint: 'Map a model name to an inference profile ID or ARN. The name is what the model picker offers; the gateway calls Bedrock with the profile.',
  },
  azure: {
    label: 'Deployments',
    namePh: 'gpt-4o',
    targetPh: 'my-gpt4o-deployment',
    targetLabel: 'Azure deployment name',
    noun: 'deployment',
    hint: 'Map a model name to your Azure deployment name. Without one, a model name must equal its deployment name.',
  },
} as const

function AliasList({
  kind,
  aliases,
  onChange,
}: {
  kind: keyof typeof ALIAS_COPY
  aliases: [string, string][]
  onChange: (next: [string, string][]) => void
}) {
  const copy = ALIAS_COPY[kind]
  const set = (i: number, at: 0 | 1, v: string) =>
    onChange(aliases.map((row, j) => (j === i ? (at === 0 ? [v, row[1]] : [row[0], v]) : row)))
  return (
    // A div, not Field: a <label> around several controls clicks the first one.
    <div className="field">
      <span className="field-label">{copy.label}</span>
      <div className="flex flex-col gap-3">
        {aliases.map(([name, target], i) => (
          // Wraps on a narrow dialog: the name on its own line, the profile below.
          <div key={i} className="flex flex-wrap gap-2 items-center">
            <TextInput
              style={{ flex: '1 1 0', minWidth: 120 }}
              value={name}
              onChange={(e) => set(i, 0, e.target.value)}
              placeholder={copy.namePh}
              aria-label="Model name"
              spellCheck={false}
            />
            <TextInput
              style={{ flex: '2 1 0', minWidth: 200 }}
              value={target}
              onChange={(e) => set(i, 1, e.target.value)}
              placeholder={copy.targetPh}
              aria-label={copy.targetLabel}
              spellCheck={false}
            />
            <button
              type="button"
              className="btn ghost"
              aria-label={`Remove ${copy.noun}`}
              onClick={() => onChange(aliases.filter((_, j) => j !== i))}
            >
              <Icon name="trash" size={14} />
            </button>
          </div>
        ))}
        <div>
          <button type="button" className="btn ghost" onClick={() => onChange([...aliases, ['', '']])}>
            <Icon name="plus" size={14} /> Add {copy.noun}
          </button>
        </div>
      </div>
      <span className="field-hint">{copy.hint}</span>
    </div>
  )
}

/* ---------------- Model allow-list ---------------- */
/* Pick from what the provider can route rather than typing ids. One wrinkle drives
   the shape: /api/models?provider=X returns the *routable* set, which is the whole
   catalogue while a provider is unfenced but only the fence once a key has one — so
   an already-fenced key's own models are unioned in, and widening past them goes
   through the add-by-id field, which Bifrost's pricing lookup validates. */
function ModelAllowList({
  provider,
  chosen,
  onChange,
  aliasNames = [],
}: {
  provider: string
  chosen: string[]
  onChange: (next: string[]) => void
  /** This key's own aliases, pickable before the gateway has saved them. */
  aliasNames?: string[]
}) {
  const { models, phase, error } = useProviderModels(provider)
  const [filter, setFilter] = useState('')
  const [extra, setExtra] = useState('')
  const [checking, setChecking] = useState(false)
  const [addFailed, setAddFailed] = useState<string | null>(null)

  const known = useMemo(() => {
    const union = new Set([...models, ...chosen, ...aliasNames])
    return [...union].sort()
  }, [models, chosen, aliasNames])
  const shown = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    return needle === '' ? known : known.filter((m) => m.toLowerCase().includes(needle))
  }, [known, filter])

  const toggle = (model: string) =>
    onChange(chosen.includes(model) ? chosen.filter((m) => m !== model) : [...chosen, model])

  // Validated against Bifrost's pricing catalogue, which resolves any model it knows
  // whether or not this key is fenced away from it — so widening a fence works here.
  const add = async () => {
    const model = extra.trim()
    if (model === '') return
    if (chosen.includes(model)) { setExtra(''); return }
    setChecking(true)
    setAddFailed(null)
    try {
      const { data } = await bifrostApi.modelParameters(model, provider)
      onChange([...chosen, model])
      setExtra('')
      if (data.deprecation_date) setAddFailed(`Added — but ${provider} retires ${model} on ${data.deprecation_date}.`)
    } catch {
      setAddFailed(`${provider} has no model called "${model}".`)
    } finally {
      setChecking(false)
    }
  }

  return (
    <Field
      label={`Allowed models${chosen.length > 0 ? ` · ${chosen.length} selected` : ''}`}
      hint="Bifrost refuses any model not ticked here."
    >
      {phase === 'error' && <div className="text-xs mb-2" style={{ color: 'var(--high)' }}>{error}</div>}
      <TextInput
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder={phase === 'loading' ? 'Loading catalogue…' : `Filter ${known.length} models…`}
      />
      <div
        className="mt-2"
        style={{ maxHeight: 190, overflowY: 'auto', border: '1px solid var(--line)', borderRadius: 6, padding: 8 }}
      >
        {shown.length === 0 && (
          <div className="text-xs text-tx-3">
            {phase === 'loading' ? 'Loading…' : known.length === 0 ? 'The gateway lists no models for this provider.' : 'Nothing matches that filter.'}
          </div>
        )}
        {shown.map((model) => (
          <label key={model} className="flex items-center gap-2 py-0.5 text-xs" style={{ cursor: 'pointer' }}>
            <input className="shrink-0" type="checkbox" checked={chosen.includes(model)} onChange={() => toggle(model)} />
            <span className="min-w-0 font-mono" style={{ overflowWrap: 'anywhere' }}>{model}</span>
          </label>
        ))}
      </div>
      <div className="flex gap-2 mt-2">
        <TextInput
          className="grow"
          value={extra}
          onChange={(e) => setExtra(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add() } }}
          placeholder="Add a model the list does not show…"
        />
        <button className="btn ghost" disabled={checking || extra.trim() === ''} onClick={add}>
          {checking ? 'Checking…' : 'Add'}
        </button>
      </div>
      {addFailed && <div className="text-xs mt-1.5" style={{ color: 'var(--high)' }}>{addFailed}</div>}
    </Field>
  )
}
