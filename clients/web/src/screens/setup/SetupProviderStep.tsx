/* ============================================================
   Setup · Choose where AI runs (Bifrost)

   The onboarding twin of Settings → AI models → Keys. A provider
   routes only once it holds a key whose credential Bifrost has verified, so the
   flow is: pick a card → add a key (inline, or the Settings KeyDialog for a
   cloud account or another provider) → Test → read the verdict banner.
   ============================================================ */
import { useEffect, useRef, useState } from 'react'
import { Icon } from '../../shared/icons'
import { Field } from '../../shared/ui'
import { Banner } from '../../shared/formKit'
import { LevelBadge } from '../../shared/LevelBadge'
import { useBifrostProviders, bifrostError } from '../settings/useBifrost'
import { KeyDialog } from '../settings/AiProvidersPanel'
import { COMMON_PROVIDERS, keyRefusal, refusalText, secretEnvRef, secretText, type BifrostKey } from '../../services/bifrostApi'
import { llmProviderApi, type LLMProvider } from '../../services/api'
import ChoiceCard from './ChoiceCard'
import ModelPlan from './ModelPlan'
import ProviderKeyCard, { OutcomeBanner } from './ProviderKeyCard'
import { checkKey, type Outcome } from './providerOutcome'
import { CLOUD_PROVIDERS, RESIDENCY_ICON, residencyLabel, residencyOf, type Residency } from '../../shared/residency'
import { NO_ROUTE_NOTE, needsRouteOut, useNoRouteOut } from '../../shared/routeOut'

type CardId = 'anthropic' | 'openai' | 'cloud' | 'ollama' | 'lemonade'
// 'other' is the Another provider field: naming a provider there deselects every card.
type Pick = CardId | 'other'

const LEMONADE_PROVIDER = 'lemonade'
const LEMONADE_BASE_URL = 'http://host.docker.internal:13305/v1'

// copy is the board's, verbatim; local first, then the remote options as equals
const CARDS: { id: CardId; title: string; name: string; body: string; providers: readonly string[]; kind: 'key' | 'cloud' | 'local' | 'lemonade' }[] = [
  {
    id: 'ollama',
    title: 'Local (Ollama)',
    name: 'Ollama',
    body: 'Runs on the Ollama server you point it at. Slower, and weaker on hard investigations. Needs a GPU with 48 GB of memory.',
    providers: ['ollama'],
    kind: 'local',
  },
  {
    id: 'lemonade',
    title: 'Local (Lemonade)',
    name: 'Lemonade (AMD)',
    body: 'Runs on AMD Lemonade Server over its OpenAI-compatible API. Uses the shipped lemonade/* route profile on hardware you control.',
    providers: [LEMONADE_PROVIDER],
    kind: 'lemonade',
  },
  {
    id: 'anthropic',
    title: 'Anthropic',
    name: 'Anthropic',
    body: 'Best results on investigations and hunts. Case data is sent to Anthropic under your agreement.',
    providers: ['anthropic'],
    kind: 'key',
  },
  {
    id: 'openai',
    title: 'OpenAI',
    name: 'OpenAI',
    body: 'Good results. Case data is sent to OpenAI under your agreement.',
    providers: ['openai'],
    kind: 'key',
  },
  {
    id: 'cloud',
    title: 'Your cloud account',
    name: 'cloud',
    body: 'AWS Bedrock, Google Vertex or Azure. Models run in your own cloud account, under your cloud agreement.',
    providers: CLOUD_PROVIDERS,
    kind: 'cloud',
  },
]

export default function SetupProviderStep({ onRoutable }: { onRoutable: () => void }) {
  const { providers, shown, keys, seeds, verdicts, phase, error, reload, saveKey, addProvider, setBaseUrl } = useBifrostProviders()
  const [picked, setPicked] = useState<Pick | null>(null)
  const [cloudPick, setCloudPick] = useState<string | null>(null)
  const [outcomes, setOutcomes] = useState<Record<string, Outcome>>({})
  const [busy, setBusy] = useState(false)
  const [localErr, setLocalErr] = useState<string | null>(null)
  const [newProvider, setNewProvider] = useState('')
  // Which provider the key dialog is open for, and the last one added by name.
  const [dialogFor, setDialogFor] = useState<string | null>(null)
  const [another, setAnother] = useState<string | null>(null)
  const [legacy, setLegacy] = useState<LLMProvider[]>([])
  const noRoute = useNoRouteOut()
  // A key written a moment ago, before the reload that lists it has landed, so a quick retest updates it.
  const written = useRef<Record<string, BifrostKey>>({})
  // The hook goes back to 'loading' on every write; only the first load replaces the screen.
  const loaded = useRef(false)
  if (phase === 'ready') loaded.current = true

  useEffect(() => {
    let live = true
    llmProviderApi
      .list()
      .then((res) => live && setLegacy(res.data || []))
      .catch(() => live && setLegacy([]))
    return () => {
      live = false
    }
  }, [phase])

  const routable = !!verdicts && Object.values(verdicts.providers || {}).some(Boolean)
  useEffect(() => {
    if (routable) onRoutable()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routable])

  // held: it has a key that isn't an unset seed (isUnsetSeed), or it routes without one (Ollama).
  // The gateway config declares the hosted providers with no keys, so being listed isn't enough.
  const held = (name: string) =>
    shown.some((p) => p.name === name) && ((keys[name] || []).length > 0 || !!verdicts?.providers?.[name])
  const exists = (name: string) => providers.some((p) => p.name === name)
  const keyOf = (name: string): BifrostKey | undefined => (keys[name] || [])[0] ?? written.current[name]
  const record = (name: string, o: Outcome) => setOutcomes((prev) => ({ ...prev, [name]: o }))

  // first card, in card order, whose provider Bifrost already lists
  const selectedId =
    picked === 'other' ? null : (picked ?? CARDS.find((c) => c.providers.some(held))?.id ?? null)
  const card = CARDS.find((c) => c.id === selectedId)
  const cloudProvider = cloudPick ?? CLOUD_PROVIDERS.find(held) ?? 'bedrock'
  const provider = card ? (card.id === 'cloud' ? cloudProvider : card.providers[0]) : null

  const ensureProvider = async (name: string) => {
    if (!exists(name)) await addProvider(name)
  }

  /** Save (when `write` returns a key id) and then check the key; the field's value is never echoed.
      `url` is the Ollama endpoint the key ends up holding, named if it is refused. */
  const run = async (name: string, write: () => Promise<string | undefined>, url?: Parameters<typeof checkKey>[2]) => {
    setBusy(true)
    setLocalErr(null)
    try {
      await ensureProvider(name)
      record(name, await checkKey(name, await write(), url))
    } catch (e) {
      record(name, { tone: 'poor', text: bifrostError(e, 'Save failed.') })
    } finally {
      setBusy(false)
    }
  }

  const save = async (name: string, data: Parameters<typeof saveKey>[2]) => {
    // the first real key takes an unset seed's place instead of sitting beside it
    const target = keyOf(name) ?? (seeds[name] || [])[0]
    const saved = await saveKey(name, target?.id ?? null, data)
    if (saved) written.current[name] = saved
    return saved?.id
  }

  const keep = (name: string) => ({
    name: keyOf(name)?.name ?? `${name}-key`,
    weight: keyOf(name)?.weight ?? 1,
    enabled: keyOf(name)?.enabled ?? true,
    models: keyOf(name)?.models?.length ? keyOf(name)!.models : ['*'],
  })

  const test = async (value: string, extra?: string) => {
    if (!provider || !card) return
    const existing = keyOf(provider)
    if (card.kind === 'local') {
      const stored = existing?.ollama_key_config?.url
      // an empty URL defers to whatever the deployment set, as KeyDialog does
      const sent = value || secretEnvRef(stored) || 'env.OLLAMA_URL'
      await run(
        provider,
        async () =>
          existing && !value
            ? existing.id
            : save(provider, {
                ...keep(provider),
                ollama_key_config: { url: sent },
                ...(secretText(existing?.value) ? {} : { value: '' }),
              }),
        // re-testing without a write names the URL the key already holds
        existing && !value ? stored : sent,
      )
    } else if (card.kind === 'lemonade') {
      const existingProvider = providers.find((p) => p.name === provider)
      const sentUrl = value || existingProvider?.network_config?.base_url || LEMONADE_BASE_URL
      setBusy(true)
      setLocalErr(null)
      try {
        if (!exists(provider)) {
          await addProvider(provider, {
            network_config: { base_url: sentUrl },
            custom_provider_config: { base_provider_type: 'openai', is_key_less: !extra },
          })
        } else if (value && value !== existingProvider?.network_config?.base_url) {
          await setBaseUrl(provider, sentUrl)
        }
        const keyId = extra ? await save(provider, { ...keep(provider), value: extra }) : existing?.id
        // Bifrost lists its own catalogue's lemonade models whether or not the
        // server answers, so the model list proves nothing here: only a key's
        // refusal is a real verdict.
        const refusal = await keyRefusal(keyId)
        record(
          provider,
          refusal
            ? { tone: 'poor', text: refusalText(provider, refusal, sentUrl) }
            : { tone: 'good', text: 'Lemonade saved. The gateway does not check that the server answers; run a chat to confirm it.' },
        )
      } catch (e) {
        record(provider, { tone: 'poor', text: bifrostError(e, 'Save failed.') })
      } finally {
        setBusy(false)
      }
    } else {
      await run(provider, async () => (value ? save(provider, { ...keep(provider), value }) : existing?.id))
    }
  }

  const openDialog = async (name: string) => {
    setLocalErr(null)
    try {
      await ensureProvider(name)
      setDialogFor(name)
      return true
    } catch (e) {
      setLocalErr(bifrostError(e, 'Bifrost rejected that provider name.'))
      return false
    }
  }

  const addAnother = async () => {
    const name = newProvider.trim().toLowerCase()
    if (!name) return
    setBusy(true)
    if (await openDialog(name)) {
      setNewProvider('')
      setAnother(name)
    }
    setBusy(false)
  }

  if (phase === 'loading' && !loaded.current) {
    return <p className="text-tx-3 text-sm py-2">Loading gateway config…</p>
  }

  // The server's class once the gateway has the provider; before that, the card's type says it.
  // An Ollama card with no provider yet shows none: its address isn't known until it's set.
  const residency = (c: (typeof CARDS)[number]): Residency | null => {
    const p = c.providers[0]
    if (c.kind === 'cloud') return { class: 'your_cloud', address_known: true }
    if (exists(p)) return residencyOf(verdicts?.residency?.[p])
    return c.kind === 'key' ? { class: 'hosted', address_known: true } : null
  }
  // With no route out, a card whose calls leave the site says so and goes after the local options.
  const offSite = (c: (typeof CARDS)[number]) => noRoute && needsRouteOut(residency(c)?.class)
  const footer = (c: (typeof CARDS)[number]) => {
    const r = residency(c)
    if (!r) return undefined
    return (
      <span className="flex flex-col items-start">
        <span className={`su-resid ${r.class}`}>
          <Icon name={RESIDENCY_ICON[r.class]} size={13} />
          {residencyLabel(r)}
        </span>
        {offSite(c) && (
          <span className="su-resid unknown">
            <Icon name="alert" size={13} />
            {NO_ROUTE_NOTE}
          </span>
        )}
      </span>
    )
  }

  // "could not ask" shows no badge; it is not a Poor verdict
  const badge = (c: (typeof CARDS)[number]) => {
    const names = c.providers.filter(held)
    if (!verdicts || !names.length) return null
    return <LevelBadge variant="pill" level={names.some((n) => verdicts.providers[n]) ? 'good' : 'poor'} />
  }

  const another_ = another ? outcomes[another] : undefined

  const choice = (c: (typeof CARDS)[number]) => (
    <ChoiceCard
      key={c.id}
      title={c.title}
      body={c.body}
      footer={footer(c)}
      badge={badge(c)}
      selected={c.id === selectedId}
      onSelect={() => setPicked(c.id)}
    />
  )

  return (
    <div className="flex flex-col gap-4">
      {phase === 'error' && (
        <div className="flex flex-col gap-2">
          <Banner kind="err">{error || 'Couldn’t reach the Bifrost gateway.'}</Banner>
          <button className="btn ghost self-start" onClick={reload}>
            <Icon name="refresh" size={14} /> Retry
          </button>
        </div>
      )}
      {localErr && <Banner kind="err">{localErr}</Banner>}

      {/* A missing verdict marks every provider unroutable, so say why. */}
      {phase === 'ready' && verdicts === null && (
        <Banner kind="err">
          Couldn’t check whether the gateway’s keys can route — a key you add may show
          as unroutable until this succeeds.
        </Banner>
      )}

      {phase !== 'error' && (
        <>
          <div className="su-choices two">{CARDS.filter((c) => !offSite(c)).map(choice)}</div>

          <div className="flex flex-col gap-2">
            <Field
              label="Another provider"
              hint="Bifrost's own identifier for the upstream — e.g. gemini, mistral. It validates the name and reports back if it doesn't know it."
            >
              <div className="flex gap-2">
                <input
                  className="field-input grow"
                  list="setup-bf-providers"
                  value={newProvider}
                  // Typing a name is the choice; focus alone is not, since Tab passes
                  // through here on the way from the cards to the key form.
                  onChange={(e) => {
                    setNewProvider(e.target.value)
                    setPicked(e.target.value.trim() || another ? 'other' : null)
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault()
                      addAnother()
                    }
                  }}
                  placeholder="gemini"
                />
                <datalist id="setup-bf-providers">
                  {COMMON_PROVIDERS.filter((n) => !held(n)).map((n) => (
                    <option key={n} value={n} />
                  ))}
                </datalist>
                <button className="btn ghost" disabled={!newProvider.trim() || busy} onClick={addAnother}>
                  <Icon name="plus" size={14} /> {busy ? 'Adding…' : 'Add'}
                </button>
              </div>
            </Field>
            {another_ && <OutcomeBanner outcome={another_} />}
          </div>

          {CARDS.some(offSite) && <div className="su-choices two">{CARDS.filter(offSite).map(choice)}</div>}

          {card && provider && (
            <ProviderKeyCard
              key={provider}
              kind={card.kind}
              provider={provider}
              name={card.name}
              existing={keyOf(provider)}
              existingBaseUrl={providers.find((p) => p.name === provider)?.network_config?.base_url}
              keyLess={!!providers.find((p) => p.name === provider)?.custom_provider_config?.is_key_less}
              outcome={outcomes[provider]}
              busy={busy}
              onTest={test}
              onPickCloud={setCloudPick}
              onOpenDialog={() => openDialog(provider)}
            />
          )}
          {!card && picked !== 'other' && phase === 'ready' && (
            <p className="su-note">Pick where AI runs to add its key. You can come back to this later.</p>
          )}
          {legacy.length > 0 && (
            <p className="su-note">
              Also set up outside the gateway:{' '}
              {legacy.map((p, i) => (
                <span key={p.provider_id}>
                  {i > 0 && '; '}
                  <span className="font-medium">{p.name}</span> ({residencyLabel(p.residency)})
                </span>
              ))}
            </p>
          )}
        </>
      )}

      <ModelPlan />

      {dialogFor && (
        <KeyDialog
          provider={dialogFor}
          existing={keyOf(dialogFor) ?? null}
          onClose={() => setDialogFor(null)}
          onSave={async (data) => {
            const name = dialogFor
            const stored = keyOf(name)?.ollama_key_config?.url
            const id = await save(name, data)
            setDialogFor(null)
            record(name, await checkKey(name, id, data.ollama_key_config?.url || stored))
          }}
        />
      )}
    </div>
  )
}
