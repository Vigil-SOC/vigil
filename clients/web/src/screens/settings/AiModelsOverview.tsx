/* ============================================================
   Settings · AI models, top half — where your data goes, one card per
   gateway provider, and which model each agent uses.

   Providers and keys come from Bifrost; assignments from Vigil's own
   ai_model_configs. Where each provider's calls go is the server's class
   (core/llm/residency.py, on the routability read), labelled by shared/residency.
   ============================================================ */
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, EmptyState, Field, Popup, Select, SettingsCard } from '../../shared/ui'
import { LevelBadge } from '../../shared/LevelBadge'
import { NotMeasured } from '../../shared/NotMeasured'
import {
  aiConfigApi,
  autonomyApi,
  llmProviderApi,
  type AIModelInfo,
  type ModelChangePreview,
  type ComponentAssignment,
  type LLMProvider,
  type ModelRecord,
  type StatementView,
} from '../../services/api'
import type { BifrostProvider, BifrostRoutability } from '../../services/bifrostApi'
import {
  RESIDENCY_LABEL,
  residencyLabel,
  residencyOf,
  type Residency,
  type ResidencyClass,
  type SelfHostedBy,
} from '../../shared/residency'
import { NO_ROUTE_NOTE, needsRouteOut, useNoRouteOut } from '../../shared/routeOut'
import { useAuth } from '../../contexts/AuthContext'
import { useToast } from '../../shell/toast'
import { useBifrostProviders, gatewayFailure } from './useBifrost'
import { ROUTABILITY_CHANGED } from './routabilityChanged'
import { useInvestigateWorkflows, useModelAssignment } from './useSettings'
import { dropWhy } from '../../shared/autonomy'
import { COMPONENT_LABELS, CHAT_DEFAULT_KEY, FALLBACK_KEY, FALLBACK_PROVIDER_KEY } from '../../config/aiComponents'
import { ModelComparison } from './ModelComparison'
import { EFFORT_OPTIONS, type Effort } from './effort'
import { ModelRecordTable } from './ModelRecord'
import { PICK_AGENT_MODEL } from './modelPrompt'
import { AccessNote, CHANGES_PLATFORM, useWriteFailure } from './access'
import type { SectionProps } from './types'
import { providerLabel } from './providerLabels'
import './aiModels.css'


/** The gateway provider behind the chat_default assignment. Assignments name an
    llm_provider_configs row ("anthropic-default"); the gateway names the upstream. */
function defaultProviderName(
  assignment: ComponentAssignment | undefined,
  models: AIModelInfo[],
  names: string[],
): string | null {
  if (!assignment) return null
  const type = models.find((m) => m.provider_id === assignment.provider_id)?.provider_type
  const pid = assignment.provider_id
  return (
    names.find((n) => n === type) ||
    names.find((n) => n === pid || pid.startsWith(`${n}-`)) ||
    null
  )
}

/** Anchor for links that open Settings at the per-agent model table
 *  (Home's "Pick a model per agent" step sends ?tab=assignment, which AiConfigSection scrolls to). */
export const AGENT_MODEL_TABLE_ID = 'ai-model-for-each-agent'

/** Vigil's provider rows, for the Provider Statements each type holds. */
function useProviderRows() {
  const [rows, setRows] = useState<LLMProvider[] | null>(null)
  const reload = useCallback(() => {
    llmProviderApi
      .list()
      .then(({ data }) => setRows(data))
      .catch(() => setRows(null))
  }, [])
  useEffect(reload, [reload])
  return { rows, reload }
}

/** The row a statement save goes to: the gateway mirror first, else the type's first active row.
 *  The server writes it onto every active row of the type. */
function statementRow(rows: LLMProvider[] | null, name: string): LLMProvider | null {
  const own = (rows || []).filter((r) => r.provider_type === name)
  return (
    own.find((r) => r.provider_id === `bifrost-${name}` && r.is_active) ||
    own.find((r) => r.is_active) ||
    own[0] ||
    null
  )
}

function selfHostedOf(row: LLMProvider | null): SelfHostedBy | null {
  const s = row?.statements?.self_hosted
  return s && s.state === 'held' && s.value === 'yes' && s.by_name && s.at ? { by: s.by_name, at: s.at } : null
}

export default function AiModelsOverview({ notify, onManageKeys }: SectionProps & {
  /** the gear on a card asks the Keys panel (which owns the key editor) to open that provider's keys */
  onManageKeys?: (provider: string) => void
}) {
  const { can } = useAuth()
  // The gateway answers only to a holder of the write; others get the plain values and a line on the rest.
  const manage = can('post /api/llm/providers')
  const ma = useModelAssignment()
  const bf = useBifrostProviders(manage)
  const pr = useProviderRows()
  const noRoute = useNoRouteOut()
  // A write in the Keys panel below (its own hook) can change a provider's class.
  const { reload } = bf
  const { reload: reloadRows } = pr
  useEffect(() => {
    const both = () => {
      reload()
      reloadRows()
    }
    window.addEventListener(ROUTABILITY_CHANGED, both)
    return () => window.removeEventListener(ROUTABILITY_CHANGED, both)
  }, [reload, reloadRows])
  const names = bf.shown.map((p) => p.name)
  // A model's provider class for the comparison picker: the server's class of its own provider row.
  const providerRows = pr.rows
  const classOf = useCallback(
    (m: AIModelInfo) => residencyOf(providerRows?.find((r) => r.provider_id === m.provider_id)?.residency).class,
    [providerRows],
  )
  const defaultName = defaultProviderName(ma.assignments[CHAT_DEFAULT_KEY], ma.models, names)
  // ?tab=statements&provider=<type> (the Day 1 Report's link) opens that provider's statements.
  const [params, setParams] = useSearchParams()
  const [stating, setStating] = useState<string | null>(null)
  const linked = params.get('tab') === 'statements' ? params.get('provider') : null
  useEffect(() => {
    if (linked && pr.rows && names.includes(linked)) setStating(linked)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [linked, pr.rows, names.join()])
  const closeStating = () => {
    setStating(null)
    if (linked) {
      const next = new URLSearchParams(params)
      next.delete('tab')
      next.delete('provider')
      setParams(next, { replace: true })
    }
  }

  return (
    <>
      {!manage && (
        <div className="settings-banner info">
          <Icon name="info" size={14} />
          <span>Providers, keys, spending limits and the model catalogue show to people with access to change AI settings. Below is what your role may read.</span>
        </div>
      )}
      {manage && bf.phase === 'loading' && <EmptyState loading compact icon="sparkle" title="Loading providers…" />}
      {manage && bf.phase === 'error' && (
        <EmptyState error compact icon="alert" title={gatewayFailure(bf.down)} body={bf.error} primary={{ label: 'Retry', onClick: bf.reload, icon: 'refresh' }} />
      )}
      {manage && bf.phase === 'ready' && names.length === 0 && (
        <EmptyState compact icon="sparkle" title="No providers yet" body="Add a provider under Keys below, then pick the models Vigil uses." />
      )}
      {manage && bf.phase === 'ready' && names.length > 0 && (
        <>
          <ResidencyBanner
            providers={bf.shown}
            verdicts={bf.verdicts}
            selfHosted={(name) => selfHostedOf(statementRow(pr.rows, name))}
          />
          <div className="aim-cards">
            {bf.shown.map((provider) => (
              <ProviderCard
                key={provider.name}
                provider={provider}
                keyCount={(bf.keys[provider.name] || []).length}
                residency={residencyOf(bf.verdicts?.residency?.[provider.name])}
                selfHosted={selfHostedOf(statementRow(pr.rows, provider.name))}
                noRoute={noRoute}
                isDefault={provider.name === defaultName}
                // null verdicts is "could not ask" — no badge, never Poor
                routable={bf.verdicts ? !!bf.verdicts.providers?.[provider.name] : null}
                onStatements={pr.rows ? () => setStating(provider.name) : undefined}
                onManageKeys={
                  onManageKeys && !provider.custom_provider_config?.is_key_less
                    ? () => onManageKeys(provider.name)
                    : undefined
                }
              />
            ))}
          </div>
        </>
      )}
      {stating && (
        <StatementsDialog
          name={providerLabel(stating)}
          row={statementRow(pr.rows, stating)}
          onClose={closeStating}
          onSaved={() => {
            pr.reload()
            notify('ok', `Statements for ${providerLabel(stating)} saved.`)
            closeStating()
          }}
        />
      )}
      <AgentModelTable ma={ma} notify={notify} classOf={classOf} />
    </>
  )
}

// One sentence per class, each naming its providers; unknown names its reason.
const BANNER_GROUPS: { cls: ResidencyClass; text: (names: string) => string }[] = [
  { cls: 'hosted', text: (n) => ` Hosted models (${n}): data leaves your site.` },
  { cls: 'your_cloud', text: (n) => ` In your cloud account: ${n}.` },
  { cls: 'local_by_address', text: (n) => ` ${RESIDENCY_LABEL.local_by_address}: ${n}.` },
]

function ResidencyBanner({ providers, verdicts, selfHosted }: {
  providers: BifrostProvider[]
  verdicts: BifrostRoutability | null
  selfHosted: (name: string) => SelfHostedBy | null
}) {
  const of = (p: BifrostProvider) => residencyOf(verdicts?.residency?.[p.name])
  // a held self-hosted statement takes the provider out of its class, as on its card
  const stated = providers.filter((p) => of(p).class !== 'unknown' && selfHosted(p.name))
  const named = (cls: ResidencyClass) =>
    providers.filter((p) => of(p).class === cls && !stated.includes(p)).map((p) => providerLabel(p.name))
  // unknown providers grouped by the server's reason
  const unknown = new Map<string, string[]>()
  for (const p of providers.filter((p) => of(p).class === 'unknown')) {
    const why = residencyLabel(of(p)).replace(/^Not known: /, '')
    unknown.set(why, [...(unknown.get(why) || []), providerLabel(p.name)])
  }
  return (
    <div className="aim-banner" role="status">
      <Icon name="info" size={17} />
      <span>
        <b>Where your data goes:</b>
        {BANNER_GROUPS.map(({ cls, text }) => {
          const names = named(cls)
          return names.length > 0 && <Fragment key={cls}>{text(names.join(', '))}</Fragment>
        })}
        {stated.length > 0 && ` Self-hosted, as stated: ${stated.map((p) => providerLabel(p.name)).join(', ')}.`}
        {[...unknown].map(([why, names]) => (
          <Fragment key={why}>{` Not known for ${names.join(', ')}: ${why}.`}</Fragment>
        ))}
        {' '}Changing the default model asks you to confirm and is logged.
      </span>
    </div>
  )
}

/** host:port of a stored base URL, no scheme or path; null when absent or unparseable */
function hostOf(url: string | undefined): string | null {
  if (!url) return null
  try {
    return new URL(url).host || null
  } catch {
    return null
  }
}

function ProviderCard({ provider, keyCount, residency, selfHosted, noRoute, isDefault, routable, onStatements, onManageKeys }: {
  provider: BifrostProvider
  keyCount: number
  residency: Residency
  selfHosted: SelfHostedBy | null
  /** the site is stated to have no route out */
  noRoute: boolean
  isDefault: boolean
  routable: boolean | null
  onStatements?: () => void
  onManageKeys?: () => void
}) {
  const { name } = provider
  const url = provider.network_config?.base_url
  const host = hostOf(url)
  const keyLess = !!provider.custom_provider_config?.is_key_less
  const count = `${keyCount} ${keyCount === 1 ? 'key' : 'keys'}`
  let keys: string
  if (keyCount > 0) keys = `${count} · ${host ?? 'via the gateway'}`
  else if (keyLess && host) keys = `No key needed · ${host}`
  else keys = 'Not set up'
  return (
    <div className="aim-card">
      <div className="aim-card-top">
        <span className="aim-card-name">
          {providerLabel(name)}
          {isDefault && <span className="aim-default-chip">Default</span>}
        </span>
        <span className="aim-card-actions">
          {routable !== null && (keyCount > 0 || keyLess) && <LevelBadge variant="pill" level={routable ? 'good' : 'poor'} />}
          {onManageKeys && (
            <button
              type="button"
              className="btn ghost icon"
              aria-label={`Manage keys for ${providerLabel(name)}`}
              title={`Manage keys for ${providerLabel(name)}`}
              onClick={onManageKeys}
            >
              <Icon name="gear" size={15} />
            </button>
          )}
        </span>
      </div>
      <span className="aim-card-keys" title={host ? url : undefined}>{keys}</span>
      <span className={`aim-card-where ${selfHosted ? 'self_hosted' : residency.class}`}>
        {residencyLabel(residency, selfHosted)}
      </span>
      {noRoute && !selfHosted && needsRouteOut(residency.class) && (
        <span className="aim-card-where unknown">{NO_ROUTE_NOTE}</span>
      )}
      {onStatements && (
        <button type="button" className="btn ghost aim-card-statements" onClick={onStatements}>
          <Icon name="edit" size={14} /> Statements
        </button>
      )}
    </div>
  )
}

/* ---------------- Provider Statements ---------------- */
// Each statement's list, "Not stated" first. The ids match core/llm/statements.py VALUES.
const STATEMENT_FIELDS: { name: string; label: string; hint: string; options: { value: string; label: string }[] }[] = [
  {
    name: 'self_hosted',
    label: 'Self-hosted',
    hint: 'The model runs on hardware you control. An address on your network is not this statement.',
    options: [
      { value: 'yes', label: 'Yes, on hardware we control' },
      { value: 'no', label: 'No' },
    ],
  },
  {
    name: 'baa',
    label: 'Business associate agreement',
    hint: 'A BAA signed with this provider (yours as covered entity or business associate).',
    options: [
      { value: 'signed', label: 'Signed' },
      { value: 'none', label: 'None' },
    ],
  },
  {
    name: 'hipaa_account',
    label: 'HIPAA-eligible account mode',
    hint: 'The account is in the provider’s HIPAA-eligible mode.',
    options: [
      { value: 'on', label: 'On' },
      { value: 'off', label: 'Off' },
    ],
  },
  {
    name: 'region',
    label: 'Processing and support region',
    hint: 'Where the provider processes and supports this account.',
    options: [
      { value: 'us', label: 'United States' },
      { value: 'eu_eea', label: 'EU/EEA' },
      { value: 'other', label: 'Elsewhere' },
    ],
  },
  {
    name: 'fedramp',
    label: 'FedRAMP authorization',
    hint: 'The provider’s FedRAMP authorization for this service.',
    options: [
      { value: 'high', label: 'High' },
      { value: 'moderate', label: 'Moderate' },
      { value: 'low', label: 'Low' },
      { value: 'none', label: 'None' },
    ],
  },
  {
    name: 'transfer_basis',
    label: 'EU transfer basis',
    hint: 'What covers transfers of EU personal data to this provider.',
    options: [
      { value: 'adequacy', label: 'Adequacy decision covering the processing country' },
      { value: 'dpf', label: 'EU–US Data Privacy Framework, provider on its list' },
      { value: 'scc', label: 'Standard contractual clauses' },
      { value: 'bcr', label: 'Binding corporate rules' },
      { value: 'art49', label: 'Art. 49 derogation' },
      { value: 'none', label: 'None' },
    ],
  },
]
const NOT_STATED = 'not_stated'

/** What a statement stands on now, in a sentence. */
function standingText(s: StatementView | undefined, field: (typeof STATEMENT_FIELDS)[number]): string | null {
  if (!s || s.state === 'absent') return s?.why ? `Not stated: ${s.why}.` : null
  const who = s.by_name && s.at ? `stated by ${s.by_name} on ${s.at.slice(0, 10)}` : 'stated'
  const Who = who.charAt(0).toUpperCase() + who.slice(1)
  if (s.state === 'held') return `${Who}.`
  if (s.state === 'cleared') {
    const was = field.options.find((o) => o.value === s.value)?.label ?? s.value
    return `Was “${was}”, ${who}, then cleared: ${s.why}. Pick it again to state it.`
  }
  // a flag from before statements has no author: the reason says so
  if (!s.by_name && s.why) return `${s.why.charAt(0).toUpperCase()}${s.why.slice(1)}.`
  return `${Who}; ${s.why}.`
}

function StatementsDialog({ name, row, onClose, onSaved }: {
  name: string
  row: LLMProvider | null
  onClose: () => void
  onSaved: () => void
}) {
  const { can } = useAuth()
  const canEdit = can('put /api/llm/providers/{provider_id}')
  const stored = row?.statements || {}
  // A standing statement shows its value; a cleared one starts at Not stated.
  const shownValue = (n: string) => {
    const s = stored[n]
    return (s?.state === 'held' || s?.state === 'pending') && s.value ? s.value : NOT_STATED
  }
  const [draft, setDraft] = useState<Record<string, string>>(() =>
    Object.fromEntries(STATEMENT_FIELDS.map((f) => [f.name, shownValue(f.name)])),
  )
  // Pending statements the person chose to re-confirm unchanged.
  const [confirm, setConfirm] = useState<string[]>([])
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  // What a save writes: only what this person changed or chose to re-confirm.
  const written = Object.fromEntries(
    STATEMENT_FIELDS.filter(
      ({ name: n }) => draft[n] !== shownValue(n) || (confirm.includes(n) && draft[n] !== NOT_STATED),
    ).map(({ name: n }) => [n, draft[n]]),
  )
  const submit = async () => {
    if (!row) return
    setSaving(true)
    setErr(null)
    try {
      await llmProviderApi.state(row.provider_id, written)
      onSaved()
    } catch (e) {
      const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
      setErr(typeof detail === 'string' ? detail : 'The statements were not saved.')
    } finally {
      setSaving(false)
    }
  }
  return (
    <Popup open onClose={onClose} title={`Statements · ${name}`} width={520}>
      <p className="text-sm text-tx-2 mb-3">
        What you state about this provider, for the Day 1 Report’s check on where model processing runs. Each
        statement is tied to the provider’s address: a new address clears it, and a new key asks for it to be
        re-confirmed. Saving records your name and the date on the audit trail.
      </p>
      {!row && <div className="settings-banner err mb-3"><Icon name="alert" size={14} /> This provider has no row in Vigil yet. Add a key it can route with first.</div>}
      {err && <div className="settings-banner err mb-3"><Icon name="alert" size={14} /> {err}</div>}
      <div className="aim-statements">
        {STATEMENT_FIELDS.map((f) => {
          const standing = standingText(stored[f.name], f)
          const pending = stored[f.name]?.state === 'pending' && draft[f.name] === shownValue(f.name)
          const confirming = confirm.includes(f.name)
          return (
            <div key={f.name} className="aim-statement">
              <Field label={f.label} hint={standing ? `${f.hint} ${standing}` : f.hint}>
                <Select
                  label={f.label}
                  value={draft[f.name]}
                  disabled={!canEdit || !row || saving}
                  options={[{ value: NOT_STATED, label: 'Not stated' }, ...f.options]}
                  onSelect={(v) => setDraft((d) => ({ ...d, [f.name]: v }))}
                />
              </Field>
              {pending && canEdit && (
                <button
                  type="button"
                  className="btn ghost"
                  aria-pressed={confirming}
                  disabled={saving}
                  onClick={() => setConfirm((c) => (confirming ? c.filter((n) => n !== f.name) : [...c, f.name]))}
                >
                  <Icon name={confirming ? 'check2' : 'refresh'} size={14} /> {confirming ? 'Re-confirmed on save' : 'Re-confirm'}
                </button>
              )}
            </div>
          )
        })}
      </div>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={saving}>Cancel</button>
        {canEdit && (
          <button className="btn primary" disabled={saving || !row || Object.keys(written).length === 0} onClick={submit}>
            <Icon name="check2" /> {saving ? 'Saving…' : 'Save'}
          </button>
        )}
      </div>
    </Popup>
  )
}

/* ---------------- Model for each agent ---------------- */
// First choice in an editing row's provider Select; picking it clears the assignment.
const USE_DEFAULT = '__use_default__'
const RESET_KEY = 'ai-model-reset'
interface RowState { inherit: boolean; providerId: string; modelId: string; effort: Effort }

const savedEffort = (a: ComponentAssignment | undefined): Effort => (a?.settings?.effort as Effort) || ''

const rowFor = (c: string, a: ComponentAssignment | undefined): RowState =>
  a
    ? { inherit: false, providerId: a.provider_id, modelId: a.model_id, effort: savedEffort(a) }
    : { inherit: c !== CHAT_DEFAULT_KEY, providerId: '', modelId: '', effort: '' }

function errorDetail(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : (e as { message?: string })?.message || 'no reason given'
}

/** The Act workflows a model change would drop to Assist, each with the judgement's reason. */
function DropList({ preview, label }: { preview: ModelChangePreview; label: string }) {
  const { workflows } = useInvestigateWorkflows()
  const name = (id: string) => workflows?.find((w) => w.id === id)?.name ?? id
  const dropping = preview.workflows.filter((w) => w.outcome === 'drop')
  return (
    <>
      <p className="aim-replay-line">
        Saving {label} on {preview.model_id} moves investigation from {preview.investigation_model_before ?? 'an unresolved model'} to{' '}
        {preview.investigation_model_after ?? 'an unresolved model'}. {dropping.length === 1 ? 'This workflow' : `These ${dropping.length} workflows`} would
        drop from Act to Assist:
      </p>
      <ul className="aim-replay-cases">
        {dropping.map((w) => (
          <li key={w.workflow_id}>
            <span className="aim-replay-id">{name(w.workflow_id)}</span>
            {' · '}
            {dropWhy(w.reason)}
          </li>
        ))}
      </ul>
    </>
  )
}

function AgentModelTable({ ma, notify, classOf }: { ma: ReturnType<typeof useModelAssignment>; classOf: (m: AIModelInfo) => ResidencyClass } & SectionProps) {
  const { components, assignments, models, phase, error, reload, assign, clearAssign } = ma
  const { notifyUndoable, pending: fusing, settled } = useToast()
  const { can } = useAuth()
  // Change, the pickers and every reset call put or delete on the component; offered only when both allow it.
  const canEdit = can('put /api/ai/config/{component}') && can('delete /api/ai/config/{component}')
  const writeFailure = useWriteFailure()
  // A refusal after the fact says so and keeps the picked value; any other failure is the server's words.
  const failText = (e: unknown, fallback: string) =>
    writeFailure(e, 'Your role can no longer change these. Nothing was saved.', () => (e as { message?: string })?.message || fallback)
  const [rows, setRows] = useState<Record<string, RowState>>({})
  const [editing, setEditing] = useState<string | null>(null)
  const editingRef = useRef<string | null>(null)
  editingRef.current = editing
  const [pending, setPending] = useState<{ component: string; next: RowState } | null>(null)
  const [applyToAll, setApplyToAll] = useState(false)
  // Each model's evidence for investigation and triage; read again after a save.
  const [record, setRecord] = useState<ModelRecord | null | 'error'>(null)
  useEffect(() => {
    if (phase !== 'ready') return
    let live = true // a slower earlier read must not overwrite a newer one
    aiConfigApi.getModelRecord().then((r) => live && setRecord(r.data), () => live && setRecord('error'))
    return () => {
      live = false
    }
  }, [phase, assignments])
  const recordOf = (c: string) => {
    if (record === 'error') return <p className="aim-note">The model record couldn’t be read.</p>
    const fn = record?.functions.find((f) => f.function === c)
    return fn ? <ModelRecordTable record={fn} days={record!.days} /> : null
  }

  const modelsByProvider = useMemo(() => {
    const grouped: Record<string, AIModelInfo[]> = {}
    for (const m of models) (grouped[m.provider_id] ||= []).push(m)
    return grouped
  }, [models])
  const providerIds = useMemo(() => Object.keys(modelsByProvider).sort(), [modelsByProvider])
  // the group's provider_type is the gateway provider's name ("lan-vllm"); its id is a mirror row ("bifrost-lan-vllm")
  const providerName = (pid: string) => {
    const type = modelsByProvider[pid]?.[0]?.provider_type
    return providerLabel(type || pid.replace(/^bifrost-/, ''))
  }

  useEffect(() => {
    if (phase !== 'ready') return
    setRows(Object.fromEntries(components.map((c) => [c, rowFor(c, assignments[c])])))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase])

  // A fused reset commits in the toast provider; reload once it settles so the rows re-seed.
  const seenSettled = useRef(settled)
  useEffect(() => {
    if (seenSettled.current === settled) return
    seenSettled.current = settled
    reload()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settled])

  // Components with a save in flight. A row's lock must not clear another row's.
  const [saving, setSaving] = useState<string[]>([])
  const lock = (component: string, on: boolean) =>
    setSaving((s) => (on ? [...s, component] : s.filter((x) => x !== component)))
  // Whether it saved; an investigation or Chat save also points the replay row back at the assigned model.
  const persist = async (component: string, next: RowState): Promise<boolean> => {
    if (component === 'investigation' || component === CHAT_DEFAULT_KEY) setReplayFor(null)
    try {
      if (next.inherit) {
        if (assignments[component] !== undefined) {
          await clearAssign(component)
          notify('ok', `${component} set to inherit.`)
        }
        return true
      }
      if (!next.providerId || !next.modelId) return false
      const a = assignments[component]
      if (a && a.provider_id === next.providerId && a.model_id === next.modelId && savedEffort(a) === next.effort) return true
      lock(component, true) // the fallback PUT would carry this row's old model
      try {
        // Other settings keys are carried over; the PUT replaces the whole object.
        const rest = { ...a?.settings }
        delete rest.effort
        // Left out, so the server keeps the stored fallback on the provider it named,
        // and drops it if it is now the model itself.
        delete rest[FALLBACK_KEY]
        delete rest[FALLBACK_PROVIDER_KEY]
        await assign(component, next.providerId, next.modelId, next.effort ? { ...rest, effort: next.effort } : rest)
      } finally {
        lock(component, false)
      }
      notify('ok', `${component} saved.`)
      return true
    } catch (e) {
      const f = failText(e, `Failed to save ${component}.`)
      notify('err', f.text)
      if (!f.refused) setRows((prev) => ({ ...prev, [component]: rowFor(component, assignments[component]) }))
      return false
    }
  }

  // A change that moves the investigation model asks the server's judgement first; one that drops
  // no Act workflow (or can't be previewed) saves as before, with no extra step.
  const [drops, setDrops] = useState<{
    component: string
    next: RowState
    preview: ModelChangePreview
    clearOverrides?: string[]
    resetOnly?: boolean
  } | null>(null)
  // A candidate replayed first, unsaved: the comparison panel lists its result; null when none.
  const [replayFor, setReplayFor] = useState<{ providerId: string; modelId: string; effort: Effort } | null>(null)
  const [replayKey, setReplayKey] = useState(0)
  const dropsRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (drops) dropsRef.current?.scrollIntoView?.({ block: 'nearest' })
  }, [drops])

  const clearOverrides = async (targets: string[]): Promise<boolean> => {
    if (targets.length === 0) return true
    try {
      await Promise.all(targets.map((c) => clearAssign(c)))
      setRows((prev) => ({
        ...prev,
        ...Object.fromEntries(targets.map((c) => [c, rowFor(c, undefined)])),
      }))
      return true
    } catch (e) {
      notify('err', failText(e, 'Failed to clear agent overrides.').text)
      return false
    }
  }

  const persistWithOverrides = async (
    component: string,
    next: RowState,
    overrides: string[] = [],
  ): Promise<boolean> => {
    const ok = await persist(component, next)
    if (!ok || overrides.length === 0) return ok
    const cleared = await clearOverrides(overrides)
    if (cleared) {
      notify('ok', `Cleared ${overrides.length} agent ${overrides.length === 1 ? 'override' : 'overrides'} to use the default model.`)
    }
    return cleared
  }

  const save = async (component: string, next: RowState, overrides: string[] = []) => {
    // a newer pick on the same row replaces the list it had open
    if (drops?.component === component) setDrops(null)
    const a = assignments[component]
    // Investigation going back to the default runs on Chat's model: previewed as that assignment.
    const chat = assignments[CHAT_DEFAULT_KEY]
    const to =
      component === 'investigation' && next.inherit
        ? a && chat && { providerId: chat.provider_id, modelId: chat.model_id }
        : !next.inherit && next.providerId && next.modelId && { providerId: next.providerId, modelId: next.modelId }
    const clearsInvestigation = component === CHAT_DEFAULT_KEY && overrides.includes('investigation')
    const currentInv = assignments.investigation ?? chat
    const previewComponent = clearsInvestigation ? 'investigation' : component
    const moves =
      (component === 'investigation' || component === CHAT_DEFAULT_KEY) &&
      !!to &&
      (clearsInvestigation
        ? !currentInv || currentInv.provider_id !== to.providerId || currentInv.model_id !== to.modelId
        : !a || a.provider_id !== to.providerId || a.model_id !== to.modelId)
    if (!moves || !to) return void (await persistWithOverrides(component, next, overrides))
    let preview: ModelChangePreview
    lock(component, true)
    try {
      preview = (await autonomyApi.previewModelChange(previewComponent, to.providerId, to.modelId)).data
    } catch (e) {
      // 403 without ai_autonomy.read, 503 when it can't be judged: the save goes ahead, said plainly
      lock(component, false)
      if (await persistWithOverrides(component, next, overrides)) {
        notify('info', `The preview of which Act workflows this drops was unavailable (${errorDetail(e)}). The server still judged the change after saving.`)
      }
      return
    }
    lock(component, false)
    if (preview.moves && preview.workflows.some((w) => w.outcome === 'drop')) {
      setDrops({ component, next, preview, clearOverrides: overrides })
    } else {
      await persistWithOverrides(component, next, overrides)
    }
  }

  const commitResetAll = (targets: string[]) => {
    // an open editor on a row about to be cleared would save into the reset
    if (editing && editing !== CHAT_DEFAULT_KEY) stopEditing(editing)
    notifyUndoable({
      key: RESET_KEY,
      text: `${targets.length} ${targets.length === 1 ? 'agent' : 'agents'} back on the default model.`,
      commit: () => Promise.all(targets.map((c) => clearAssign(c))),
      doneText: 'Agents reset to the default model.',
      failText: (e) => failText(e, 'Failed to reset the agents to the default model.').text,
    })
  }

  const dropAnyway = () => {
    if (drops) {
      if (drops.resetOnly) commitResetAll(drops.clearOverrides || [])
      else void persistWithOverrides(drops.component, drops.next, drops.clearOverrides || [])
    }
    setDrops(null)
  }
  const dropCancel = () => {
    if (drops && !drops.resetOnly) {
      setRows((prev) => ({ ...prev, [drops.component]: rowFor(drops.component, assignments[drops.component]) }))
    }
    setDrops(null)
  }
  // Starts a replay of the candidate and leaves the assignment as it is.
  const replayFirst = async () => {
    if (!drops) return
    const { providerId, modelId, effort } = drops.next
    dropCancel()
    try {
      // One candidate, no baseline: the judgement reads only the candidate's result.
      await aiConfigApi.startComparison([{ provider_id: providerId, model_id: modelId, effort: effort || null, baseline: false }])
      setReplayFor({ providerId, modelId, effort })
      notify('ok', `Replaying ${modelId}. The assignment was not changed.`)
    } catch (e) {
      notify('err', `The replay of ${modelId} did not start: ${errorDetail(e)}. The assignment was not changed.`)
    }
    setReplayKey((k) => k + 1) // the replay row reads the new replay
  }

  // Saves on select, no confirm: a fallback only acts once the model is unavailable.
  // `fallback` is `<provider_id>/<model_id>`, split on the first slash; '' clears it.
  const setFallback = async (component: string, fallback: string) => {
    const a = assignments[component]
    if (!a) return
    const cut = fallback.indexOf('/')
    const [pid, model] = cut < 0 ? ['', ''] : [fallback.slice(0, cut), fallback.slice(cut + 1)]
    lock(component, true)
    try {
      // The PUT replaces the whole settings object, so the effort rides along.
      await assign(component, a.provider_id, a.model_id, {
        ...a.settings,
        [FALLBACK_KEY]: model || null,
        // Unset means the row's own provider.
        [FALLBACK_PROVIDER_KEY]: model && pid !== a.provider_id ? pid : null,
      })
      notify('ok', `${component} fallback ${fallback ? 'saved' : 'cleared'}.`)
    } catch (e) {
      notify('err', failText(e, `Failed to save ${component} fallback.`).text)
    } finally {
      lock(component, false)
    }
  }

  // Whether saving `next` would change what is stored.
  const changes = (component: string, next: RowState) => {
    const a = assignments[component]
    if (next.inherit) return a !== undefined
    return (
      !!next.providerId &&
      !!next.modelId &&
      (!a || a.provider_id !== next.providerId || a.model_id !== next.modelId || savedEffort(a) !== next.effort)
    )
  }

  const update = (component: string, patch: Partial<RowState>) => {
    const next = { ...(rows[component] ?? rowFor(component, undefined)), ...patch }
    setRows((prev) => ({ ...prev, [component]: next }))
    // chat_default is every unset component's fallback, so it asks first
    if (component === CHAT_DEFAULT_KEY && changes(component, next)) {
      setApplyToAll(false)
      setPending({ component, next })
    } else {
      save(component, next)
    }
  }

  const resetting = fusing.includes(RESET_KEY)
  // Rows with their own assignment, Chat (Ask Vigil) aside; these are what Reset clears.
  const resettable = components.filter((c) => c !== CHAT_DEFAULT_KEY && assignments[c])
  // The assignment a row shows: none while its reset is pending, so the row reads as Use default.
  const ownOf = (c: string) => (resetting && c !== CHAT_DEFAULT_KEY ? undefined : assignments[c])
  const inheritsOf = (c: string) => c !== CHAT_DEFAULT_KEY && !ownOf(c)

  const resetAll = async () => {
    const targets = [...resettable]
    if (targets.length === 0) return
    const inv = assignments.investigation
    const chat = assignments[CHAT_DEFAULT_KEY]
    const movesInv =
      targets.includes('investigation') &&
      !!inv &&
      !!chat &&
      (inv.provider_id !== chat.provider_id || inv.model_id !== chat.model_id)
    if (!movesInv || !chat) {
      commitResetAll(targets)
      return
    }
    let preview: ModelChangePreview
    lock('investigation', true)
    try {
      preview = (await autonomyApi.previewModelChange('investigation', chat.provider_id, chat.model_id)).data
    } catch (e) {
      lock('investigation', false)
      notify('info', `The preview of which Act workflows this drops was unavailable (${errorDetail(e)}). The server still judged the change after saving.`)
      commitResetAll(targets)
      return
    }
    lock('investigation', false)
    if (preview.moves && preview.workflows.some((w) => w.outcome === 'drop')) {
      setDrops({
        component: 'investigation',
        next: { inherit: true, providerId: chat.provider_id, modelId: chat.model_id, effort: savedEffort(chat) },
        preview,
        clearOverrides: targets,
        resetOnly: true,
      })
    } else {
      commitResetAll(targets)
    }
  }

  const stopEditing = (c: string) => {
    setRows((prev) => ({ ...prev, [c]: rowFor(c, assignments[c]) }))
    setEditing(null)
  }

  // The Keys card asks for this after a key is saved and Chat still has no model.
  useEffect(() => {
    const onPick = () => {
      // the key write mirrored the provider; the catalogue from page load does not know it yet
      reload()
      document.getElementById(AGENT_MODEL_TABLE_ID)?.scrollIntoView?.({ block: 'start' })
      const cur = editingRef.current
      if (cur && cur !== CHAT_DEFAULT_KEY) {
        setRows((prev) => ({ ...prev, [cur]: rowFor(cur, assignments[cur]) }))
      }
      setEditing(CHAT_DEFAULT_KEY)
    }
    window.addEventListener(PICK_AGENT_MODEL, onPick)
    return () => window.removeEventListener(PICK_AGENT_MODEL, onPick)
  }, [assignments, reload])

  // On window, not the cell: an open Select swallows Escape on document first, so one Escape
  // closes its menu and the next ends the edit.
  useEffect(() => {
    if (!editing) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && stopEditing(editing)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editing, assignments])

  const pickProvider = (c: string, v: string) =>
    v === USE_DEFAULT
      ? (update(c, { inherit: true, providerId: '', modelId: '', effort: '' }), setEditing(null))
      : update(c, { inherit: false, providerId: v, modelId: '' })

  const pickModel = (c: string, v: string) => {
    update(c, { modelId: v })
    setEditing(null)
  }

  const cancel = () => {
    if (pending) setRows((prev) => ({ ...prev, [pending.component]: rowFor(pending.component, assignments[pending.component]) }))
    setPending(null)
    setApplyToAll(false)
  }

  const confirm = () => {
    if (pending) {
      const overrides = applyToAll ? [...resettable] : []
      void save(pending.component, pending.next, overrides)
    }
    setPending(null)
    setApplyToAll(false)
  }

  const pendingModelLabel =
    pending &&
    (models.find((m) => m.provider_id === pending.next.providerId && m.model_id === pending.next.modelId)?.display_name ||
      pending.next.modelId)

  // The model this row is showing: its own, or Chat's while it inherits (including a pending reset).
  const replayOf = ownOf('investigation') ?? assignments[CHAT_DEFAULT_KEY]
  // The assigned model is the comparison's preselected baseline, at its saved effort.
  const baselineOf =
    replayOf?.provider_id && replayOf.model_id
      ? { providerId: replayOf.provider_id, modelId: replayOf.model_id, effort: savedEffort(replayOf) }
      : null

  // An inheriting row runs on chat_default's row, so it shows that fallback, as
  // `<provider_id>/<model_id>` (no provider stored is the row's own)
  const fallbackOf = (c: string) => {
    const a = assignments[inheritsOf(c) ? CHAT_DEFAULT_KEY : c]
    const model = a?.settings?.[FALLBACK_KEY] as string | undefined
    return a && model ? `${(a.settings?.[FALLBACK_PROVIDER_KEY] as string | undefined) || a.provider_id}/${model}` : ''
  }
  // Every active provider's models but the row's own model, its own provider first and each
  // labelled by provider, since a fallback behind the same key doesn't help when that key is
  // refused. A stored fallback no provider lists any more stays so it still shows.
  const fallbackOptions = (c: string) => {
    const a = assignments[inheritsOf(c) ? CHAT_DEFAULT_KEY : c]
    const own = a?.provider_id ?? ''
    const order = [...providerIds.filter((pid) => pid === own), ...providerIds.filter((pid) => pid !== own)]
    const list = order.flatMap((pid) =>
      (modelsByProvider[pid] || [])
        .filter((m) => !(pid === own && m.model_id === a?.model_id))
        .map((m) => ({ value: `${pid}/${m.model_id}`, label: `${m.display_name || m.model_id} · ${providerName(pid)}` })),
    )
    const stored = fallbackOf(c)
    if (stored && !list.some((o) => o.value === stored)) {
      const cut = stored.indexOf('/')
      list.push({ value: stored, label: `${stored.slice(cut + 1)} · ${providerName(stored.slice(0, cut))}` })
    }
    return list
  }

  return (
    <SettingsCard
      wide
      id={AGENT_MODEL_TABLE_ID}
      title="Model for each agent"
      desc="Choose a model and thinking level for each agent. Unassigned agents use Chat (Ask Vigil); workflows use the investigation assignment. If a provider has multiple keys for the chosen model, the gateway automatically selects an enabled key by weight."
      actions={
        canEdit ? (
          <button className="btn ghost" disabled={resettable.length === 0 || resetting} onClick={resetAll}>
            Reset to defaults
          </button>
        ) : undefined
      }
    >
      {phase === 'loading' && <EmptyState loading compact icon="sparkle" title="Loading AI config…" />}
      {phase === 'error' && <EmptyState error compact icon="alert" title="Couldn’t load AI config" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />}
      {phase === 'ready' && (
        <>
          {providerIds.length === 0 && (
            <EmptyState compact icon="sparkle" title="No assignable models discovered" body="Add and test at least one active provider before assigning models to Vigil components." />
          )}
          <div className="table-wrap aim-table-wrap">
            <table className="tbl aim-table">
              <thead>
                <tr>
                  <th>
                    Who uses it
                    <span className="col-low-note">Cost per case is hidden while Ask Vigil is open</span>
                  </th>
                  <th>Model</th>
                  <th>If it is unavailable</th>
                  <th>Thinking</th>
                  <th className="col-low">Cost per case</th>
                  <th className="col-act" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {components.map((c) => {
                  const meta = COMPONENT_LABELS[c] || { label: c, description: '' }
                  const row = rows[c] || rowFor(c, undefined)
                  const providerModels = row.providerId ? modelsByProvider[row.providerId] || [] : []
                  const inherits = inheritsOf(c)
                  const shown = ownOf(c) ?? assignments[CHAT_DEFAULT_KEY]
                  const shownModel = shown && models.find((m) => m.provider_id === shown.provider_id && m.model_id === shown.model_id)
                  return (
                    <Fragment key={c}>
                    <tr>
                      <td style={{ minWidth: 200, maxWidth: 300 }}>
                        <div className="aim-who">{meta.label}</div>
                        <div className="aim-note">{meta.description}</div>
                      </td>
                      <td style={{ minWidth: 260 }}>
                        {canEdit && editing === c ? (
                          <div className="aim-model">
                            <Select
                              value={row.inherit ? USE_DEFAULT : row.providerId}
                              placeholder="Select provider"
                              disabled={saving.includes(c)}
                              options={[
                                ...(c === CHAT_DEFAULT_KEY ? [] : [{ value: USE_DEFAULT, label: 'Use default' }]),
                                ...providerIds.map((pid) => ({ value: pid, label: providerName(pid) })),
                              ]}
                              onSelect={(v) => pickProvider(c, v)}
                            />
                            <Select
                              value={row.modelId}
                              placeholder="Select model"
                              searchable
                              disabled={saving.includes(c) || row.inherit}
                              options={providerModels.map((m) => ({ value: m.model_id, label: m.display_name || m.model_id }))}
                              onSelect={(v) => pickModel(c, v)}
                            />
                          </div>
                        ) : shown ? (
                          <div className="aim-model-text">
                            <span className="aim-model-name">
                              {shownModel?.display_name || shown.model_id}
                              {inherits && <span className="aim-default-chip">default</span>}
                            </span>
                            <span className="aim-note" title={shown.provider_id}>{providerName(shown.provider_id)}</span>
                          </div>
                        ) : (
                          <span className="aim-muted">Not set</span>
                        )}
                      </td>
                      <td>
                        <div className="aim-fallback">
                          {/* only a row with its own assignment has a fallback to pick */}
                          {ownOf(c) && !canEdit ? (
                            <span>{fallbackOptions(c).find((o) => o.value === fallbackOf(c))?.label ?? 'Stops'}</span>
                          ) : ownOf(c) ? (
                            <Select
                              label={`Fallback model for ${meta.label}`}
                              value={fallbackOf(c)}
                              placeholder="Stops"
                              searchable
                              disabled={saving.includes(c)}
                              options={[{ value: '', label: 'Stops' }, ...fallbackOptions(c)]}
                              onSelect={(v) => setFallback(c, v)}
                            />
                          ) : (
                            <span className="aim-muted">—</span>
                          )}
                        </div>
                      </td>
                      <td style={{ minWidth: 120 }}>
                        {inherits ? (
                          <span className="aim-muted">—</span>
                        ) : !canEdit ? (
                          <span>{EFFORT_OPTIONS.find((o) => o.value === (savedEffort(ownOf(c)) || 'default'))?.label}</span>
                        ) : (
                          <Select
                            value={row.effort || 'default'}
                            options={EFFORT_OPTIONS}
                            disabled={saving.includes(c)}
                            onSelect={(v) => update(c, { effort: v === 'default' ? '' : (v as Effort) })}
                          />
                        )}
                      </td>
                      <td className="aim-nowrap col-low"><NotMeasured /></td>
                      <td className="aim-nowrap col-act">
                        {canEdit && (
                          <button
                            className="btn ghost"
                            disabled={resetting && c !== CHAT_DEFAULT_KEY && editing !== c}
                            onClick={() => {
                              if (editing) stopEditing(editing)
                              if (editing !== c) setEditing(c)
                            }}
                          >
                            {editing === c ? 'Cancel' : 'Change'}
                          </button>
                        )}
                      </td>
                    </tr>
                    {c === 'investigation' && (
                      <tr className="aim-replay-row">
                        <td colSpan={6}>
                          {drops && (
                            <div className="aim-replay" ref={dropsRef}>
                              <DropList
                                preview={drops.preview}
                                label={COMPONENT_LABELS[drops.component]?.label ?? drops.component}
                              />
                              <div className="aim-replay-top">
                                <button type="button" className="btn primary" onClick={dropAnyway}>Change anyway</button>
                                <button type="button" className="btn ghost" onClick={() => void replayFirst()}>Replay first</button>
                                <button type="button" className="btn ghost" onClick={dropCancel}>Cancel</button>
                              </div>
                            </div>
                          )}
                          {replayFor && (
                            <div className="aim-replay">
                              <p className="aim-replay-line">
                                Replaying {replayFor.modelId}, not saved: the assignment is unchanged. Its result is listed below.{' '}
                                <button type="button" className="aim-replay-more" onClick={() => setReplayFor(null)}>
                                  Dismiss
                                </button>
                              </p>
                            </div>
                          )}
                          <ModelComparison
                            key={`${replayKey}:${baselineOf?.providerId}:${baselineOf?.modelId}:${baselineOf?.effort}`}
                            assignment={baselineOf}
                            models={models}
                            classOf={classOf}
                            providerName={providerName}
                          />
                          <div className="aim-replay aim-record-block">{recordOf(c)}</div>
                        </td>
                      </tr>
                    )}
                    {c === 'triage' && (
                      <tr className="aim-replay-row">
                        <td colSpan={6}>
                          <div className="aim-replay">{recordOf(c)}</div>
                        </td>
                      </tr>
                    )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
          {!canEdit && <AccessNote>{CHANGES_PLATFORM}</AccessNote>}
        </>
      )}
      <ConfirmDialog
        open={!!pending}
        danger={false}
        width={resettable.length > 0 ? 500 : 440}
        title="Change the default model?"
        body={
          <div className="aim-confirm-body">
            <p>
              Chat (Ask Vigil) is the model every agent without its own assignment falls back to. The change is logged
              with your name.
            </p>
            {resettable.length > 0 && (
              <>
                <p>
                  {resettable.length === 1
                    ? 'This agent has its own model and will stay on it unless cleared:'
                    : 'These agents have their own models and will stay on them unless cleared:'}
                </p>
                <ul className="aim-confirm-overrides">
                  {resettable.map((c) => {
                    const a = assignments[c]
                    const m = a && models.find((x) => x.provider_id === a.provider_id && x.model_id === a.model_id)
                    return (
                      <li key={c}>
                        <span className="aim-who">{COMPONENT_LABELS[c]?.label ?? c}</span>
                        {' — '}
                        <span className="aim-replay-id">{m?.display_name || a?.model_id}</span>
                      </li>
                    )
                  })}
                </ul>
                <label className="aim-confirm-check">
                  <input
                    type="checkbox"
                    checked={applyToAll}
                    onChange={(e) => setApplyToAll(e.target.checked)}
                  />
                  <span>
                    Also clear {resettable.length === 1 ? 'this override' : 'these overrides'} so every agent uses{' '}
                    {pendingModelLabel}
                  </span>
                </label>
              </>
            )}
          </div>
        }
        confirmLabel={applyToAll && resettable.length > 0 ? 'Apply to all agents' : 'Change default'}
        onConfirm={confirm}
        onClose={cancel}
      />
    </SettingsCard>
  )
}
