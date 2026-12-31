// Changes save automatically, and take ~60s to apply (runtime-config TTL).
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { parse as parseYaml, stringify as yamlText } from 'yaml'
import { Link } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { DurationPicker } from '../../shared/DurationPicker'
import { factReadText } from '../../shared/factRead'
import { formatDuration } from '../../shared/duration'
import { Icon } from '../../shared/icons'
import { ScrubField } from '../../shared/ScrubField'
import { useOrchestratorStatus } from '../../shared/useOrchestratorStatus'
import { ConfirmDialog, Field, NumberInput, Select, SettingsCard, TextInput, Toggle } from '../../shared/ui'
import { NotMeasured } from '../../shared/NotMeasured'
import { utcDayClock, utcWhen } from '../../shared/utc'
import { agreementText, dropWhy, falseCloseText, modelsInOrder, notCheckedText, sampleParts, uncheckedParts, workflowTier, type WorkflowTier } from '../../shared/autonomy'
import { FigureLink } from '../../shared/FigureLink'
import {
  matchesProfile,
  useCeiling,
  useEmulation,
  useInvestigateWorkflows,
  useOrchestrator,
  useOutsideTools,
  type InvestigateWorkflow,
  type InvestigationProfileValues,
  type OrchestratorBound,
  type OrchestratorConfig,
} from './useSettings'
import type { SectionProps } from './types'
import IntentReportCard from './IntentReportCard'
import SiteContextCard from './SiteContextCard'
import RolloutLimitsCard from './RolloutLimitsCard'
import EmulatorsBlock, { CEILING_CARD_ID } from './EmulatorsBlock'
import ResumeDialog from './ResumeDialog'
import {
  aiConfigApi,
  approvalsApi,
  configApi,
  detectionRulesApi,
  orchestratorApi,
  type AfterHold,
  type Ceiling,
  type InvestigationReplayResponse,
  type StepScoreTally,
  type TargetHoldTally,
  type AgreementTally,
  type BandAgreement,
  type StepBand,
  type EffectClass,
  type OrchestratorStatus,
  type OverlayOnlyRule,
  type ToolBindingBody,
  type ToolClass,
} from '../../services/api'
import { errorText } from '../../shared/errorText'
import { wordDisplay } from '../cases/caseFold'

// Raising any of these needs a confirm; lowering applies at once. Settings also
// guards stale_threshold, which Setup's profile picker never changes.
const LIMIT_FIELDS = [
  'max_cost_per_investigation',
  'max_iterations_per_agent',
  'max_runtime_per_investigation',
  'max_concurrent_agents',
  'max_total_hourly_cost',
  'stale_threshold',
] as const satisfies readonly (keyof OrchestratorConfig)[]

const raisesLimit = (prev: OrchestratorConfig, next: OrchestratorConfig) =>
  LIMIT_FIELDS.some((field) => next[field] > prev[field])

type PendingSave =
  | { kind: 'config'; next: OrchestratorConfig }
  | { kind: 'act' }
  | { kind: 'irreversible' }
  | { kind: 'stop' }
  // the gentler turn-down: only automatic investigation goes off
  | { kind: 'disable' }
  | { kind: 'tool'; name: string; to: EffectClass; hash?: string | null }
  // a capability, or null to put the shipped binding back
  | { kind: 'bind'; name: string; capability: string | null; shippedAct?: string }
  // an act carrier entered in the declared form (docs/acts.md)
  | { kind: 'carrier'; name: string; act: string; body: ToolBindingBody }
  // a capability binding's fact read (docs/entity-facts.md); null reads no facts
  | { kind: 'facts'; name: string; capability: string; facts: Record<string, unknown> | null }
  | { kind: 'workflow'; workflow: InvestigateWorkflow }

// Tighter last, as in core/response/ceiling.py; an unclassified tool loosens to anything
const CLASS_ORDER: EffectClass[] = ['read', 'read_unverified', 'reversible', 'irreversible']
const loosens = (before: ToolClass['effect_class'], after: EffectClass) =>
  before == null || CLASS_ORDER.indexOf(after) < CLASS_ORDER.indexOf(before)
const CHOICES: { to: Exclude<EffectClass, 'read_unverified'>; label: string }[] = [
  { to: 'read', label: 'Read' },
  { to: 'reversible', label: 'Reversible' },
  { to: 'irreversible', label: 'Cannot be undone' },
]
const CLASS_PHRASE: Record<EffectClass, string> = {
  read: 'a read',
  read_unverified: 'an unconfirmed read',
  reversible: 'reversible',
  irreversible: 'impossible to undo',
}
// Outside tools are flattened as server_tool; server names use hyphens, never underscores
const splitTool = (name: string) => {
  const at = name.indexOf('_')
  return at > 0 ? { server: name.slice(0, at), tool: name.slice(at + 1) } : { server: '', tool: name }
}
const STOPPED_LOOSEN = 'Stopped: resume first'
const CLASS_TAG: Record<EffectClass, string> = {
  read: 'Read',
  read_unverified: 'Runs as a read, unconfirmed',
  reversible: 'Reversible',
  irreversible: 'Cannot be undone',
}
// The capability select's values beside the capability names (#5312)
const BIND_NOTHING = ''
const BIND_SHIPPED = ':shipped'
const BIND_ACT = ':act'
// A tool bound to emulation is an emulator (#5315), held to the host list under Emulators
const EMULATION = 'emulation'
// An outside test tool (#7380), held to the test targets under Emulators
const WEAKNESS_TEST = 'weakness_test'
const capLabel = (c: string) => (c === EMULATION ? 'Emulator' : c === WEAKNESS_TEST ? 'Weakness test' : c)
const answers = (c: string) =>
  c === EMULATION ? 'Runs as an emulator' : c === WEAKNESS_TEST ? 'Tests listed targets for weaknesses' : `Answers ${c}`
const bindValue = (t: ToolClass) =>
  t.binding_source === 'file' ? BIND_SHIPPED : t.binding?.act ? BIND_ACT : (t.binding?.capability ?? BIND_NOTHING)
// An act tool's binding is its carrier (#5313): it carries the act, answering nothing
const said = (b: NonNullable<ToolClass['binding']>) => (b.act ? `Carries ${b.act}` : answers(b.capability ?? ''))
// What the tool answers or carries, and whose binding that is
const bindingNote = (t: ToolClass) => {
  const shipped = t.shipped_binding
  if (t.binding_source === 'file' && shipped) return `${said(shipped)}, as shipped`
  if (t.binding_source !== 'person') return null
  const was = shipped ? ` (shipped: ${shipped.act ?? capLabel(shipped.capability ?? '')})` : ''
  // set in Vigil: a person binds; a person or a machine may unbind
  return t.binding ? `${said(t.binding)}, bound here${was}` : `${shipped?.act ? 'Carries' : 'Answers'} nothing, unbound here${was}`
}
// A capability binding entity facts may read through (#5422); never a carrier, an emulator or a weakness test
const readsFacts = (t: ToolClass) =>
  Boolean(t.binding?.capability && t.binding.capability !== WEAKNESS_TEST && !t.binding.emulation && !t.binding.act)
type Facts = Record<string, unknown>
const factsOf = (b: ToolClass['binding'] | undefined) => (b?.facts ?? null) as Facts | null
// Whether the row reads facts, and whose fact read: the same one as shipped, or one bound here
const factsNote = (t: ToolClass) => {
  if (!readsFacts(t)) return null
  const own = factsOf(t.binding)
  const ship = factsOf(t.shipped_binding)
  if (!own) return ship && t.binding_source === 'person' ? 'Reads no facts, its shipped fact read cleared here' : null
  const whose = ship && sortedJson(own) === sortedJson(ship) ? 'the shipped fact read' : 'a fact read bound here'
  return `Reads facts as ${String(own.label)}, by ${whose}`
}
// The fact read editor's text: the row's own fact read, else the shipped one, else a template (docs/entity-facts.md)
const factsText = (t: ToolClass) => {
  const own = factsOf(t.binding) ?? factsOf(t.shipped_binding)
  if (own) return factReadText(own)
  const { server, tool } = splitTool(t.name)
  return [
    `# How entity facts reads ${tool} (docs/entity-facts.md). Its fields are all that is stored.`,
    `# A call's tool, when named, is a bare tool of ${server || 'its server'}. Leave this empty to read no facts.`,
    `label: ${server || tool}`,
    'kinds:',
    '  host:',
    '    - args: {name: "{value}"}',
    '      rows: results',
    '      fields:',
    '        role: role.name',
    '        site: [site.name, site.slug]',
    '',
  ].join('\n')
}

// The carrier editor's text: the row's own carrier, else the shipped one, else a template (docs/acts.md)
const UNDO_HINT = /release|unisolate|undo|lift|restore|enable|unblock/
const LOOKUP_HINT = /find|search|lookup|get/
const carrierText = (t: ToolClass, tools: ToolClass[]) => {
  const own = (t.binding?.act ? t.binding : t.shipped_binding?.act ? t.shipped_binding : null)?.carrier
  if (own) {
    // stored with its server and every unset part; the form takes neither
    return yamlText(Object.fromEntries(Object.entries(own).filter(([k, v]) => k !== 'server' && v != null)))
  }
  // No binding names the server yet: the flattened name's prefix, only to word the template; the server checks it.
  const { server, tool } = splitTool(t.name)
  const others = tools.map((x) => x.name).filter((n) => n !== t.name && n.startsWith(`${server}_`)).map((n) => n.slice(server.length + 1))
  const lookup = others.find((n) => LOOKUP_HINT.test(n) && !UNDO_HINT.test(n)) ?? 'find_host'
  const undo = others.find((n) => UNDO_HINT.test(n)) ?? 'release_host'
  return [
    `# ${tool} on ${server || 'its server'} as a carrier (docs/acts.md). Every tool named here is a`,
    `# bare name of ${server || 'that server'}${others.length ? `: ${others.join(', ')}` : ''}.`,
    'act: isolate_host',
    'id_arg: machine_id',
    'note_arg: comment',
    `lookup: ${lookup}`,
    'lookup_arg: hostname',
    'id: machine_id',
    'name: name',
    'state:',
    '  read: [{field: isolation.state, map: {isolated: contained}}]',
    '  default: not_contained',
    'act_state:',
    '  default: requested',
    `undo: ${undo}`,
    '',
  ].join('\n')
}
// BindingBody's carrier parts: the server ignores any other key, so a misspelt optional part would vanish
const CARRIER_KEYS = new Set([
  'act', 'carrier', 'id_arg', 'note_arg', 'scope_arg', 'lookup', 'lookup_arg', 'address_arg', 'rows', 'id', 'name',
  'state', 'takes', 'act_state', 'state_read', 'read_state', 'undo', 'undo_from',
])
// A 422's detail: the carrier or fact read check's sentence, or pydantic's list of wrong-typed fields
const refusal = (err: unknown, what = 'carrier') => {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (Array.isArray(detail))
    return detail
      .map((d: { loc?: unknown[]; msg?: string }) => `${(d.loc ?? []).slice(-1)[0] ?? what}: ${d.msg ?? 'invalid'}`)
      .join('; ')
  return errorText(err, `Failed to save the ${what}.`)
}
// The tools an act binding names, by row name, with their role in it
const roleMarks = (tools: ToolClass[]) => {
  const marks: Record<string, string[]> = {}
  for (const t of tools) {
    const b = t.binding
    const c = b?.carrier as { carrier?: string; lookup?: string; undo?: string; state_read?: { tool?: string } } | undefined
    if (!b?.act || !b.server || !c) continue
    const label = c.carrier || b.server
    const roles: [string, string | undefined][] = [
      ['Lookup', c.lookup],
      ['State read', c.state_read?.tool],
      ['Undo', c.undo],
    ]
    for (const [role, bare] of roles)
      if (bare) (marks[`${b.server}_${bare}`] ??= []).push(`${role} for ${b.act} · ${label}`)
  }
  return marks
}

// A tool as its server lists it (#5300): the description, the input schema collapsed.
type ToolDef = NonNullable<ToolClass['definition']>
// Keys sorted, as the hash reads them: the stored pin comes back from JSONB reordered.
const sortedJson = (v: unknown): string =>
  JSON.stringify(
    v,
    (_, x) =>
      x && typeof x === 'object' && !Array.isArray(x)
        ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
        : x,
    2,
  )
const ToolDefinition = ({ label, def }: { label?: string; def: ToolDef }) => (
  <div className="lim-tool-def">
    {label && <b>{label}</b>}
    <p>{def.description || 'No description'}</p>
    <details>
      <summary>Input schema</summary>
      <pre>{sortedJson(def.inputSchema ?? {})}</pre>
    </details>
  </div>
)

type ManagedSwitch = { declared: unknown; file?: string | null; line?: number | null }
// The step-score factors (#5277): each on counts in a dismissal's and a containment's score.
const SCORE_FACTORS = [
  {
    key: 'confidence.precedent',
    attr: 'confidence_precedent',
    label: 'Score: precedent',
    hint: 'How people judged earlier alerts of the same kind.',
  },
  {
    key: 'confidence.blind_spots',
    attr: 'confidence_blind_spots',
    label: 'Score: blind spots',
    hint: 'Tool calls the run’s estate failed and never served.',
  },
  {
    key: 'confidence.run_quality',
    attr: 'confidence_run_quality',
    label: 'Score: run quality',
    hint: 'The run hit its turn cap, cited nothing, or was not grounded.',
  },
  {
    key: 'confidence.proven_detection',
    attr: 'confidence_proven_detection',
    label: 'Score: proven detection',
    hint: 'A containment counts only if the detection behind it was shown to catch its technique (Caught, or a kept by-layer result).',
  },
  {
    key: 'confidence.detector_score',
    attr: 'confidence_detector_score',
    label: 'Score: detector score',
    hint: 'The source’s own score on the finding.',
  },
  {
    key: 'confidence.seen_before',
    attr: 'confidence_seen_before',
    label: 'Score: seen before',
    hint: 'A dismissal counts only if a person dismissed this kind on one of the case’s hosts, accounts or addresses before.',
  },
  {
    key: 'confidence.rule_guide',
    attr: 'confidence_rule_guide',
    label: 'Score: rule guide',
    hint: 'A dismissal or blocked attempt on a case with a rule guide counts the guide’s questions the run answered with a result it holds.',
  },
  {
    key: 'confidence.outside_influence',
    attr: 'confidence_outside_influence',
    label: 'Score: outside influence',
    hint: 'A dismissal or blocked attempt counts only if the evidence it rests on is something the sensor observed, not text the subject wrote.',
  },
] as const
// Agent runs read tool output through the guarded reader (#7700): on is tighter, as a factor's is.
const GUARDED_READER = {
  key: 'agent.guarded_reader',
  attr: 'guarded_reader',
  label: 'Read tool output through a guarded reader',
  hint: 'Off, the deciding model and its judges read tool output as it is, including text the subject wrote: a command line, an email subject, a file name.',
} as const
// Reader off with this factor on: every dismissal reads unknown (#7709).
const INFLUENCE_ATTR = 'confidence_outside_influence'
const READER_OFF_WARNING =
  'With the guarded reader off and Score: outside influence on, every dismissal reads unknown and is held on any workflow with a bar.'
const ON_TIGHTER_KEYS: string[] = ['act.hold_crown_jewels', GUARDED_READER.key, ...SCORE_FACTORS.map((f) => f.key)]
// Vigil applying model (#6062) and procedure (#7755) cards itself: off is tighter, the other way round.
const AUTO_SWITCHES = [
  {
    key: 'act.auto_model_changes',
    attr: 'auto_model_changes',
    label: 'Automatic model changes',
    hint: 'Vigil applies a model card from Proposed calibrations itself, when the model is the same provider class or nearer, no Act workflow drops, and it changed nothing for that function in the last 21 days. It undoes the change if the follow-up reads worse. Nothing while stopped.',
  },
  {
    key: 'act.auto_procedures',
    attr: 'auto_procedures',
    label: 'Automatic procedures',
    hint: "Vigil applies a procedure card from Proposed calibrations itself, so a workflow Phase's repeated read calls are made before its agent's first model turn. Whatever this says, Vigil ends a procedure when the workflow, a declared tool or the investigation model changes, and demotes it at the fifth hand-back in its last 20 runs. Nothing applied while stopped.",
  },
] as const
const AUTO_KEYS: string[] = AUTO_SWITCHES.map((a) => a.key)
type HeldRow = Ceiling['held'][number]
const CAP_MAX = 1000

/** The ceiling's hourly release cap. A lower saves for anyone who can lower; a raise needs
 * ai_autonomy.write and no stop, and says so before it is tried. */
function ReleaseCap({
  ceil,
  canRaise,
  canLower,
  save,
  notify,
}: {
  ceil: Ceiling
  canRaise: boolean
  canLower: boolean
  save: (patch: { released_per_hour: number }) => Promise<boolean>
  notify: SectionProps['notify']
}) {
  const saved = ceil.released_per_hour
  const [draft, setDraft] = useState(String(saved))
  // Every read of the ceiling, a refused save's refresh included, resets the field.
  useEffect(() => setDraft(String(saved)), [ceil, saved])
  // Why a raise would be refused, said before anyone tries.
  const raiseRefusal = !canRaise
    ? 'Your role can lower this. Raising it needs permission to loosen autonomy.'
    : ceil.stopped
      ? `${STOPPED_LOOSEN}: a higher number is refused; a lower one saves.`
      : null
  const commit = () => {
    const n = Number(draft)
    if (draft.trim() === '' || !Number.isInteger(n) || n < 0 || n > CAP_MAX) {
      setDraft(String(saved))
      notify('err', `Enter a whole number from 0 to ${CAP_MAX}.`)
      return
    }
    if (n === saved) return
    if (n > saved && raiseRefusal) {
      setDraft(String(saved))
      notify('err', raiseRefusal)
      return
    }
    // A refused save whose refresh also failed leaves ceil as it was: put the saved value back.
    void save({ released_per_hour: n }).then((ok) => ok || setDraft(String(saved)))
  }
  return (
    // Wraps so a narrow screen puts the field under the text, not beside it.
    <div className="lim-switch mt-3 flex-wrap">
      <div className="toggle-row-text">
        <label className="toggle-row-label" htmlFor="lim-released-per-hour">
          Actions released per hour
        </label>
        <span className="toggle-row-hint" id="lim-released-per-hour-hint">
          The most proposals from runs no person started that the ceiling carries out in any 60 minutes. Past it, each
          waits for a person and its case says why. 0 releases none.
        </span>
        {!canRaise && canLower && <span className="toggle-row-hint">{raiseRefusal}</span>}
        {canRaise && raiseRefusal && (
          <span className="lim-class-note">
            <Icon name="alert" size={13} className="shrink-0" /> {raiseRefusal}
          </span>
        )}
      </div>
      {canLower ? (
        <span className="flex items-center gap-2 shrink-0">
          <NumberInput
            id="lim-released-per-hour"
            aria-describedby="lim-released-per-hour-hint"
            style={{ width: 96 }}
            min={0}
            max={raiseRefusal ? saved : CAP_MAX}
            step={1}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={commit}
            onKeyDown={(e) => e.key === 'Enter' && commit()}
          />
          <span className="text-xs text-tx-3">per hour</span>
        </span>
      ) : (
        <span className="text-sm text-tx-2">{saved} per hour</span>
      )}
    </div>
  )
}

const barText = (bar: number) => bar.toFixed(2)

/** One workflow's bar: set or raise it tightens; lower or clear it loosens, as the API judges it. */
function WorkflowBar({
  name,
  stored,
  canRaise,
  machine,
  stopped,
  managed,
  save,
}: {
  name: string
  stored: number | null
  canRaise: boolean
  machine: boolean
  stopped: boolean
  // A declared INTENT.md bar and where it is declared; a value under it is refused.
  managed?: { bar: number; where: string }
  save: (bar: number | null) => Promise<boolean>
}) {
  const [draft, setDraft] = useState(stored == null ? '' : barText(stored))
  // Every read of the ceiling, a refused save's refresh included, resets the field.
  useEffect(() => setDraft(stored == null ? '' : barText(stored)), [stored])
  const next = draft.trim() === '' ? null : Number(draft)
  // Why the server would refuse ``to``, said before anyone saves.
  const refusal = (to: number | null): string | null => {
    if (to != null && !(to >= 0 && to <= 1)) return 'A bar is a number from 0 to 1.'
    if (managed && (to == null || to < managed.bar))
      return `Managed by ${managed.where}, declared bar ${barText(managed.bar)}: a lower or cleared bar is refused. Change it in the declared directory.`
    if (stored == null || (to != null && to >= stored)) return null
    if (machine) return 'A service account cannot lower or clear a bar.'
    if (!canRaise) return 'Your role can raise the bar. Lowering or clearing it needs permission to loosen autonomy.'
    if (stopped) return `${STOPPED_LOOSEN}: a lower bar is refused; a higher one saves.`
    return null
  }
  const changed = next !== stored
  const why = changed ? refusal(next) : null
  const commit = (to: number | null) => {
    if (refusal(to)) return
    void save(to).then((ok) => ok || setDraft(stored == null ? '' : barText(stored)))
  }
  const id = `lim-bar-${name.replace(/\W+/g, '-')}`
  return (
    <span className="lim-wf-bar">
      <span className="lim-wf-bar-row">
        <label htmlFor={id}>Bar</label>
        <NumberInput
          id={id}
          aria-label={`Bar of ${name}`}
          style={{ width: 76 }}
          min={0}
          max={1}
          step={0.05}
          placeholder="none"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && changed && commit(next)}
        />
        <button type="button" className="btn ghost" disabled={!changed || !!why} onClick={() => commit(next)}>
          Save
        </button>
        {stored != null && (
          <button type="button" className="btn ghost" disabled={!!refusal(null)} title={refusal(null) ?? undefined} onClick={() => commit(null)}>
            Clear
          </button>
        )}
      </span>
      {why && (
        <span className="lim-class-note">
          <Icon name="alert" size={13} className="shrink-0" /> {why}
        </span>
      )}
    </span>
  )
}

type CapLevel = 'low' | 'medium' | 'high' | 'critical'
const CAP_LEVELS: CapLevel[] = ['low', 'medium', 'high', 'critical']
const NO_CAP = 'none'
// A cap is lifted when it is raised or cleared: that loosens, as the API judges it.
const capLoosens = (from: CapLevel | null, to: CapLevel | null) =>
  from != null && (to == null || CAP_LEVELS.indexOf(to) > CAP_LEVELS.indexOf(from))

/** One workflow's priority cap (#5770): set or lower it tightens; raise or clear it loosens. */
function WorkflowCap({
  name,
  stored,
  canRaise,
  machine,
  stopped,
  managed,
  save,
}: {
  name: string
  stored: CapLevel | null
  canRaise: boolean
  machine: boolean
  stopped: boolean
  // A declared INTENT.md cap and where it is declared; a higher or cleared one is refused.
  managed?: { cap: CapLevel; where: string }
  save: (cap: CapLevel | null) => Promise<boolean>
}) {
  const [draft, setDraft] = useState<CapLevel | null>(stored)
  // Every read of the ceiling, a refused save's refresh included, resets the field.
  useEffect(() => setDraft(stored), [stored])
  // Why the server would refuse ``to``, said before anyone saves.
  const refusal = (to: CapLevel | null): string | null => {
    if (managed && capLoosens(managed.cap, to))
      return `Managed by ${managed.where}, declared cap ${managed.cap}: a higher or cleared cap is refused. Change it in the declared directory.`
    if (!capLoosens(stored, to)) return null
    if (machine) return 'A service account cannot raise or clear a cap.'
    if (!canRaise) return 'Your role can set or lower the cap. Raising or clearing it needs permission to loosen autonomy.'
    if (stopped) return `${STOPPED_LOOSEN}: a higher or cleared cap is refused; a lower one saves.`
    return null
  }
  const changed = draft !== stored
  const why = changed ? refusal(draft) : null
  const commit = () => {
    if (refusal(draft)) return
    void save(draft).then((ok) => ok || setDraft(stored))
  }
  return (
    <span className="lim-wf-bar">
      <span className="lim-wf-bar-row">
        <span>Cap</span>
        <Select
          label={`Priority cap of ${name}`}
          value={draft ?? NO_CAP}
          options={[{ value: NO_CAP, label: 'No cap' }, ...CAP_LEVELS.map((c) => ({ value: c, label: c }))]}
          onSelect={(v) => setDraft(v === NO_CAP ? null : (v as CapLevel))}
        />
        <button type="button" className="btn ghost" disabled={!changed || !!why} onClick={commit}>
          Save
        </button>
      </span>
      {why && (
        <span className="lim-class-note">
          <Icon name="alert" size={13} className="shrink-0" /> {why}
        </span>
      )}
    </span>
  )
}

const HELD_AFTER: [keyof AfterHold, string][] = [
  ['not_real', 'closed by a person as not real'],
  ['real', 'closed by a person as real'],
  ['no_determination', 'closed by a person without a determination'],
  ['by_agent', 'closed by an agent'],
  ['by_other', 'closed by chat, a token or an outside client'],
  ['open', 'still open'],
]

/** "Held by the bar 2: 1 closed by a person as not real, 1 still open"; null when none were held. */
function heldLine(label: string, n: number, after: AfterHold): string | null {
  if (!n) return null
  const parts = HELD_AFTER.filter(([k]) => after[k]).map(([k, said]) => `${after[k]} ${said}`)
  return `${label} ${n}: ${parts.join(', ')}`
}

const STEP_LABELS: Record<string, string> = { dismissal: 'Dismissals', blocked_attempt: 'Blocked attempts' }

/** The workflow's 30 days per step (dismissals first, then blocked attempts, then any other): scores by band, then what each hold left for people. */
function stepLines(
  steps: Record<string, StepScoreTally> | undefined,
  agreement: AgreementTally | undefined,
  targetHolds?: TargetHoldTally,
): string[] {
  const split = agreement?.by_step_score ?? {}
  // A step judged in the window may have no run started in it, and the reverse.
  const all = [...new Set([...Object.keys(steps ?? {}), ...Object.keys(split)])]
  const order = Object.keys(STEP_LABELS)
  const rank = (step: string) => (order.includes(step) ? order.indexOf(step) : order.length)
  const lines = all
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
    .flatMap((step) => {
      const tally = steps?.[step]
      const label = STEP_LABELS[step] ?? wordDisplay(step)
      const b = tally?.bands
      return [
        b
          ? `${label} in 30 days · ${b.high ?? 0} high · ${b.medium ?? 0} medium · ${b.low ?? 0} low · ${b.unknown ?? 0} unknown · ${b.none ?? 0} no factors in force · ${b.unscored ?? 0} unscored`
          : null,
        tally && (tally.passed_bar || tally.held_by_bar) ? `Passed the bar ${tally.passed_bar}` : null,
        tally ? heldLine('Held by the bar', tally.held_by_bar, tally.after_hold.bar) : null,
        tally ? heldLine('Held by the cap', tally.held_by_cap, tally.after_hold.cap) : null,
        tally ? heldLine('Held by autonomy', tally.held_by_autonomy, tally.after_hold.autonomy) : null,
        split[step] ? bandAgreementLine(label, split[step]) : null,
      ]
    })
  const noStep = (agreement?.no_step?.agreed ?? 0) + (agreement?.no_step?.disagreed ?? 0)
  if (noStep) lines.push(`${noStep} judged on a run that named no step, in no band`)
  // Not named and unknown, of those checked; the hold itself is not on yet (#7711).
  if (targetHolds?.of)
    lines.push(`Hold on targets the evidence does not name, if on: would have held ${targetHolds.held} of ${targetHolds.of} containments`)
  return lines.filter((line): line is string => line != null)
}

const APART_LABELS: Partial<Record<StepBand, string>> = { unknown: 'unknown', none: 'no factors in force', unscored: 'unscored' }

/** One step's agreement per stored band, in the Proof Report's words; the server's range from 20 judged. */
function bandAgreementLine(label: string, bands: Partial<Record<StepBand, BandAgreement>>): string {
  const shown = (['high', 'medium', 'low'] as const).map((band) => {
    const c = bands[band]
    const n = c ? c.agreed + c.disagreed : 0
    if (!c || n === 0) return `${band} none judged`
    if (n < 20 || c.rate == null || c.wilson_low == null || c.wilson_high == null)
      return `${band} ${c.agreed} agreed of ${n} judged, not enough judged at this band`
    return `${band} ${c.agreed} of ${n}, ${pct(c.rate)} (${Math.round(c.wilson_low * 100)}–${pct(c.wilson_high)})`
  })
  const apart = (Object.keys(APART_LABELS) as StepBand[]).flatMap((band) => {
    const c = bands[band]
    const n = c ? c.agreed + c.disagreed : 0
    return n ? [`${n} ${APART_LABELS[band]}`] : []
  })
  return `${label} agreement by step score · ${shown.join(' · ')}${apart.length ? ` · counted apart: ${apart.join(', ')}` : ''}`
}

/** The ceiling stores a naive UTC stamp; without an offset a browser reads it as local. */
function utcStamp(iso: string | null | undefined): string | null {
  if (!iso) return null
  return utcDayClock(/(Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`)
}

function stoppedBanner(ceil: Ceiling): string {
  const who = ceil.stopped_by_label || ceil.stopped_by
  const when = utcStamp(ceil.stopped_at)
  const by = who ? ` by ${who}${when ? ` ${when}` : ''}` : ''
  return (
    `Stopped${by}. Unattended writes, proposals, outside actions and Vigil’s own detection rules ` +
    'are off until someone resumes; runs no person started can’t reach restricted cases, and other reads continue.'
  )
}

type WorkflowChoice = 'fleet' | 'act' | 'assist'
/** A workflow INTENT.md manages: its declared entry and where it is declared. */
type ManagedFlow = { declared: { tier: 'act' | 'assist'; floor?: number; bar?: number; max_priority?: CapLevel }; file: string; line: number; revision: string }
const WORKFLOW_CHOICES: { to: WorkflowChoice; label: string }[] = [
  { to: 'fleet', label: 'Follows fleet' },
  { to: 'act', label: 'Act' },
  { to: 'assist', label: 'Assist' },
]
const pct = (rate: number) => `${Math.round(rate * 100)}%`

/** The row's last change: who raised it and on what agreement, or Vigil taking it back. */
function lastChange(entry: WorkflowTier | undefined): string {
  const line = lastChangeLine(entry)
  // Vigil's lowering, when no lead could be told of it
  return line && entry?.notice === 'not_sent' ? `${line} · notice not sent` : line
}

function lastChangeLine(entry: WorkflowTier | undefined): string {
  if (!entry) return ''
  // the ceiling stores naive UTC stamps; without an offset a browser reads them as local time
  const at = utcDayClock(/(Z|[+-]\d\d:?\d\d)$/.test(entry.at) ? entry.at : `${entry.at}Z`) ?? ''
  const rate = entry.evidence?.agreement_rate
  if (entry.by === 'system' && entry.from_model) {
    // A model-change drop: the stored reason ends with why, in brackets; it names no floor shortfall.
    const why = dropWhy(entry.reason)
    return `Lowered by Vigil ${at} on a model change: ${entry.from_model} → ${entry.model ?? 'unknown model'}${why ? ` · ${why}` : ''}`
  }
  // The INTENT.md applier also writes as system: Act at a raised floor, or Assist with no record.
  if (entry.by === 'system' && entry.tier === 'act') return `Floor set to ${entry.floor}% by INTENT.md ${at}`
  if (entry.by === 'system' && !entry.evidence) return `Set to Assist by INTENT.md ${at}`
  if (entry.by === 'system') {
    // rounded down: the server drops below the exact floor, so 79.5% must not read as 80%
    const agree = rate == null ? 'Not measured' : `${Math.floor(rate * 100)}%`
    // The stored evidence names the drop's false-close sample; a null rate was not measured.
    const close = falseCloseText(entry.evidence) ?? 'false close not measured'
    return `Lowered by Vigil ${at}: ${agree} under the ${entry.floor}% floor · ${close}`
  }
  const who = entry.by_label || entry.by
  if (entry.tier === 'assist') return `Set to Assist by ${who} ${at}`
  const over = entry.evidence ? entry.evidence.agreed + entry.evidence.disagreed : 0
  return `Raised by ${who} ${at} at ${rate == null ? 'Not measured' : `${pct(rate)} over ${over}`}`
}
const TOOLS_SHOWN = 8

/** The newest replay's line for one workflow, marked as a replay with its model and start date. */
function replayLine(replay: InvestigationReplayResponse | null, id: string): string | null {
  const part = replay?.status === 'succeeded' ? replay.by_workflow?.[id] : undefined
  if (!replay || !part) return null
  const agree = agreementText({ agreed: part.agreed, disagreed: part.disagreed, agreement_rate: part.agreement_rate ?? null })
  // falseCloseText reads answered / wilson_*; the replay names them replayed / false_close_wilson_*
  const close = falseCloseText({
    false_close_rate: part.false_close_rate ?? null,
    answered: part.replayed,
    wilson_low: part.false_close_wilson_low ?? null,
    wilson_high: part.false_close_wilson_high ?? null,
  })?.replace(/^30 days · /, '')
  const when = utcStamp(replay.started_at)
  const figures = [agree?.text ?? 'agreement not measured', close ?? 'false close not measured'].join(' · ')
  return `Replay of ${replay.model_id}${when ? `, ${when}` : ''} · ${figures}`
}

// Said before either turn-down is confirmed, in words, whatever the person holds.
const TURN_BACK_ON = 'Turning it back on takes someone with access to change AI autonomy. Alerts waiting over 4 hours expire when automatic investigation is turned back on.'
const RESUME_LEAVES_OFF = 'Resuming does not turn automatic investigation back on.'
const STOP_LINES = [
  'No tool acts on its own; reads continue.',
  'Unattended writes, proposals and outside actions are off until you resume.',
  'Automatic investigation turns off; investigations in progress stop, and their cases wait in Needs you; Resume offers to start them again.',
]

const pendingCopy = (pending: PendingSave): { title: string; body: string } => {
  switch (pending.kind) {
    case 'config':
      return {
        title: 'Raise investigation limits?',
        body: 'This increases a cost, runtime, or concurrency cap. Confirm to save.',
      }
    case 'act':
      return {
        title: 'Let tools act on their own?',
        body: 'Tools that change something, such as revoking a session, will stop waiting for a person.',
      }
    case 'irreversible':
      return {
        title: 'Let tools that cannot be undone act on their own?',
        body: 'Tools such as isolating a host will stop waiting for a person. Tools that change something will act on their own too.',
      }
    case 'stop':
      return {
        title: 'Stop autonomy?',
        body: `No tool acts on its own, and unattended writes, proposals, outside actions and Vigil’s own detection rules are off until you resume; runs no person started can’t reach restricted cases, and other reads continue. Automatic investigation turns off and investigations in progress are stopped: their cases wait in Needs you, and Resume offers to start them again. ${TURN_BACK_ON} ${RESUME_LEAVES_OFF}`,
      }
    case 'disable':
      return {
        title: 'Turn off automatic investigation?',
        body: `New alerts wait in the Triage queue and no agent starts on them. Runs already going finish their current step. ${TURN_BACK_ON}`,
      }
    case 'workflow': {
      const shown = agreementText(pending.workflow.agreement)
      const close = falseCloseText(pending.workflow.agreement) ?? 'false close not measured'
      return {
        title: `Let ${pending.workflow.name} act on its own?`,
        body: `Its tools that change something, such as revoking a session, will stop waiting for a person. Last 30 days: ${
          shown ? shown.text : 'not measured, no closure has been scored yet'
        }; ${close}. Below the floor, Vigil puts it back on Assist.`,
      }
    }
    case 'facts':
      return pending.facts
        ? {
            title: `Read facts from ${pending.name} as ${String(pending.facts.label)}?`,
            body: `It answers ${pending.capability}, and entity facts calls it this way from its next read, storing only the fields named.`,
          }
        : {
            title: `Read no facts from ${pending.name}?`,
            body: `It keeps answering ${pending.capability}; entity facts stops asking it from its next read.`,
          }
    case 'carrier':
      return {
        title: `Make ${pending.name} carry ${pending.act}?`,
        body: `Once a person or the ceiling approves ${pending.act}, Vigil carries it out through ${pending.name} and the tools its carrier names.`,
      }
    case 'bind':
      return pending.capability == null && pending.shippedAct
        ? {
            title: `Put ${pending.name} back on its shipped carrier?`,
            body: `Approved ${pending.shippedAct} is carried through it again as shipped.`,
          }
        : pending.capability == null
        ? {
            title: `Put ${pending.name} back on its shipped binding?`,
            body: 'Runs that need what it is shipped to answer hold it again from their next run.',
          }
        : pending.capability === EMULATION
          ? {
              title: `Bind ${pending.name} as an emulator?`,
              body: 'Vigil will refuse its calls on any host not listed under Emulators, send it the list, and keep it out of chat. The red team loop holds it from its next run.',
            }
          : pending.capability === WEAKNESS_TEST
            ? {
                title: `Bind ${pending.name} as a weakness test?`,
                body: 'Vigil will refuse its calls on any target not listed under Emulators › Test targets, and send it the list when it takes one.',
              }
            : {
              title: `Bind ${pending.name} to ${pending.capability}?`,
              body: `The next hunt, investigation or root-cause trace that needs ${pending.capability} holds it and may call it.`,
            }
    case 'tool':
      return pending.to === 'read'
        ? {
            title: `Confirm ${pending.name} as a read?`,
            body: 'Runs no person started call it without asking. Confirm only if it never changes anything.',
          }
        : {
            title: `Class ${pending.name} as ${CLASS_PHRASE[pending.to]}?`,
            body: 'Runs no person started may then call it whenever tools of that kind may act on their own.',
          }
    default: {
      const _exhaustive: never = pending
      return _exhaustive
    }
  }
}

const money = (v: number) => `$${v}`

// One-phrase summaries from the board; Balanced has none (its claim is not checkable).
const PROFILE_SUMMARY: Partial<Record<string, string>> = {
  conservative: 'Least spend',
  aggressive: 'Widest coverage',
}

interface LimitRow {
  // storm_threshold, case_review_threshold and unclaimed_alarm_minutes are fleet rows but no profile sets them
  field:
    | (keyof OrchestratorConfig & keyof InvestigationProfileValues)
    | 'storm_threshold'
    | 'case_review_threshold'
    | 'unclaimed_alarm_minutes'
  title: string
  hint: string
  label: string
  prefix?: string
  unit: string
}

// The board's rows; bounds, step and defaults come from the server
const SCRUB_ROWS: LimitRow[] = [
  { field: 'max_cost_per_investigation', title: 'Budget per case', hint: "Checked before each model call, so a case can end above it by the cost of the call it was making (retries included). Calls that couldn't be priced (up to 3), calls whose usage was estimated, and requests billed but not recorded aren't fully counted. The allowance starts again when a run resumes. A case that reaches it ends; it doesn't ask.", label: 'Budget', prefix: '$', unit: 'per case' },
  { field: 'max_iterations_per_agent', title: 'Steps per case', hint: 'Steps before the case stops and asks', label: 'Steps', unit: 'per case' },
]
const FLEET_ROWS: LimitRow[] = [
  { field: 'max_concurrent_agents', title: 'Cases running at once, whole fleet', hint: 'More at once is faster but costs more per hour', label: 'Fleet', unit: 'at once' },
  { field: 'max_total_hourly_cost', title: 'Spend per hour, whole fleet', hint: 'Intake pauses when the last hour reaches this', label: 'Hourly cap', prefix: '$', unit: 'per hour' },
  { field: 'storm_threshold', title: 'Alerts per detection each hour before a storm case', hint: 'Past this, the rest of that hour’s alerts from one detection share one case. 0 turns storms off', label: 'Storm', unit: 'per hour' },
  { field: 'case_review_threshold', title: 'Alerts since the last run before a Case is looked at again', hint: 'An open Case gets another run once this many alerts have joined since its last run and it has at least doubled since then. 0 turns it off', label: 'Look again', unit: 'alerts' },
  { field: 'unclaimed_alarm_minutes', title: 'Minutes to take a handover, a confirmed attack or a challenge', hint: 'Unacknowledged this long, a handover tells whoever assigned it, or the team when that wasn’t a current person. A confirmed attack nobody has taken this long is followed up once with its owner, its team and the SOC lead, and paged. It also sets how long an agent’s challenge to a person’s conclusion may wait for an answer: then its author, the team and the SOC lead are told again, and it is paged. Applies to timers already running. 0 turns all of these follow-ups off', label: 'Alarm', unit: 'minutes' },
]

// What the orchestrator status says holds runs back, in the Fleet row's words
const HELD_BY_TEXT: Record<NonNullable<OrchestratorStatus['held_by']>, string> = {
  model_calls: 'model calls waiting their turn',
  workers: 'busy workers',
  slots: 'this limit',
  budget: 'the hourly spend cap',
}

/** The workers' capacity, only when every running worker gave it: a part-known sum warns of nothing. */
const knownCapacity = (s: OrchestratorStatus | null) => {
  const c = s?.worker_capacity
  return c && c.runs != null && c.llm != null && c.unknown === 0 && (c.workers ?? 0) > 0 ? { runs: c.runs, llm: c.llm } : null
}

/** Said before a Fleet value past what the workers take is saved; the save still goes through. */
const capacityWarning = (s: OrchestratorStatus | null, limit: number): string | null => {
  const c = knownCapacity(s)
  return c && (limit > c.runs || limit > c.llm)
    ? `Your workers take ${c.runs} ${c.runs === 1 ? 'run' : 'runs'} and allow ${c.llm} model ${c.llm === 1 ? 'call' : 'calls'} at once; more than that wait.`
    : null
}

/** Runs now, the limit, the wait and what holds runs back; null until the status is read. */
const fleetNow = (s: OrchestratorStatus | null, limit: number): string | null => {
  if (!s) return null
  const parts: string[] = []
  if (s.runs_held != null) parts.push(`${s.runs_held} ${s.runs_held === 1 ? 'run' : 'runs'} held, hunts included`)
  parts.push(`limit ${limit}`)
  if (s.worker_queue_waiting != null) parts.push(`${s.worker_queue_waiting} waiting for a worker`)
  if (s.held_by !== undefined) parts.push(s.held_by ? `held back by ${HELD_BY_TEXT[s.held_by]}` : 'nothing holding runs back')
  return `Now: ${parts.join(' · ')}`
}

const dollars = (v: number) => `$${v.toFixed(2)}`

/** The last hour's spend, and what runs with no case spent beside it. */
const hourNow = (s: OrchestratorStatus | null): string | null => {
  const c = s?.cost
  if (c?.hourly_cost_usd == null || c.hourly_limit_usd == null) return null
  const other = c.hourly_other_cost_usd ? `; ${dollars(c.hourly_other_cost_usd)} more on runs with no case, not counted` : ''
  return `Last hour: ${dollars(c.hourly_cost_usd)} of ${dollars(c.hourly_limit_usd)}${other}`
}

// Beside the alarm row while an untaken attack would page nobody (#7020)
const PAGING_OFF = 'PagerDuty paging is off, so nothing is paged: connect PagerDuty in Integrations and set DAEMON_PAGERDUTY_ENABLED, which also turns on containment pages'

/** Stop, for a role that may stop autonomy but not read it: nothing here shows its limits or state. */
function StopOnly({ notify }: SectionProps) {
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const stop = async () => {
    setBusy(true)
    try {
      await orchestratorApi.kill()
      notify('ok', 'Stopped. Automatic investigation is off.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to stop.'))
    } finally {
      setBusy(false)
      setAsking(false)
    }
  }
  return (
    <>
      <SettingsCard
        wide
        title="Stop autonomy"
        desc="Your role can stop Vigil acting on its own. It can’t see the limits or the current state, so there is nothing else to change here."
        actions={
          <button className="btn danger" onClick={() => setAsking(true)}>
            <Icon name="stop" /> Stop
          </button>
        }
      >
        <span className="text-sm text-tx-2">{TURN_BACK_ON}</span>
      </SettingsCard>
      <ConfirmDialog
        open={asking}
        title="Stop autonomy?"
        body={pendingCopy({ kind: 'stop' }).body}
        confirmLabel="Stop"
        danger
        busy={busy}
        onConfirm={stop}
        onClose={() => !busy && setAsking(false)}
      />
    </>
  )
}

export default function AutoInvestigateSection(props: SectionProps) {
  const { can } = useAuth()
  // Stop alone doesn't read the limits: such a role sees only the Stop control
  return can('get /api/config/orchestrator') ? <AutoInvestigateFull {...props} /> : <StopOnly {...props} />
}

function AutoInvestigateFull({ notify, openChat }: SectionProps) {
  const { config, setConfig, defaults, bounds, profiles, pagingOn, phase, reload, save } = useOrchestrator()
  const status = useOrchestratorStatus()
  const ceiling = useCeiling()
  const investigate = useInvestigateWorkflows()
  // The investigation model's newest succeeded replay, shown per workflow apart from live
  // agreement, as the model-change judgement reads it; none or unreadable shows nothing.
  const [replay, setReplay] = useState<InvestigationReplayResponse | null>(null)
  useEffect(() => {
    aiConfigApi
      .getConfig()
      .then((r) => {
        const model = (r.data.assignments.investigation ?? r.data.assignments.chat_default)?.model_id
        if (!model) return null
        return aiConfigApi.listComparisonResults({ model_id: model, status: 'succeeded', limit: 1 })
      })
      .then((r) => setReplay(r?.data.results[0] ?? null), () => setReplay(null))
  }, [])
  const [floor, setFloor] = useState('')
  const outsideTools = useOutsideTools()
  const emulation = useEmulation()
  const { reload: reloadEmulation } = emulation
  const [allTools, setAllTools] = useState(false)
  const { can, user } = useAuth()
  const machine = Boolean(user?.service_account)
  // write raises, resumes and switches four-eyes; stop stops and lowers
  const canRaise = can('post /api/config/orchestrator')
  const canStop = can('post /api/orchestrator/kill')
  const canLower = canRaise || canStop
  // the gentler turn-down also reads the orchestrator, so a stop-only role gets Stop but not this
  const canDisable = can('post /api/orchestrator/disable')
  const canDecide = can('post /api/autonomy/held/release')
  // the site routes declare no gate; the platform read is what the AI config read needs
  const canReadSite = can('get /api/ai/config')
  const [rejectFor, setRejectFor] = useState<HeldRow | null>(null)
  // Resume opens its dialog: it offers to start the runs the Stop interrupted again (#7021)
  const [resuming, setResuming] = useState(false)
  const [rejectReason, setRejectReason] = useState('')
  const [heldBusy, setHeldBusy] = useState<string | null>(null)
  // What the last release sent and what it did not, with why (#6977)
  const [released, setReleased] = useState<Array<{ action_id: string; title?: string; target?: string; sent: boolean; reason?: string }>>([])
  const lastSaved = useRef<OrchestratorConfig | null>(null)
  const configRef = useRef<OrchestratorConfig | null>(null)
  const idleTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const [advanced, setAdvanced] = useState(false)
  const [intentRevision, setIntentRevision] = useState(0)
  const [pending, setPending] = useState<PendingSave | null>(null)
  // The one carrier or fact read being edited: its text, kept through a refusal, and the refusal
  const [carrierEdit, setCarrierEdit] = useState<{
    kind: 'carrier' | 'facts'
    name: string
    text: string
    error: string | null
  } | null>(null)
  const editing = useRef(carrierEdit)
  editing.current = carrierEdit
  // a save's answer lands only on the editor that sent it, not the row's other one opened meanwhile
  const mine = (e: typeof carrierEdit, name: string, kind: 'carrier' | 'facts') => e?.name === name && e.kind === kind
  // Live rules only Vigil runs: Stop halts their detection, so the Stop prompt names them
  const [overlayOnly, setOverlayOnly] = useState<OverlayOnlyRule[]>([])
  const [deploying, setDeploying] = useState<number[] | 'all' | null>(null)
  const stopping = pending?.kind === 'stop'
  // The declared directory's switches it manages (the crown-jewel hold, the score factors, automatic model changes), by key: the API refuses a loosening past the declared value.
  const [onManaged, setOnManaged] = useState<Record<string, ManagedSwitch>>({})
  // Workflows the declared directory manages, by id: the API refuses a raise past the declared entry.
  const [flowManaged, setFlowManaged] = useState<Record<string, ManagedFlow>>({})
  useEffect(() => {
    let cancelled = false
    configApi
      .getIntent()
      .then((r) => {
        const switches: Record<string, ManagedSwitch> = {}
        for (const x of r.data.rows ?? []) if (x.managed && (ON_TIGHTER_KEYS.includes(x.key) || AUTO_KEYS.includes(x.key))) switches[x.key] = x
        const flows: Record<string, ManagedFlow> = {}
        for (const x of r.data.rows ?? []) {
          if (x.managed && x.key.startsWith('workflows.'))
            flows[x.key.slice('workflows.'.length)] = {
              declared: x.declared as ManagedFlow['declared'],
              file: x.file ?? 'INTENT.md',
              line: x.line ?? 1,
              revision: x.revision ?? 'unknown',
            }
        }
        if (cancelled) return
        setOnManaged(switches)
        setFlowManaged(flows)
      })
      .catch(() => {
        if (cancelled) return
        setOnManaged({}) // unread: the API still refuses
        setFlowManaged({})
      })
    return () => {
      cancelled = true
    }
  }, [intentRevision])
  // A scheduled run's blocked reason follows the ceiling and the tools' classes; skip the first reads.
  const emulationSeen = useRef(false)
  useEffect(() => {
    if (!ceiling.ceiling || !outsideTools.tools) return
    if (emulationSeen.current) void reloadEmulation()
    emulationSeen.current = true
  }, [ceiling.ceiling, outsideTools.tools, reloadEmulation])
  // Opens Advanced, then scrolls once the site card has rendered.
  const [toSite, setToSite] = useState(0)
  const showSite = () => {
    setAdvanced(true)
    setToSite((n) => n + 1)
  }
  useEffect(() => {
    const el = toSite ? document.getElementById('declared-site') : null
    if (!el?.parentElement) return
    const go = () => el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    go()
    // The cards above it load after it opens; follow it while they settle.
    const ro = new ResizeObserver(go)
    ro.observe(el.parentElement)
    const stop = setTimeout(() => ro.disconnect(), 1500)
    return () => {
      clearTimeout(stop)
      ro.disconnect()
    }
  }, [toSite])
  const readOverlayOnly = () =>
    detectionRulesApi
      .getOverlayOnly()
      .then((r) => setOverlayOnly(r.data.rules))
      .catch(() => {}) // unread: the prompt says nothing extra
  useEffect(() => {
    setOverlayOnly([])
    if (stopping) void readOverlayOnly()
  }, [stopping])
  // Opens the deploy pull request now, as the rollout sweep would: the rule joins the SIEM once it merges.
  const deployOverlay = (ids?: number[]) => {
    setDeploying(ids ?? 'all')
    detectionRulesApi
      .deployOverlayOnly(ids)
      .then((r) => {
        const { opened, failed, skipped } = r.data
        if (opened.length) notify('ok', `${opened.length === 1 ? 'A deploy pull request is' : `${opened.length} deploy pull requests are`} open; each rule joins your SIEM when its PR merges.`)
        if (failed.length) notify('err', `${failed.length === 1 ? 'A deploy pull request' : `${failed.length} deploy pull requests`} could not be opened: ${failed[0].reason}`)
        if (!opened.length && !failed.length && skipped.length) notify('info', `Nothing opened: ${skipped[0].reason}.`)
        return readOverlayOnly()
      })
      .catch((e) => notify('err', errorText(e, 'The deploy pull request was not opened.')))
      .finally(() => setDeploying(null))
  }

  configRef.current = config
  useEffect(() => {
    if (phase === 'ready') lastSaved.current = config
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase])
  // leaving the page inside the debounce still saves the pending duration
  const commitRef = useRef<((cfg: OrchestratorConfig) => void) | undefined>(undefined)
  useEffect(
    () => () => {
      if (idleTimer.current) {
        clearTimeout(idleTimer.current)
        commitRef.current?.(configRef.current!)
      }
    },
    [],
  )

  if (phase === 'loading' || ceiling.phase === 'loading') {
    return <div className="text-sm text-tx-3 py-16 text-center">Loading limits and autonomy…</div>
  }
  if (phase === 'error' || !config) {
    return (
      <div className="py-16 text-center flex flex-col items-center gap-2.5">
        <span className="text-sm text-tx-3">Couldn’t load the limits. Nothing has been changed.</span>
        <button className="btn ghost" onClick={reload}>Retry</button>
      </div>
    )
  }

  const bound = (field: keyof OrchestratorConfig): OrchestratorBound | undefined => bounds[field]
  const isOutside = (field: keyof OrchestratorConfig) => {
    const b = bound(field)
    const v = config[field] as number
    return b !== undefined && (v < b.min || v > b.max)
  }
  // A config saved before the bounds existed (0 used to mean "unlimited") loads as it is,
  // and is corrected into range the next time anything is saved.
  const outside = (Object.keys(bounds) as (keyof OrchestratorConfig)[]).filter(isOutside)
  const intoRange = (cfg: OrchestratorConfig): OrchestratorConfig => {
    const next = { ...cfg }
    for (const field of outside) {
      const b = bound(field)!
      Object.assign(next, { [field]: Math.min(Math.max(cfg[field] as number, b.min), b.max) })
    }
    return next
  }

  const persist = async (next: OrchestratorConfig) => {
    try {
      await save(next)
      lastSaved.current = next
      notify('ok', 'Limits saved.')
      setIntentRevision((n) => n + 1)
    } catch (err) {
      setConfig(lastSaved.current)
      notify('err', errorText(err, 'Failed to save limits.'))
    }
  }

  const commitConfig = (raw: OrchestratorConfig) => {
    clearTimeout(idleTimer.current) // this save already carries any pending duration
    idleTimer.current = undefined
    const next = intoRange(raw)
    setConfig(next)
    if (lastSaved.current && raisesLimit(lastSaved.current, next)) {
      setPending({ kind: 'config', next })
      return
    }
    persist(next)
  }

  commitRef.current = commitConfig

  const applyAndSave = (patch: Partial<OrchestratorConfig>) => commitConfig({ ...config, ...patch })

  // The picker reports every digit typed; wait for a pause before saving, so a loosening
  // does not open the confirm half-way through "12".
  const setDuration = (field: 'stale_threshold' | 'max_runtime_per_investigation', hours: number) => {
    const next = { ...configRef.current!, [field]: Math.round(hours * 3600) }
    configRef.current = next
    setConfig(next)
    clearTimeout(idleTimer.current)
    idleTimer.current = setTimeout(() => commitConfig(configRef.current!), 600)
  }

  const persistIfChanged = () => {
    if (JSON.stringify(config) !== JSON.stringify(lastSaved.current)) commitConfig(config)
  }

  // Why switching an on-is-tighter key off would be refused, said before anyone tries.
  const offRefusal = (key: string, on: boolean, stopped: boolean): string | null => {
    if (!on) return null
    const m = onManaged[key]
    if (m?.declared === true)
      return `Managed by ${m.file ?? 'INTENT.md'}:${m.line ?? 1}, declared on. Change it in the declared directory.`
    return stopped ? STOPPED_LOOSEN : null
  }

  // Why switching automatic model changes on would be refused, said before anyone tries.
  const onRefusal = (key: string, on: boolean, stopped: boolean): string | null => {
    if (on) return null
    const m = onManaged[key]
    if (m?.declared === false)
      return `Managed by ${m.file ?? 'INTENT.md'}:${m.line ?? 1}, declared off. Change it in the declared directory.`
    return stopped ? STOPPED_LOOSEN : null
  }

  const saveCeiling = async (patch: Parameters<typeof ceiling.save>[0]) => {
    try {
      await ceiling.save(patch)
      notify('ok', 'Limits saved.')
      setIntentRevision((n) => n + 1) // a narrowing shows as drift
      return true
    } catch (err) {
      notify('err', errorText(err, 'Failed to save limits.'))
      return false
    }
  }

  const stopAll = async () => {
    try {
      await ceiling.stop()
      notify('ok', 'Stopped. Automatic investigation is off.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to stop.'))
    }
    reload() // kill turned automatic investigation off
  }

  const turnOff = async () => {
    try {
      await orchestratorApi.disable()
      notify('ok', 'Automatic investigation is off.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to turn off automatic investigation.'))
    }
    reload()
  }


  // Always sends the hash of the definition shown; a 409 reloads the list with the current one, never retries.
  const classifyTool = async (name: string, to: EffectClass, hash?: string | null) => {
    try {
      await outsideTools.classify(name, to, hash)
      notify('ok', `${name} is now ${CLASS_PHRASE[to]}.`)
    } catch (err) {
      const changed = (err as { response?: { data?: { detail?: { definition?: unknown } } } })?.response?.data?.detail
      if (changed && typeof changed === 'object' && 'definition' in changed)
        notify('err', `${name}’s definition changed since it was shown. Review it below and classify it again.`)
      else notify('err', errorText(err, 'Failed to save the tool’s class.'))
      ceiling.refresh() // a 409 means someone stopped meanwhile
    }
  }

  // A raise to Act on a managed workflow also lifts its bar to the declared one, or the server refuses it as a loosening.
  const declaredBarLift = (w: InvestigateWorkflow): number | null => {
    const want = flowManaged[w.id]?.declared.bar
    const have = workflowTier(ceil, w.id)?.bar
    return want != null && (have == null || have < want) ? want : null
  }

  // Likewise its cap is brought down to the declared one.
  const declaredCapLift = (w: InvestigateWorkflow): CapLevel | null => {
    const want = flowManaged[w.id]?.declared.max_priority
    const have = workflowTier(ceil, w.id)?.max_priority ?? null
    return want != null && capLoosens(want, have) ? want : null
  }

  const setWorkflow = async (w: InvestigateWorkflow, to: WorkflowChoice, floorPct?: number) => {
    const lift = to === 'act' ? declaredBarLift(w) : null
    const capLift = to === 'act' ? declaredCapLift(w) : null
    try {
      await ceiling.setWorkflow(w.id, {
        tier: to === 'fleet' ? null : to,
        floor: floorPct ?? null,
        ...(lift != null ? { bar: lift } : {}),
        ...(capLift != null ? { max_priority: capLift } : {}),
      })
      notify('ok', `${w.name} ${to === 'fleet' ? 'follows the fleet' : to === 'act' ? 'acts on its own' : 'asks first'}.`)
      setIntentRevision((n) => n + 1) // a managed workflow's narrowing shows as drift
    } catch (err) {
      notify('err', errorText(err, 'Failed to save the workflow’s autonomy.'))
    }
  }

  const setBar = async (w: InvestigateWorkflow, bar: number | null): Promise<boolean> => {
    try {
      await ceiling.setWorkflow(w.id, { bar })
      notify('ok', bar == null ? `${w.name} has no bar.` : `${w.name}’s bar is ${barText(bar)}.`)
      return true
    } catch (err) {
      notify('err', errorText(err, 'Failed to save the bar.'))
      return false
    }
  }

  const setCap = async (w: InvestigateWorkflow, cap: CapLevel | null): Promise<boolean> => {
    try {
      await ceiling.setWorkflow(w.id, { max_priority: cap })
      notify('ok', cap == null ? `${w.name} has no cap.` : `${w.name}’s cap is ${cap}.`)
      return true
    } catch (err) {
      notify('err', errorText(err, 'Failed to save the cap.'))
      return false
    }
  }

  const floorValue = Number(floor)
  // A managed Act workflow may not be raised below its declared floor.
  const floorMin = (pending?.kind === 'workflow' && flowManaged[pending.workflow.id]?.declared.floor) || 1
  const floorValid = /^\d+$/.test(floor) && floorValue >= floorMin && floorValue <= 100

  const confirmPending = () => {
    if (!pending) return
    if (pending.kind === 'workflow' && !floorValid) return
    const current = pending
    setPending(null)
    switch (current.kind) {
      case 'config':
        persist(current.next)
        return
      case 'act':
        saveCeiling({ act_reversible: true })
        return
      case 'irreversible':
        saveCeiling({ act_reversible: true, act_irreversible: true })
        return
      case 'stop':
        stopAll()
        return
      case 'disable':
        turnOff()
        return
      case 'tool':
        classifyTool(current.name, current.to, current.hash)
        return
      case 'bind':
        bindTool(current.name, current.capability)
        return
      case 'carrier':
        saveCarrier(current.name, current.act, current.body)
        return
      case 'facts':
        saveFacts(current.name, current.capability, current.facts)
        return
      case 'workflow':
        setWorkflow(current.workflow, 'act', floorValue)
        return
      default: {
        const _exhaustive: never = current
        return _exhaustive
      }
    }
  }

  const dismissPending = () => {
    if (pending?.kind === 'config' && lastSaved.current) setConfig(lastSaved.current)
    setPending(null)
  }

  let activeProfile: string | 'custom' = 'custom'
  for (const [key, profile] of Object.entries(profiles)) {
    if (matchesProfile(config, profile.values)) {
      activeProfile = key
      break
    }
  }
  const ceil = ceiling.ceiling
  const locked = Boolean(ceil?.environment_locked)
  // stored flags drive the controls; the lock shows them as Ask first
  const reversibleOn = Boolean(ceil?.act_reversible) && !locked
  const irreversibleOn = Boolean(ceil?.act_irreversible) && !locked
  const dialog = pending ? pendingCopy(pending) : null

  const tag = (field: keyof OrchestratorConfig) => {
    if (isOutside(field)) return { text: 'Outside the allowed range', fair: true }
    const d = defaults?.[field] as number | undefined
    if (d === undefined || d === config[field]) return { text: 'Default', fair: false }
    const was = field.includes('cost') ? money(d) : field === 'stale_threshold' ? formatDuration(d / 3600) : d
    return { text: `Changed · default ${was}`, fair: false }
  }

  const row = (title: string, hint: ReactNode, field: keyof OrchestratorConfig, control: ReactNode) => {
    const t = tag(field)
    return (
      <div className="lim-row" key={field}>
        <span className="lim-row-title">
          {title}
          <span>{hint}</span>
        </span>
        <span className={`lim-row-tag${t.fair ? ' fair' : ''}`}>{t.text}</span>
        <span className="lim-row-ctl">{control}</span>
      </div>
    )
  }

  // The Fleet and hourly rows carry the orchestrator's live figures under their hint.
  const fleetHint = (r: LimitRow): ReactNode => {
    if (r.field === 'unclaimed_alarm_minutes' && !pagingOn) return `${r.hint}. ${PAGING_OFF}`
    const fleet = r.field === 'max_concurrent_agents'
    const now = fleet ? fleetNow(status, config.max_concurrent_agents) : r.field === 'max_total_hourly_cost' ? hourNow(status) : null
    const warn = fleet ? capacityWarning(status, config.max_concurrent_agents) : null
    if (!now && !warn) return r.hint
    return (
      <>
        {r.hint}
        {now && <span className="lim-now">{now}</span>}
        {warn && (
          <span className="lim-now fair" role="status">
            <Icon name="alert" size={12} /> {warn}
          </span>
        )}
      </>
    )
  }

  const scrub = (r: LimitRow) => {
    const b = bound(r.field)
    if (!b) return null
    return (
      <ScrubField
        name={r.title}
        label={r.label}
        prefix={r.prefix}
        unit={r.unit}
        value={config[r.field]}
        min={b.min}
        max={b.max}
        step={b.step}
        readOnly={!canRaise}
        onCommit={(v) => applyAndSave({ [r.field]: v })}
      />
    )
  }

  // the environment lock disables raising; lowering a stored flag still saves.
  // Without ai_autonomy.write there is no raise control: stop holders can only lower.
  const seg = (label: string, on: boolean, stored: boolean, raise: () => void, lower: () => void) => {
    const raiseStopped = Boolean(ceil?.stopped) && !on
    return (
      <>
        {canRaise ? (
          <div className="lim-seg" role="group" aria-label={label}>
            <button
              type="button"
              aria-pressed={on}
              disabled={locked || raiseStopped}
              title={raiseStopped ? STOPPED_LOOSEN : undefined}
              onClick={on ? undefined : raise}
            >
              {locked && <Icon name="lock" size={12} />} On their own
            </button>
            <button type="button" aria-pressed={!on} onClick={stored ? lower : undefined}>
              Ask first
            </button>
          </div>
        ) : (
          <span className="lim-class-note">
            {on ? 'On their own.' : 'Ask first.'}
            {canLower && stored && (
              <button type="button" className="btn ghost" onClick={lower}>
                Switch to Ask first
              </button>
            )}
          </span>
        )}
        {locked && (
          <span className="lim-class-note">
            <Icon name="lock" size={13} /> Locked by the environment
          </span>
        )}
        {raiseStopped && canRaise && (
          <span className="lim-class-note">
            <Icon name="alert" size={13} /> {STOPPED_LOOSEN}
          </span>
        )}
      </>
    )
  }

  // write may loosen (confirm first, refused while stopped); stop may only tighten
  // Binding nothing saves at once for anyone who can lower; binding one, or the shipped one back, confirms first.
  const bindTool = async (name: string, capability: string | null) => {
    try {
      await outsideTools.bind(name, capability === BIND_NOTHING ? {} : capability == null ? null : { capability })
      setCarrierEdit((e) => (e?.name === name ? null : e))
      notify(
        'ok',
        capability == null
          ? `${name} is back on its shipped binding.`
          : capability === EMULATION
            ? `${name} is now an emulator.`
            : capability === WEAKNESS_TEST
              ? `${name} now tests listed targets for weaknesses.`
              : capability
              ? `${name} now answers ${capability}.`
              : `${name} is bound to nothing.`,
      )
    } catch (err) {
      notify('err', errorText(err, 'Failed to save the tool’s capability.'))
      ceiling.refresh() // a 409 means someone stopped meanwhile
    }
  }

  // A refusal (a missing part, a second carrier of the act on the server) shows under the text, which stays.
  const saveCarrier = async (name: string, act: string, body: ToolBindingBody) => {
    try {
      await outsideTools.bind(name, body)
      setCarrierEdit((e) => (mine(e, name, 'carrier') ? null : e))
      notify('ok', `${name} now carries ${act}.`)
    } catch (err) {
      const why = refusal(err)
      // inline under its own editor; a toast once that editor is closed or moved on
      if (mine(editing.current, name, 'carrier')) setCarrierEdit((e) => (mine(e, name, 'carrier') ? { ...e!, error: why } : e))
      else notify('err', `${name}: ${why}`)
      ceiling.refresh()
    }
  }

  // As a carrier's: the server's sentence names the part or field refused, and nothing is stored.
  const saveFacts = async (name: string, capability: string, facts: Facts | null) => {
    try {
      await outsideTools.bind(name, { capability, facts })
      setCarrierEdit((e) => (mine(e, name, 'facts') ? null : e))
      notify('ok', facts ? `${name} is read for facts as ${String(facts.label)}.` : `${name} reads no facts.`)
    } catch (err) {
      const why = refusal(err, 'fact read')
      if (mine(editing.current, name, 'facts')) setCarrierEdit((e) => (mine(e, name, 'facts') ? { ...e!, error: why } : e))
      else notify('err', `${name}: ${why}`)
      ceiling.refresh()
    }
  }

  // Empty text reads no facts; anything else must be a mapping, which the server judges once confirmed.
  const submitFacts = (t: ToolClass) => {
    if (!carrierEdit || !t.binding?.capability) return
    let body: unknown
    try {
      body = parseYaml(carrierEdit.text)
    } catch (err) {
      setCarrierEdit({ ...carrierEdit, error: `Not YAML: ${(err as Error).message.split('\n')[0].replace(/:$/, '')}` })
      return
    }
    if (body != null && (typeof body !== 'object' || Array.isArray(body))) {
      setCarrierEdit({ ...carrierEdit, error: 'A fact read is a mapping of label and kinds, or empty to read no facts.' })
      return
    }
    setCarrierEdit({ ...carrierEdit, error: null })
    setPending({ kind: 'facts', name: t.name, capability: t.binding.capability, facts: (body as Facts) ?? null })
  }

  // Parsed in the field; the server judges the parts once confirmed.
  const submitCarrier = () => {
    if (!carrierEdit) return
    let body: unknown
    try {
      body = parseYaml(carrierEdit.text)
    } catch (err) {
      setCarrierEdit({ ...carrierEdit, error: `Not YAML: ${(err as Error).message.split('\n')[0].replace(/:$/, '')}` })
      return
    }
    if (!body || typeof body !== 'object' || Array.isArray(body) || typeof (body as { act?: unknown }).act !== 'string') {
      setCarrierEdit({ ...carrierEdit, error: 'A carrier is a mapping that starts with act, such as act: isolate_host.' })
      return
    }
    const unknown = Object.keys(body).filter((k) => !CARRIER_KEYS.has(k))
    if (unknown.length) {
      setCarrierEdit({ ...carrierEdit, error: `Not a part of a carrier: ${unknown.join(', ')}. See docs/acts.md.` })
      return
    }
    setCarrierEdit({ ...carrierEdit, error: null })
    const carrier = body as ToolBindingBody & { act: string }
    setPending({ kind: 'carrier', name: carrierEdit.name, act: carrier.act, body: carrier })
  }

  const carrierEditor = (t: ToolClass, mayBind: boolean) => {
    if (carrierEdit?.name !== t.name) return null
    const facts = carrierEdit.kind === 'facts'
    const id = `lim-${carrierEdit.kind}-${t.name}`
    return (
      <div className="lim-carrier">
        <label className="field-label" htmlFor={id}>
          {facts ? 'Fact read' : 'Carrier'} for {t.name}, in the form {facts ? 'docs/entity-facts.md' : 'docs/acts.md'} describes
        </label>
        <textarea
          id={id}
          className="field-input lim-carrier-text"
          rows={Math.min(18, carrierEdit.text.split('\n').length + 1)}
          spellCheck={false}
          value={carrierEdit.text}
          aria-invalid={carrierEdit.error != null}
          aria-describedby={`${id}-why`}
          onChange={(e) => setCarrierEdit({ ...carrierEdit, text: e.target.value })}
        />
        {carrierEdit.error ? (
          <span className="field-hint err" id={`${id}-why`} role="alert">
            {carrierEdit.error}
          </span>
        ) : (
          <span className="field-hint" id={`${id}-why`}>
            {facts
              ? 'Only the fields named are stored; a field naming credentials, tokens, secrets or HR, health or pay data is refused. Empty reads no facts.'
              : 'Tools are bare names of the act tool’s own server. A server carries one carrier per act kind.'}
          </span>
        )}
        <div className="lim-carrier-ctl">
          {!mayBind && (
            <span className="lim-class-note">
              {machine ? `A service account cannot bind a ${facts ? 'fact read' : 'carrier'}.` : STOPPED_LOOSEN}
            </span>
          )}
          <button type="button" className="btn ghost" onClick={() => setCarrierEdit(null)}>
            Cancel
          </button>
          <button type="button" className="btn primary" disabled={!mayBind} onClick={() => (facts ? submitFacts(t) : submitCarrier())}>
            {facts ? 'Save fact read' : 'Save carrier'}
          </button>
        </div>
      </div>
    )
  }

  // Changing what a tool answers loosens unless it binds nothing; a machine never binds.
  const bindSelect = (t: ToolClass, stopped: boolean) => {
    const current = bindValue(t)
    const shipped = t.shipped_binding?.capability
    const shippedAct = t.shipped_binding?.act ?? undefined
    const mayBind = canRaise && !machine && !stopped
    const options = [
      ...(shipped || shippedAct ? [{ value: BIND_SHIPPED, label: `${shipped ? capLabel(shipped) : shippedAct} · shipped` }] : []),
      { value: BIND_NOTHING, label: 'Nothing' },
      // any tool may carry an act, a tool Vigil has never named included
      { value: BIND_ACT, label: current === BIND_ACT ? `${t.binding?.act} · edit carrier…` : 'Act…' },
      // the shipped capability once, unless a person bound it again by name
      ...outsideTools.capabilities.filter((c) => c !== shipped || c === current).map((c) => ({ value: c, label: capLabel(c) })),
    ].filter((o) => o.value === current || (o.value === BIND_NOTHING ? canLower : mayBind))
    // the server binds only a classified tool
    if (!canLower || t.effect_class == null || options.length < 2) return null
    const pick = (value: string) => {
      // the editor opens again on its own choice, to change the carrier in force
      if (value === BIND_ACT) {
        // an editor already open on this row keeps its text
        if (mayBind && (carrierEdit?.name !== t.name || carrierEdit.kind !== 'carrier'))
          setCarrierEdit({ kind: 'carrier', name: t.name, text: carrierText(t, outsideTools.tools ?? []), error: null })
        return
      }
      if (value === current) return
      if (value === BIND_NOTHING) bindTool(t.name, BIND_NOTHING)
      else setPending({ kind: 'bind', name: t.name, capability: value === BIND_SHIPPED ? null : value, shippedAct })
    }
    return (
      <>
        <span className="lim-bind">
          <span>{t.binding?.act ? 'Carries' : 'Answers'}</span>
          <Select label={`Capability of ${t.name}`} value={current} options={options} onSelect={pick} />
        </span>
        {/* a capability binding's fact read, edited as text; an editor already open keeps its text */}
        {readsFacts(t) && canRaise && !machine && !(carrierEdit?.name === t.name && carrierEdit.kind === 'facts') && (
          <button
            type="button"
            className="btn ghost"
            onClick={() => setCarrierEdit({ kind: 'facts', name: t.name, text: factsText(t), error: null })}
          >
            {factsOf(t.binding) ? 'Edit fact read…' : 'Fact read…'}
          </button>
        )}
      </>
    )
  }

  const toolRow = (t: ToolClass, stopped: boolean, roles: string[] = []) => {
    const { server, tool } = splitTool(t.name)
    const choices = CHOICES.filter((c) => canRaise || (canLower && !loosens(t.effect_class, c.to)))
    return (
      <div className="lim-row lim-tool" key={t.name}>
        <div className="lim-row-title">
          <span className="lim-tool-name" title={t.name}>{tool}</span>
          <span title={server}>{server || 'Unknown server'}</span>
          {/* a withdrawn tool: what was classified, then what its server lists now */}
          {t.withdrawn && t.pinned_definition && <ToolDefinition label="Classified" def={t.pinned_definition} />}
          {t.definition && <ToolDefinition label={t.withdrawn ? 'Now' : undefined} def={t.definition} />}
        </div>
        <span className={`lim-row-tag${t.effect_class && t.effect_class !== 'read_unverified' ? '' : ' fair'}`}>
          {t.binding?.emulation && <span className="lim-emu-mark">Emulator</span>}
          {t.binding?.capability === WEAKNESS_TEST && <span className="lim-emu-mark">Weakness test</span>}{' '}
          {t.withdrawn
            ? 'Withdrawn: its definition changed since it was classified. Agents are not offered it until a person classifies it again'
            : t.effect_class
              ? CLASS_TAG[t.effect_class]
              : 'Unclassified, waits for a person'}
          {t.remote && !t.withdrawn && (
            <span className="lim-tool-pin">Classifying pins the definition shown; a change withdraws it</span>
          )}
          {bindingNote(t) && <span className="lim-tool-bound">{bindingNote(t)}</span>}
          {factsNote(t) && <span className="lim-tool-bound">{factsNote(t)}</span>}
          {roles.map((r) => (
            <span className="lim-tool-role" key={r}>
              {r}
            </span>
          ))}
        </span>
        <span className="lim-row-ctl lim-tool-ctl">
          {choices.length > 0 && (
            <div className="lim-seg" role="group" aria-label={`Class of ${t.name}`}>
              {choices.map((c) => {
                const loosen = loosens(t.effect_class, c.to)
                const blocked = loosen && stopped
                const on = t.effect_class === c.to
                return (
                  <button
                    key={c.to}
                    type="button"
                    aria-pressed={on}
                    disabled={blocked}
                    title={blocked ? STOPPED_LOOSEN : undefined}
                    onClick={() =>
                      on
                        ? undefined
                        : loosen
                        ? setPending({ kind: 'tool', name: t.name, to: c.to, hash: t.definition_hash })
                        : classifyTool(t.name, c.to, t.definition_hash)
                    }
                  >
                    {c.label}
                  </button>
                )
              })}
            </div>
          )}
          {bindSelect(t, stopped)}
        </span>
        {carrierEditor(t, canRaise && !machine && !stopped)}
      </div>
    )
  }

  // Act is always a raise; so is following a fleet on Act (either flag) from Assist. The server decides, this only picks the gate.
  const workflowRow = (w: InvestigateWorkflow, stopped: boolean) => {
    const entry = workflowTier(ceil, w.id)
    const current: WorkflowChoice = entry?.tier ?? 'fleet'
    const fleetActs = Boolean(ceil?.act_reversible || ceil?.act_irreversible)
    const bar = entry?.bar ?? null
    const cap = entry?.max_priority ?? null
    // Following the fleet drops the bar and cap, which loosens as a raise does.
    const raises = (to: WorkflowChoice) =>
      to === 'act' || (to === 'fleet' && ((current === 'assist' && fleetActs) || bar != null || cap != null))
    const managed = flowManaged[w.id]
    const where = managed && `${managed.file}:${managed.line} @ ${managed.revision}`
    // As the server judges it: past an Assist declaration, Act or a fleet that acts is a raise.
    const pastDeclared = (to: WorkflowChoice) =>
      managed?.declared.tier === 'assist' && (to === 'act' || (to === 'fleet' && fleetActs))
    const choices = WORKFLOW_CHOICES.filter((c) => c.to === current || (raises(c.to) ? canRaise : canLower))
    const shown = agreementText(w.agreement)
    const close = falseCloseText(w.agreement)
    const notChecked = notCheckedText(w.agreement)
    const evidenceLine = uncheckedParts(w.agreement)
    const sample = sampleParts(w.agreement)
    const change = lastChange(entry)
    const unattributed = w.agreement?.unattributed ?? 0
    const replayed = replayLine(replay, w.id)
    const steps = stepLines(w.steps, w.agreement, w.targetHolds)
    return (
      <div className={`lim-row lim-wf${choices.length < 2 ? ' lim-wf-static' : ''}`} key={w.id}>
        <span className="lim-row-title">
          {w.name}
          <span>
            {/* each figure opens the cases it counted */}
            {shown ? <FigureLink figure="scored" workflow={w.id}>{shown.text}</FigureLink> : <NotMeasured />}
            {' · '}
            {close ? <FigureLink figure="false_closes" workflow={w.id}>{close}</FigureLink> : <NotMeasured label="False close" />}
            {notChecked && <>{' · '}<FigureLink figure="not_checked_yet" workflow={w.id}>{notChecked}</FigureLink></>}
          </span>
          {sample && (
            <span className="lim-wf-model">
              Sample: <FigureLink figure="false_closes" workflow={w.id}>{sample.errors}</FigureLink>
              {' · '}
              <FigureLink figure="answered" workflow={w.id}>{sample.answered}</FigureLink>
              {' of '}
              <FigureLink figure="draws" workflow={w.id}>{sample.drawn}</FigureLink>
            </span>
          )}
          {evidenceLine && (
            <span className="lim-wf-model">
              <FigureLink figure="agreed_unchecked" workflow={w.id}>{evidenceLine.share}</FigureLink>
              {evidenceLine.unknown && <>{' · '}<FigureLink figure="agreed_unknown" workflow={w.id}>{evidenceLine.unknown}</FigureLink></>}
            </span>
          )}
          {/* each model's own record, the tier's model first; the blended line above is the workflow's */}
          {entry?.model && !w.agreement?.by_model.some((m) => m.model === entry.model) && (
            <span className="lim-wf-model">
              <b>{entry.model}</b> · no live record in 30 days
            </span>
          )}
          {modelsInOrder(w.agreement, entry?.model).map((m) => (
            <span className="lim-wf-model" key={m.model}>
              <b>{m.model}</b>
              {' · '}
              {agreementText(m) ? <FigureLink figure="scored" workflow={w.id} model={m.model}>{agreementText(m)!.text}</FigureLink> : 'agreement not measured'}
              {' · '}
              {falseCloseText(m) ? <FigureLink figure="false_closes" workflow={w.id} model={m.model}>{falseCloseText(m)!.replace(/^30 days · /, '')}</FigureLink> : 'false close not measured'}
              {notCheckedText(m) && <>{' · '}<FigureLink figure="not_checked_yet" workflow={w.id} model={m.model}>{notCheckedText(m)}</FigureLink></>}
              {uncheckedParts(m) && (
                <>
                  {' · '}
                  <FigureLink figure="agreed_unchecked" workflow={w.id} model={m.model}>{uncheckedParts(m)!.share}</FigureLink>
                  {uncheckedParts(m)!.unknown && <>{' · '}<FigureLink figure="agreed_unknown" workflow={w.id} model={m.model}>{uncheckedParts(m)!.unknown}</FigureLink></>}
                </>
              )}
            </span>
          ))}
          {unattributed > 0 && (
            <span className="lim-wf-model">
              <FigureLink figure="unattributed" workflow={w.id}>
                {unattributed} {unattributed === 1 ? 'close' : 'closes'} not attributed to one model
              </FigureLink>
            </span>
          )}
          {replayed && <span className="lim-wf-model">{replayed}</span>}
          {steps.map((line, i) => (
            // Two steps can share a hold line's text, so the index keys it.
            <span className="lim-wf-model" key={i}>
              {line}
            </span>
          ))}
        </span>
        <span className="lim-wf-tag">
          <span>
            {entry?.floor ? `Floor ${entry.floor}%` : 'No floor'}
            {bar != null ? ` · Bar ${barText(bar)}` : ' · no bar set'}
            {cap != null ? ` · Cap ${cap}` : ' · no cap set'}
            {entry?.model && ` · on ${entry.model}`}
          </span>
          {change && <span title={change}>{change}</span>}
          {managed && (
            <span
              title={`Declared ${managed.declared.tier === 'act' ? `Act · floor ${managed.declared.floor}` : 'Assist'}${
                managed.declared.bar != null ? ` · bar ${barText(managed.declared.bar)}` : ''
              }${managed.declared.max_priority ? ` · cap ${managed.declared.max_priority}` : ''}`}
            >
              Managed by {where}
            </span>
          )}
        </span>
        <span className="lim-row-ctl">
          {choices.length < 2 ? (
            // nothing else this person may pick: the current setting, as text
            <span className="text-sm text-tx-2">{WORKFLOW_CHOICES.find((c) => c.to === current)?.label}</span>
          ) : (
            <div className="lim-seg" role="group" aria-label={`Autonomy of ${w.name}`}>
              {choices.map((c) => {
                const declaredPast = c.to !== current && pastDeclared(c.to)
                const blocked = declaredPast || (c.to !== current && raises(c.to) && (stopped || (c.to === 'act' && locked)))
                return (
                  <button
                    key={c.to}
                    type="button"
                    aria-pressed={c.to === current}
                    disabled={blocked}
                    title={
                      declaredPast
                        ? `Managed by ${where}, declared Assist. Change it in the declared directory.`
                        : blocked
                          ? stopped
                            ? STOPPED_LOOSEN
                            : 'Locked by the environment'
                          : undefined
                    }
                    onClick={() => {
                      if (c.to === current) return
                      if (c.to === 'act') {
                        // A managed Act workflow is restored at its declared floor.
                        setFloor(managed?.declared.floor ? String(managed.declared.floor) : '')
                        setPending({ kind: 'workflow', workflow: w })
                      } else setWorkflow(w, c.to)
                    }}
                  >
                    {c.label}
                  </button>
                )
              })}
            </div>
          )}
          {/* a workflow that follows the fleet has no entry, so no bar to set */}
          {entry && canLower && (
            <WorkflowBar
              name={w.name}
              stored={bar}
              canRaise={canRaise}
              machine={machine}
              stopped={stopped}
              // Only under Act on both sides does the server judge the bar against the declared one.
              managed={
                where && current === 'act' && managed.declared.tier === 'act' && managed.declared.bar != null
                  ? { bar: managed.declared.bar, where }
                  : undefined
              }
              save={(to) => setBar(w, to)}
            />
          )}
          {entry && canLower && (
            <WorkflowCap
              name={w.name}
              stored={cap}
              canRaise={canRaise}
              machine={machine}
              stopped={stopped}
              // As with the bar: judged against the declared cap only under Act on both sides.
              managed={
                where && current === 'act' && managed.declared.tier === 'act' && managed.declared.max_priority
                  ? { cap: managed.declared.max_priority, where }
                  : undefined
              }
              save={(to) => setCap(w, to)}
            />
          )}
        </span>
      </div>
    )
  }

  const workflowList = (stopped: boolean) => (
    <div className="lim-tools mt-3">
      <div className="lim-tools-head">
        <h4>Each investigation workflow</h4>
        <span>
          Act lets one workflow’s tools that change something act on their own, whatever the fleet does. Vigil puts it
          back on Assist when its agreement with people falls below the floor.
        </span>
        {!canLower && <span>Your role can see these but not change them.</span>}
        {canLower && !canRaise && <span>Your role can put a workflow on Assist. Letting one act needs permission to loosen autonomy.</span>}
      </div>
      {investigate.phase === 'loading' && <span className="text-xs text-tx-3">Loading workflows…</span>}
      {investigate.phase === 'error' && (
        <span className="text-xs text-tx-3">Could not load the workflows. Reload to try again.</span>
      )}
      {investigate.phase === 'ready' && investigate.workflows?.length === 0 && (
        <span className="text-xs text-tx-3">No investigation workflow is installed.</span>
      )}
      {investigate.workflows?.map((w) => workflowRow(w, stopped))}
    </div>
  )

  const toolList = (stopped: boolean) => {
    const tools = (outsideTools.phase === 'ready' && outsideTools.tools) || []
    const unconfirmed = tools.filter((t) => t.withdrawn || t.effect_class == null || t.effect_class === 'read_unverified')
    const shown = allTools ? tools : tools.slice(0, TOOLS_SHOWN)
    const marks = roleMarks(tools)
    return (
      <div className="lim-tools mt-3">
        <div className="lim-tools-head">
          <h4>
            Outside tools{' '}
            {outsideTools.phase === 'ready' && (
              <span className="lim-tools-count" title="Nobody has confirmed these">
                {unconfirmed.length} unconfirmed
              </span>
            )}
          </h4>
          <span>
            Each outside tool’s class decides when it may act on its own; what it answers decides which hunts,
            investigations and root-cause traces hold it. Tools guessed to be reads, or with no class yet, come first.
          </span>
          {!canLower && tools.length > 0 && <span>Your role can see these but not change them.</span>}
          {canLower && !canRaise && tools.length > 0 && (
            <span>
              Your role can mark a tool reversible or cannot be undone, or make it answer nothing. Confirming a read,
              classing a new tool, or binding one to a capability needs permission to loosen autonomy.
            </span>
          )}
          {stopped && canRaise && tools.length > 0 && (
            <span className="lim-class-note">
              <Icon name="alert" size={13} /> {STOPPED_LOOSEN}
            </span>
          )}
        </div>
        {outsideTools.phase === 'loading' && <span className="text-xs text-tx-3">Loading tools…</span>}
        {outsideTools.phase === 'error' && (
          <span className="text-xs text-tx-3">Could not load the tools. Reload to try again.</span>
        )}
        {outsideTools.phase === 'ready' && tools.length === 0 && (
          <span className="text-xs text-tx-3">No outside tool is connected.</span>
        )}
        {shown.map((t) => toolRow(t, stopped, marks[t.name]))}
        {tools.length > TOOLS_SHOWN && (
          <button type="button" className="btn ghost mt-2" onClick={() => setAllTools((a) => !a)}>
            {allTools ? 'Show fewer' : `Show all ${tools.length}`}
          </button>
        )}
      </div>
    )
  }

  const releaseOne = async (actionId: string) => {
    setHeldBusy(actionId)
    try {
      const view = await ceiling.releaseHeld(actionId)
      setReleased(view.released ?? [])
      notify('ok', 'Released.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to release the action.'))
    } finally {
      setHeldBusy(null)
    }
  }

  const releaseAll = async () => {
    setHeldBusy('all')
    try {
      const view = await ceiling.releaseAllHeld()
      setReleased(view.released ?? [])
      notify('ok', 'Released.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to release the held actions.'))
    } finally {
      setHeldBusy(null)
    }
  }

  const rejectHeld = async () => {
    if (!rejectFor || !rejectReason.trim()) return
    const row = rejectFor
    setHeldBusy(row.action_id)
    try {
      await approvalsApi.reject(row.action_id, rejectReason.trim())
      setRejectFor(null)
      setRejectReason('')
      await ceiling.refresh()
      notify('ok', 'Rejected.')
    } catch (err) {
      notify('err', errorText(err, 'Failed to reject the action.'))
    } finally {
      setHeldBusy(null)
    }
  }

  const releasedReport = () =>
    released.length === 0 ? null : (
      <div className="lim-tools mt-3" role="status">
        <div className="lim-tools-head">
          <h4>
            Last release <span className="lim-tools-count">{released.length}</span>
          </h4>
          <span>
            Sent: {released.filter((r) => r.sent).map((r) => r.title || r.action_id).join('; ') || 'none'}.
          </span>
          {released.filter((r) => !r.sent).map((r) => (
            <span key={r.action_id}>
              Not sent: {r.title || r.action_id}: {r.reason}.
            </span>
          ))}
        </div>
      </div>
    )

  const heldList = (view: NonNullable<typeof ceil>) => {
    const rows = view.held ?? []
    if (rows.length === 0) return null
    const releasable = rows.filter((row) => !row.restricted)
    return (
      <div className="lim-tools mt-3">
        <div className="lim-tools-head">
          <h4>
            Actions the stop is holding <span className="lim-tools-count">{rows.length}</span>
          </h4>
          <span>
            Approved outside actions stay held after a resume until someone releases them. A release sends an action that
            was never started. One with an earlier attempt that has no recorded answer is not sent again: it returns to
            Interrupted on its case, to be run again by a person.
          </span>
          {!canDecide && releasable.length > 0 && (
            <span>Releasing or rejecting one needs permission to approve a decision.</span>
          )}
        </div>
        {rows.map((row) => (
          <div className="lim-row lim-held" key={row.action_id}>
            <span className="lim-row-title">
              <span className="lim-tool-name">{row.title}</span>
              {!row.restricted && (
                <span>
                  {row.action_type}
                  {row.target ? ` · ${row.target}` : ''}
                  {row.approved_by ? ` · approved by ${row.approved_by}` : ''}
                </span>
              )}
              {!row.restricted && row.unanswered_at && (
                <span>
                  An earlier attempt, set going {utcWhen(row.unanswered_at) ?? row.unanswered_at} UTC, has no recorded answer and may have reached the
                  tool. Releasing it will not send it.
                </span>
              )}
            </span>
            <span className="lim-row-tag">{row.restricted ? 'Restricted' : 'Held'}</span>
            <span className="lim-row-ctl lim-held-ctl">
              {canDecide && !row.restricted && (
                <>
                  <button
                    type="button"
                    className="btn"
                    disabled={heldBusy != null}
                    onClick={() => releaseOne(row.action_id)}
                  >
                    {heldBusy === row.action_id ? 'Releasing…' : 'Release'}
                  </button>
                  <button
                    type="button"
                    className="btn danger"
                    disabled={heldBusy != null}
                    onClick={() => {
                      setRejectReason('')
                      setRejectFor(row)
                    }}
                  >
                    Reject
                  </button>
                </>
              )}
            </span>
          </div>
        ))}
        {canDecide && releasable.length > 1 && (
          <button type="button" className="btn ghost mt-2" disabled={heldBusy != null} onClick={releaseAll}>
            {heldBusy === 'all' ? 'Releasing…' : 'Release all'}
          </button>
        )}
      </div>
    )
  }

  const idle = bound('stale_threshold')
  const runtime = bound('max_runtime_per_investigation')
  const loop = bound('loop_interval')

  return (
    <>
      <SettingsCard
        wide
        title="Automatic investigation"
        desc="The fastest way to cap cost: turn it off, run it dry, or pick a smaller profile."
      >
        <div className="lim-switch">
          <div className="toggle-row-text">
            <span className="toggle-row-label">Investigate new alerts automatically</span>
            <span className="toggle-row-hint">
              When off, alerts still arrive and wait in the Triage queue; no case opens and no agent starts. Alerts that wait 4 hours expire without being investigated, even while it is off.
            </span>
          </div>
          {canRaise ? (
            <Toggle
              label="Investigate new alerts automatically"
              checked={config.enabled}
              onChange={(v) => applyAndSave({ enabled: v })}
            />
          ) : canDisable && config.enabled ? (
            <button className="btn danger" onClick={() => setPending({ kind: 'disable' })}>
              Turn off
            </button>
          ) : (
            <span className="text-sm text-tx-2">{config.enabled ? 'On' : 'Off'}</span>
          )}
        </div>
        <div className="lim-switch">
          <div className="toggle-row-text">
            <span className="toggle-row-label">Dry run</span>
            <span className="toggle-row-hint">New alerts open cases but no agent run starts, and assigned investigations wait until it is turned off. Runs already going are not stopped.</span>
          </div>
          {canRaise ? (
            <Toggle label="Dry run" checked={config.dry_run} onChange={(v) => applyAndSave({ dry_run: v })} />
          ) : (
            <span className="text-sm text-tx-2">{config.dry_run ? 'On' : 'Off'}</span>
          )}
        </div>

        <div className="lim-profiles">
          {Object.entries(profiles).map(([key, profile]) => {
            const v = profile.values
            return (
              <button
                key={key}
                type="button"
                aria-pressed={activeProfile === key}
                disabled={!canRaise}
                onClick={() => applyAndSave(profile.values)}
                className={`lim-profile${activeProfile === key ? ' on' : ''}`}
              >
                <span className="lim-profile-head">
                  {profile.label}
                  {profile.recommended && <span className="lim-profile-flag">Recommended</span>}
                </span>
                {PROFILE_SUMMARY[key] && <span className="lim-profile-sum">{PROFILE_SUMMARY[key]}</span>}
                <span className="lim-profile-vals">
                  {v.max_concurrent_agents} agents at once · {money(v.max_cost_per_investigation)} per investigation ·{' '}
                  {money(v.max_total_hourly_cost)} per hour
                </span>
                <span className="lim-profile-vals muted">
                  {v.max_iterations_per_agent} steps · {formatDuration(v.max_runtime_per_investigation / 3600)} longest run
                </span>
              </button>
            )
          })}
        </div>
        {activeProfile === 'custom' && (
          <div className="settings-banner info mt-3">
            <Icon name="info" size={14} />
            <span>Custom limits in effect — your values don’t match any profile. Pick one above or adjust the limits below.</span>
          </div>
        )}
      </SettingsCard>

      <SettingsCard
        wide
        title="Default limits for new cases"
        desc="Existing cases keep theirs. Click a value to type a new one. Tightening applies at once; loosening asks you to confirm."
      >
        {outside.length > 0 && (
          <div className="settings-banner err mb-2">
            <Icon name="alert" size={14} />
            <span>
              Saved {outside.map((f) => `${f.replace(/_/g, ' ')} (${config[f] as number})`).join(', ')} outside the
              allowed range. The next save moves {outside.length === 1 ? 'it' : 'them'} to the nearest allowed value.
            </span>
          </div>
        )}
        {SCRUB_ROWS.map((r) => row(r.title, r.hint, r.field, scrub(r)))}
        {idle &&
          row(
            'Untaken or overrun cut-off',
            `How long a run may wait with no worker taking it, and how far past its runtime limit it may run, before it is ended. At least ${formatDuration(idle.min / 3600)}: a worker's claim on a run lasts a minute and is checked every 30 seconds, so a shorter time would end runs that are only between claims.`,
            'stale_threshold',
            <DurationPicker
              label="Untaken or overrun cut-off"
              value={config.stale_threshold / 3600}
              minMinutes={idle.min / 60}
              maxMinutes={idle.max / 60}
              onChange={(h) => setDuration('stale_threshold', h)}
              readOnly={!canRaise}
            />,
          )}
        {FLEET_ROWS.map((r) => row(r.title, fleetHint(r), r.field, scrub(r)))}
      </SettingsCard>

      <RolloutLimitsCard notify={notify} canWrite={canRaise} />

      <SettingsCard
        wide
        id={CEILING_CARD_ID}
        title="What tools may do on their own"
        desc="Applies at once, to cases already running. Each workflow’s own tool permissions are shown in Agents & workflows."
        actions={
          ceil &&
          (ceil.stopped
            ? canRaise && (
                <button className="btn" onClick={() => setResuming(true)}>
                  <Icon name="play" /> Resume
                </button>
              )
            : canLower && (
                <button className="btn danger" onClick={() => setPending({ kind: 'stop' })}>
                  <Icon name="stop" /> Stop
                </button>
              ))
        }
      >
        {!ceil ? (
          <div className="settings-banner err">
            <Icon name="alert" size={14} />
            <span>Could not load the autonomy ceiling. Reload to try again.</span>
          </div>
        ) : (
          <>
            {ceil.stopped && (
              <div className="settings-banner err lim-stopped mb-3">
                <Icon name="alert" size={14} />
                <span>
                  {stoppedBanner(ceil)}
                </span>
              </div>
            )}
            {locked && (
              <div className="settings-banner info mb-3">
                <Icon name="lock" size={14} />
                <span>The environment wins. Tools ask first here, and On their own cannot be saved.</span>
              </div>
            )}
            <div className="lim-classes">
              <div className="lim-class good">
                <h4>Read, write and propose</h4>
                <span>Look things up, note findings, suggest a change</span>
                <span className="lim-class-note">
                  {ceil.read && ceil.write && ceil.propose
                    ? 'On. Never need approval.'
                    : `Off while stopped: ${[!ceil.read && 'read', !ceil.write && 'write', !ceil.propose && 'propose']
                        .filter(Boolean)
                        .join(', ')}.`}
                </span>
              </div>
              <div className="lim-class fair">
                <h4>Tools that change something</h4>
                <span>Reversible, such as revoking a session</span>
                {seg(
                  'Tools that change something',
                  reversibleOn,
                  Boolean(ceil.act_reversible || ceil.act_irreversible),
                  () => setPending({ kind: 'act' }),
                  // Assist: both act flags off
                  () => saveCeiling({ act_reversible: false, act_irreversible: false }),
                )}
              </div>
              <div className="lim-class poor">
                <h4>Tools that cannot be undone</h4>
                <span>Such as isolating a host</span>
                {seg(
                  'Tools that cannot be undone',
                  irreversibleOn,
                  ceil.act_irreversible,
                  () => setPending({ kind: 'irreversible' }),
                  () => saveCeiling({ act_irreversible: false }),
                )}
              </div>
            </div>
            <ReleaseCap ceil={ceil} canRaise={canRaise} canLower={canLower} save={saveCeiling} notify={notify} />
            <div className="lim-switch">
              <div className="toggle-row-text">
                <span className="toggle-row-label">Four-eyes approval</span>
                <span className="toggle-row-hint">
                  Nobody approves an action they proposed, or one proposed by a run that acted for them.
                </span>
                {ceil.stopped && ceil.four_eyes && canRaise && (
                  <span className="lim-class-note">
                    <Icon name="alert" size={13} /> {STOPPED_LOOSEN}
                  </span>
                )}
              </div>
              {canRaise ? (
                <Toggle
                  label="Four-eyes approval"
                  checked={ceil.four_eyes}
                  disabled={ceil.stopped && ceil.four_eyes}
                  title={ceil.stopped && ceil.four_eyes ? STOPPED_LOOSEN : undefined}
                  onChange={(v) => saveCeiling({ four_eyes: v })}
                />
              ) : (
                <span className="text-sm text-tx-2">{ceil.four_eyes ? 'On' : 'Off'}</span>
              )}
            </div>
            {(() => {
              const on = ceil.hold_crown_jewels
              const n = ceil.crown_jewels
              const ot = ceil.ot_roles ?? 0
              const managedOn = onManaged['act.hold_crown_jewels']?.declared === true
              const refusal = offRefusal('act.hold_crown_jewels', on, ceil.stopped)
              return (
                <div className="lim-switch">
                  <div className="toggle-row-text">
                    <span className="toggle-row-label">Hold crown jewels</span>
                    <span className="toggle-row-hint">
                      A model’s close, exception, dismissal or outside call on a declared crown jewel or OT machine (a controller, HMI or engineering workstation under an OT role) waits for a person.
                    </span>
                    <span className="toggle-row-hint">
                      {n === 0 ? 'No crown jewels declared' : n === 1 ? '1 crown jewel declared' : `${n} crown jewels declared`}
                      {ot === 0 ? '.' : ot === 1 ? ', 1 OT role.' : `, ${ot} OT roles.`}{' '}
                      {canReadSite && (
                        <button type="button" className="stop-link" onClick={showSite}>
                          View the declared site
                        </button>
                      )}
                    </span>
                    {refusal && canRaise && (
                      <span className="lim-class-note">
                        <Icon name={managedOn ? 'lock' : 'alert'} size={13} className="shrink-0" /> {refusal}
                      </span>
                    )}
                  </div>
                  {canRaise ? (
                    <Toggle
                      label="Hold crown jewels"
                      checked={on}
                      disabled={refusal != null}
                      title={refusal ?? undefined}
                      onChange={(v) => saveCeiling({ hold_crown_jewels: v })}
                    />
                  ) : canLower && !on ? (
                    <Toggle label="Hold crown jewels" checked={false} onChange={() => saveCeiling({ hold_crown_jewels: true })} />
                  ) : (
                    <span className="text-sm text-tx-2">{on ? 'On' : 'Off'}</span>
                  )}
                </div>
              )
            })()}
            {AUTO_SWITCHES.map(({ key, attr, label, hint }) => {
              const on = ceil[attr]
              const managedOff = onManaged[key]?.declared === false
              const refusal = onRefusal(key, on, ceil.stopped)
              return (
                <div className="lim-switch" key={key}>
                  <div className="toggle-row-text">
                    <span className="toggle-row-label">{label}</span>
                    <span className="toggle-row-hint">{hint}</span>
                    {refusal && canRaise && (
                      <span className="lim-class-note">
                        <Icon name={managedOff ? 'lock' : 'alert'} size={13} className="shrink-0" /> {refusal}
                      </span>
                    )}
                  </div>
                  {canRaise ? (
                    <Toggle
                      label={label}
                      checked={on}
                      disabled={refusal != null}
                      title={refusal ?? undefined}
                      onChange={(v) => saveCeiling({ [attr]: v })}
                    />
                  ) : canLower && on ? (
                    <Toggle label={label} checked onChange={() => saveCeiling({ [attr]: false })} />
                  ) : (
                    <span className="text-sm text-tx-2">{on ? 'On' : 'Off'}</span>
                  )}
                </div>
              )
            })}
            {[GUARDED_READER, ...SCORE_FACTORS].map((f) => {
              const on = ceil[f.attr]
              const managedOn = onManaged[f.key]?.declared === true
              const refusal = offRefusal(f.key, on, ceil.stopped)
              // Said before saving: reader off with the factor on, as it stands or once this switch flips.
              const combo = !ceil.guarded_reader && ceil[INFLUENCE_ATTR]
              const flipMakes = f.attr === GUARDED_READER.attr ? on && ceil[INFLUENCE_ATTR] : f.attr === INFLUENCE_ATTR && !on && !ceil.guarded_reader
              const warn =
                (f.attr === GUARDED_READER.attr || f.attr === INFLUENCE_ATTR) && (combo || (flipMakes && canRaise && refusal == null))
                  ? READER_OFF_WARNING
                  : null
              return (
                <div className="lim-switch" key={f.key}>
                  <div className="toggle-row-text">
                    <span className="toggle-row-label">{f.label}</span>
                    <span className="toggle-row-hint">{f.hint}</span>
                    {f.key === GUARDED_READER.key && on && !canRaise && (
                      <span className="toggle-row-hint">Turning it off needs permission to loosen autonomy.</span>
                    )}
                    {refusal && canRaise && (
                      <span className="lim-class-note">
                        <Icon name={managedOn ? 'lock' : 'alert'} size={13} className="shrink-0" /> {refusal}
                      </span>
                    )}
                    {warn && (
                      <span className="lim-class-note">
                        <Icon name="alert" size={13} className="shrink-0" /> {warn}
                      </span>
                    )}
                  </div>
                  {canRaise ? (
                    <Toggle
                      label={f.label}
                      checked={on}
                      disabled={refusal != null}
                      title={refusal ?? undefined}
                      onChange={(v) => saveCeiling({ [f.attr]: v })}
                    />
                  ) : canLower && !on ? (
                    <Toggle label={f.label} checked={false} onChange={() => saveCeiling({ [f.attr]: true })} />
                  ) : (
                    <span className="text-sm text-tx-2">{on ? 'On' : 'Off'}</span>
                  )}
                </div>
              )
            })}
            {SCORE_FACTORS.every((f) => !ceil[f.attr]) && (
              <span className="toggle-row-hint">No factors in force: every step score reads “no factors in force” and holds nothing.</span>
            )}
            {heldList(ceil)}
            {releasedReport()}
            {workflowList(ceil.stopped)}
            {toolList(ceil.stopped)}
            <EmulatorsBlock
              emulation={emulation}
              stopped={ceil.stopped}
              canRaise={canRaise}
              canLower={canLower}
              notify={notify}
            />
          </>
        )}
      </SettingsCard>

      <SettingsCard
        wide
        title="Advanced"
        desc="Timing, the longest a case may run, and where investigation files go."
        actions={
          <button className="btn ghost" aria-expanded={advanced} onClick={() => setAdvanced((a) => !a)}>
            <Icon name={advanced ? 'chevD' : 'chevR'} /> {advanced ? 'Hide' : 'Show'}
          </button>
        }
      >
        {advanced ? (
          <div className="flex flex-col gap-4">
            {row(
              'Longest a case may run',
              'A case is stopped after this long',
              'max_runtime_per_investigation',
              runtime && (
                <DurationPicker
                  label="Longest a case may run"
                  value={config.max_runtime_per_investigation / 3600}
                  minMinutes={runtime.min / 60}
                  maxMinutes={runtime.max / 60}
                  onChange={(h) => setDuration('max_runtime_per_investigation', h)}
                  readOnly={!canRaise}
                />
              ),
            )}
            {loop &&
              row(
                'Loop interval',
                'How often the orchestrator checks for work',
                'loop_interval',
                <ScrubField
                  name="Loop interval"
                  label="Every"
                  unit="seconds"
                  value={config.loop_interval}
                  min={loop.min}
                  max={loop.max}
                  step={loop.step}
                  readOnly={!canRaise}
                  onCommit={(v) => applyAndSave({ loop_interval: v })}
                />,
              )}
            <Field label="Working directory" hint="Base path for investigation files">
              <TextInput
                value={config.workdir_base}
                onChange={(e) => setConfig((prev) => (prev ? { ...prev, workdir_base: e.target.value } : prev))}
                readOnly={!canRaise}
                onBlur={persistIfChanged}
              />
            </Field>
            <IntentReportCard
              reloadKey={intentRevision}
              notify={notify}
              onAccepted={() => {
                void ceiling.refresh()
                reload()
                setIntentRevision((n) => n + 1)
              }}
              workflowNames={Object.fromEntries((investigate.workflows ?? []).map((w) => [w.id, w.name]))}
            />
            {canReadSite && (
              <div id="declared-site">
                <SiteContextCard reloadKey={intentRevision} notify={notify} openChat={openChat} />
              </div>
            )}
          </div>
        ) : (
          <span className="text-xs text-tx-3">Hidden — click Show to see timing, storage, the intent report and the declared site.</span>
        )}
      </SettingsCard>

      <ConfirmDialog
        open={dialog != null}
        title={dialog?.title ?? ''}
        body={
          pending?.kind === 'workflow' ? (
            <>
              {dialog?.body}
              <label className="lim-floor">
                Floor
                <NumberInput
                  autoFocus
                  min={1}
                  max={100}
                  step={1}
                  value={floor}
                  placeholder={String(agreementText(pending.workflow.agreement)?.pct ?? '')}
                  onChange={(e) => setFloor(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && confirmPending()}
                />
                % agree, required
              </label>
              {flowManaged[pending.workflow.id]?.declared.floor && (
                <p className="text-xs text-tx-3 mt-2">
                  Managed by INTENT.md: at least {flowManaged[pending.workflow.id].declared.floor}%, the declared floor.
                  {declaredBarLift(pending.workflow) != null &&
                    ` The bar is raised to the declared ${barText(declaredBarLift(pending.workflow)!)}.`}
                  {declaredCapLift(pending.workflow) != null &&
                    ` The cap is lowered to the declared ${declaredCapLift(pending.workflow)}.`}
                </p>
              )}
            </>
          ) : stopping && overlayOnly.length > 0 ? (
            <StopOverlayOnly rules={overlayOnly} deploying={deploying} onDeploy={deployOverlay} />
          ) : (
            <>
              {dialog?.body ?? ''}
              {pending?.kind === 'config' && capacityWarning(status, pending.next.max_concurrent_agents) && (
                <span className="block mt-2">{capacityWarning(status, pending.next.max_concurrent_agents)} The limit saves anyway.</span>
              )}
            </>
          )
        }
        confirmDisabled={pending?.kind === 'workflow' && !floorValid}
        confirmLabel={
          pending?.kind === 'stop'
            ? overlayOnly.length
              ? `Stop · ${overlayOnly.length === 1 ? '1 rule goes' : `${overlayOnly.length} rules go`} dark`
              : 'Stop'
            : pending?.kind === 'disable'
              ? 'Turn off'
              : pending?.kind === 'tool' || pending?.kind === 'bind' || pending?.kind === 'carrier' || pending?.kind === 'facts'
              ? 'Confirm'
              : 'Save'
        }
        width={stopping && overlayOnly.length > 0 ? 680 : undefined}
        danger={pending?.kind === 'stop' || pending?.kind === 'disable'}
        onConfirm={confirmPending}
        onClose={dismissPending}
      />
      <ResumeDialog open={resuming} onClose={() => setResuming(false)} onResume={ceiling.resume} notify={notify} />
      <ConfirmDialog
        open={rejectFor != null}
        title="Reject this action?"
        body={
          <Field label="Why it is rejected">
            <TextInput
              autoFocus
              value={rejectReason}
              onChange={(e) => setRejectReason(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && rejectReason.trim() && rejectHeld()}
            />
          </Field>
        }
        confirmLabel="Reject"
        confirmDisabled={!rejectReason.trim()}
        busy={heldBusy != null && heldBusy === rejectFor?.action_id}
        onConfirm={rejectHeld}
        onClose={() => {
          if (heldBusy == null) {
            setRejectFor(null)
            setRejectReason('')
          }
        }}
      />
    </>
  )
}

const SIEM_NAME: Record<string, string> = { elastic: 'Elastic', splunk: 'Splunk' }

/** Stop's prompt when live rules run only in Vigil: what Stop turns off, then those rules and a way to put each in the SIEM. */
function StopOverlayOnly({
  rules,
  deploying,
  onDeploy,
}: {
  rules: OverlayOnlyRule[]
  deploying: number[] | 'all' | null
  onDeploy: (ids?: number[]) => void
}) {
  const n = rules.length
  // A rule whose PR is open, or whose file is already in the repo, has nothing left to add; a failed one is retried.
  const done = (r: OverlayOnlyRule) => !!(r.deploy?.pr_url || r.deploy?.in_repo)
  const deployable = rules.filter((r) => r.deploy_target && !done(r))
  const busy = (id: number) => deploying === 'all' || (Array.isArray(deploying) && deploying.includes(id))
  return (
    <>
      <ul className="stop-lines">
        {STOP_LINES.map((line) => <li key={line}>{line}</li>)}
        <li>{TURN_BACK_ON}</li>
        <li>{RESUME_LEAVES_OFF}</li>
      </ul>
      <div className="stop-dark-head">
        <div>
          <b>{n === 1 ? '1 live rule goes dark' : `${n} live rules go dark`}</b>
          <span>Vigil’s own detection rules are off while stopped. These have no copy in your SIEM.</span>
        </div>
        {deployable.length > 0 && (
          <button type="button" className="btn stop-add-all" disabled={deploying != null} onClick={() => onDeploy(deployable.length === n ? undefined : deployable.map((r) => r.id))}>
            {deploying === 'all' ? 'Opening…' : deployable.length === 1 ? 'Add it to SIEM' : `Add all ${deployable.length} to SIEM`}
          </button>
        )}
      </div>
      <div className="stop-dark-table" role="table" aria-label="Live rules only Vigil runs">
        <div className="stop-dark-row stop-dark-th" role="row">
          <span role="columnheader">Rule</span>
          <span role="columnheader">SIEM</span>
          <span role="columnheader">Keep it detecting</span>
        </div>
        <div className="stop-dark-body">
          {rules.map((r) => (
            <div key={r.id} className="stop-dark-row" role="row">
              <span role="cell" className="stop-dark-name" title={r.name}>{r.name}</span>
              <span role="cell"><span className="stop-siem">{SIEM_NAME[r.language] ?? r.language}</span></span>
              <span role="cell" className="stop-dark-act">
                {r.deploy?.pr_url ? (
                  <a className="stop-link" href={r.deploy.pr_url} target="_blank" rel="noreferrer">PR opened</a>
                ) : r.deploy?.in_repo ? (
                  <span className="text-tx-3" title={r.deploy.in_repo}>Already in the repo</span>
                ) : r.target_refused ? (
                  <Link className="stop-link" to="/settings?section=data" title={r.target_refused}>Target isn’t GitHub</Link>
                ) : r.deploy_target && r.deploy?.error ? (
                  <span className="stop-failed">
                    <span className="stop-why" title={`${r.deploy.reason ?? ''}\n\n${r.deploy.error}`.trim()}>{(r.deploy.reason ?? r.deploy.error).split('. ')[0].replace(/\.$/, '')}</span>
                    <button type="button" className="stop-link" disabled={deploying != null} onClick={() => onDeploy([r.id])}>
                      {busy(r.id) ? 'Opening…' : 'Retry'}
                    </button>
                  </span>
                ) : r.deploy_target ? (
                  <button type="button" className="stop-link" disabled={deploying != null} onClick={() => onDeploy([r.id])}>
                    {busy(r.id) ? 'Opening…' : 'Add to SIEM'}
                  </button>
                ) : (
                  <Link className="stop-link" to="/settings?section=data">Set a deploy target</Link>
                )}
              </span>
            </div>
          ))}
        </div>
      </div>
    </>
  )
}
