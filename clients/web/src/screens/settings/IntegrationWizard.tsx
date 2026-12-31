import { LinearSettings, type LinearChecks } from './LinearSettings'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Icon } from '../../shared/icons'
import { LevelBadge, type Level } from '../../shared/LevelBadge'
import { configApi, federationApi, type IntegrationTestResult } from '../../services/api'
import { Field, NumberInput, OverlayPortal, PasswordInput, SecretTextArea, Select, TextInput, ToggleRow } from '../../shared/ui'
import { Banner, extractApiError } from '../../shared/formKit'
import { useWriteFailure } from './access'
import { healthId, relativeTime, type LastTest } from './integrationHealth'
import { LABEL_RULE, isServerless, validLabel } from './integrationsData'
import {
  SECTION_LABELS,
  configToSave,
  fieldValue,
  fieldValueError,
  fieldsWithProxy,
  shownFields,
  type IntegrationField,
  type IntegrationMetadata,
} from '../../config/integrationSchema'

interface Props {
  integration: IntegrationMetadata
  existingConfig?: Record<string, unknown>
  // Per-field {secretField: isSet} from the backend — booleans only, no values.
  secretsSet?: Record<string, boolean>
  onClose: () => void
  onSave: (id: string, config: Record<string, unknown>) => Promise<void>
  // drawer header: the stored last test, and the category line under the name
  linearChecks?: LinearChecks
  onLinearCheck?: (checks: LinearChecks) => void
  lastTest?: LastTest
  // the Connected table's health for this integration, so the two never disagree
  health?: Level
  category?: string
  // a test ran in the drawer: the parent refreshes its health read
  onTested?: () => void
  // adding another instance of `integration` (#5353): asks for a label, saved as <id>-<label>
  newInstance?: boolean
  // saved integration ids: a new instance's id must not be one (a save would edit it instead)
  savedIds?: string[]
  // a saved integration's drawer: whether it offers another instance, and why not
  instancesAllowed?: { allowed: boolean; reason?: string | null }
  onAddAnother?: () => void
  // integrations/<id>.md that manages it in declared mode (#5812)
  managedBy?: string
}

const STEPS = ['Add connection', 'Verify a read', 'Collect alerts', 'Automatic investigations'] as const
// Collect alerts and Automatic investigations only mean something for a tool Alert
// collection can pull alerts from; every other integration stops at Verify a read.
const READ_ONLY_STEPS = STEPS.slice(0, 2)

type Probe =
  | { state: 'idle' }
  | { state: 'running' }
  | { state: 'done'; result: IntegrationTestResult }
  | { state: 'error'; message: string; notConfigured?: boolean }

export default function IntegrationWizard({
  integration,
  existingConfig = {},
  secretsSet = {},
  onClose,
  onSave,
  linearChecks,
  onLinearCheck,
  lastTest,
  health,
  category,
  onTested,
  newInstance = false,
  savedIds = [],
  instancesAllowed,
  onAddAnother,
  managedBy,
}: Props) {
  const [label, setLabel] = useState('')
  // the server's refusal of the label (a collision, the base not connected, a long tool name)
  const [labelRefused, setLabelRefused] = useState<string | null>(null)
  const [instanceSaved, setInstanceSaved] = useState(false)
  const id = newInstance ? `${integration.id}-${label}` : integration.id
  const labelError =
    !newInstance || instanceSaved
      ? null
      : labelRefused ??
        (label && !validLabel(label) ? `Not a valid label: ${LABEL_RULE}` : savedIds.includes(id) ? `${id} already exists; choose another label.` : null)
  const [config, setConfig] = useState<Record<string, unknown>>(existingConfig)
  const [saving, setSaving] = useState(false)
  const writeFailure = useWriteFailure()
  // a save refused for a missing permission: the typed settings stay, with no Save to retry
  const [lostAccess, setLostAccess] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [proxyOpen, setProxyOpen] = useState(false)
  const [step, setStep] = useState(0)
  // what is stored: the test reads it, so Verify opens only while the form matches
  const [saved, setSaved] = useState<Record<string, unknown>>(existingConfig)
  const [probe, setProbe] = useState<Probe>({ state: 'idle' })
  const [tested, setTested] = useState<LastTest | undefined>(lastTest)
  // Whether Alert collection lists this integration as a source; until it answers
  // the drawer shows the first two steps, and a failed read keeps all four.
  const [collectable, setCollectable] = useState(false)
  useEffect(() => {
    let live = true
    federationApi.listSources().then(
      (r) => live && setCollectable((r.data.sources || []).some((s) => healthId(s.source_id) === integration.id)),
      () => live && setCollectable(true),
    )
    return () => {
      live = false
    }
  }, [integration.id])
  const steps = collectable ? STEPS : READ_ONLY_STEPS

  // a test run here is stored; once the parent has re-read it, show what it read
  useEffect(() => {
    if (lastTest) setTested(lastTest)
  }, [lastTest])

  const allFields = useMemo(() => fieldsWithProxy(integration), [integration])
  // only those each showWhen shows: a hidden field is neither required nor sent
  const fields = shownFields(allFields, config, secretsSet)
  const mainFields = fields.filter((f) => !f.section)
  const sections: Record<string, IntegrationField[]> = {}
  for (const f of fields) if (f.section) (sections[f.section] ??= []).push(f)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const set = (name: string, val: unknown) => setConfig((c) => ({ ...c, [name]: val }))

  // A served field the save checks asks the server's own rule (the draft check), live and before saving.
  type Refused = { field: string | null; reason: string; detail: string } | null
  const [refused, setRefused] = useState<Refused>(null)
  const askServer = allFields.some((f) => f.serverChecked)
  const checkId = newInstance && !validLabel(label) ? integration.id : id
  const checkDraft = (draft: Record<string, unknown>): Promise<Refused> =>
    configApi.checkIntegrationDraft(checkId, draft).then(({ data }) => data.refusal, () => null)
  const draftKey = JSON.stringify(configToSave(allFields, config, secretsSet))
  useEffect(() => {
    if (!askServer) return
    let live = true
    const t = setTimeout(() => void checkDraft(JSON.parse(draftKey)).then((r) => live && setRefused(r)), 400)
    return () => {
      live = false
      clearTimeout(t)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [askServer, draftKey, checkId])
  const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}`
  const errorOf = (f: IntegrationField, value: unknown) =>
    fieldValueError(f, value) ?? (refused?.field === f.name ? sentence(refused.reason) : null)

  const renderField = (f: IntegrationField) => {
    const value = fieldValue(f, config, secretsSet) ?? ''
    if (f.type === 'boolean') {
      return (
        <ToggleRow key={f.name} label={f.label} hint={f.helpText} checked={Boolean(value)} onChange={(v) => set(f.name, v)} />
      )
    }
    if (f.type === 'select') {
      return (
        <Field key={f.name} label={f.label} hint={f.helpText} error={errorOf(f, value)}>
          <Select value={String(value)} options={f.options || []} onSelect={(v) => set(f.name, v)} />
        </Field>
      )
    }
    if (f.type === 'number') {
      return (
        <Field key={f.name} label={f.label} hint={f.helpText} error={errorOf(f, value)}>
          <NumberInput value={value as number} placeholder={f.placeholder} onChange={(e) => set(f.name, parseInt(e.target.value, 10) || 0)} />
        </Field>
      )
    }
    if (f.type === 'password') {
      const saved = secretsSet[f.name] === true
      const Input = f.multiline ? SecretTextArea : PasswordInput
      return (
        <Field key={f.name} label={f.label} hint={f.helpText} error={errorOf(f, value)}>
          <Input
            value={String(value)}
            placeholder={saved ? '•••••••• saved — leave blank to keep' : f.placeholder}
            onChange={(e: { target: { value: string } }) => set(f.name, e.target.value)}
          />
        </Field>
      )
    }
    // a secret-backed text field comes back redacted like a password
    return (
      <Field key={f.name} label={f.label} hint={f.helpText} error={errorOf(f, value)}>
        <TextInput value={String(value)} placeholder={secretsSet[f.name] ? 'saved — leave blank to keep' : f.placeholder} onChange={(e) => set(f.name, e.target.value)} />
      </Field>
    )
  }

  // A stored secret satisfies its required-check (it comes back redacted and is
  // kept when left blank) — key off the per-field "is set" signal, not the value.
  const missingRequired = fields.filter((f) => {
    if (!f.required) return false
    const v = fieldValue(f, config, secretsSet)
    const hasValue = v !== undefined && v !== ''
    return !hasValue && secretsSet[f.name] !== true
  })

  const runTest = async () => {
    if (id === 'linear') return
    setProbe({ state: 'running' })
    try {
      const { data } = await configApi.testIntegration(id)
      setProbe({ state: 'done', result: data })
      // not_testable has no probe to record. not_checked did not run the read,
      // so it is not stored as a pass or a failure.
      if (data.reason !== 'not_testable' && data.reason !== 'not_checked') {
        setTested({ at: new Date().toISOString(), success: data.success, error: data.success ? null : data.message ?? null })
        onTested?.()
      }
    } catch (e) {
      const status = (e as { response?: { status?: number } }).response?.status
      setProbe({ state: 'error', message: extractApiError(e, 'The test could not run'), notConfigured: status === 400 })
    }
  }

  const dirty = JSON.stringify(config) !== JSON.stringify(saved)
  const configured = Object.keys(saved).length > 0 || Object.values(secretsSet).some(Boolean)
  const canVerify = configured && !dirty

  const handleSave = async () => {
    if (newInstance && !instanceSaved && (!validLabel(label) || savedIds.includes(id))) {
      setLabelRefused(labelError ?? `Enter a label: ${LABEL_RULE}`)
      return
    }
    if (missingRequired.length) {
      setError(`Please fill in: ${missingRequired.map((f) => f.label).join(', ')}`)
      return
    }
    // the field already says why, live
    if (fields.some((f) => fieldValueError(f, config[f.name]))) return
    const sent = configToSave(allFields, config, secretsSet)
    setSaving(true)
    setError(null)
    try {
      if (askServer) {
        const r = await checkDraft(sent)
        setRefused(r)
        if (r) {
          // shown in its field when the form has one (its section opened), else above the form
          const at = fields.find((f) => f.name === r.field)
          if (!at) setError(r.detail)
          else if (at.section) setProxyOpen(true)
          return
        }
      }
      await onSave(id, newInstance ? { ...sent, instance_of: integration.id } : sent)
      const clean = { ...sent }
      if (id === 'linear') delete clean.api_key
      setConfig(clean)
      setSaved(clean)
      setInstanceSaved(newInstance)
      setStep(id === 'linear' && sent.api_key && !sent.team_id ? 0 : 1)
      void runTest()
    } catch (e) {
      const status = (e as { response?: { status?: number } }).response?.status
      // a refused instance stores nothing: its reason goes beside the label
      const failure = writeFailure(e, 'Your role can no longer change integrations. What you entered was not saved.', () => extractApiError(e, 'Failed to save configuration'))
      if (failure.refused) {
        setLostAccess(true)
        setError(failure.text)
      } else if (newInstance && !instanceSaved && status === 400) setLabelRefused(extractApiError(e, 'The server refused this label'))
      else setError(failure.text)
    } finally {
      setSaving(false)
    }
  }

  const level: Level =
    health !== undefined ? health : tested?.success === true ? 'good' : tested?.success === false ? 'poor' : null
  const hasSecret = allFields.some((f) => f.type === 'password')
  const lastRead = id === 'linear' ? 'Separate ticketing and agent checks' : tested ? `last read ${relativeTime(tested.at)}` : 'never tested'

  return (
    <OverlayPortal>
      <div className="vg-side-scrim" onMouseDown={onClose}>
        <aside
          className="vg-side-panel"
          role="dialog"
          aria-label={newInstance ? `Add another ${integration.name}` : `Set up ${integration.name}`}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <div className="int-drawer-head">
            <span className="flex flex-col gap-[3px] grow min-w-0">
              <span className="int-drawer-title">
                {newInstance ? `${integration.name} · ${instanceSaved ? label : 'new instance'}` : integration.name}
                <LevelBadge level={level} variant="pill" />
              </span>
              <span className="vg-side-hint">{[category, lastRead].filter(Boolean).join(' · ')}</span>
            </span>
            <button type="button" className="vg-side-close" aria-label="Close" onClick={onClose}>
              <Icon name="close" size={16} />
            </button>
          </div>

          <div className="int-steps" role="tablist" aria-label="Setup steps">
            {steps.map((label, i) => (
              <button
                key={label}
                role="tab"
                aria-selected={step === i}
                className={`int-step${i === 0 && configured && !dirty ? ' done' : ''}`}
                disabled={i === 1 && !canVerify}
                title={i === 1 && !canVerify ? 'Save the connection first' : label}
                onClick={() => {
                  setStep(i)
                  if (i === 1 && probe.state === 'idle') void runTest()
                }}
              >
                <span className="int-step-n">{i === 0 && configured && !dirty ? <Icon name="check2" size={11} /> : i + 1}</span>
                <span>{label}</span>
              </button>
            ))}
          </div>

          {step === 0 && (
            <>
              <p className="text-sm text-tx-3 leading-relaxed">{integration.description}</p>
              {integration.docs_url && (
                <a className="text-xs text-accent-2 inline-flex items-center gap-1 -mt-1" href={integration.docs_url} target="_blank" rel="noreferrer">
                  <Icon name="link" size={12} /> Documentation
                </a>
              )}
              {error && <Banner kind="err">{error}</Banner>}
              {managedBy && (
                <div className="int-sec">
                  <span className="int-sec-h">Managed in the declared directory</span>
                  <span className="int-sec-row">
                    {/* one inline run: the row is a flex container */}
                    <span className="min-w-0 [overflow-wrap:anywhere]">
                      Managed by <span className="mono">{managedBy}</span>. Its switch and the fields the file sets change there; a save here that changes them is refused. Secrets are set here or in the environment.
                    </span>
                  </span>
                </div>
              )}

              {newInstance && (
                <Field label="Label" hint={`Names this instance ${integration.id}-${label || '<label>'}. ${LABEL_RULE}`} error={labelError}>
                  <TextInput
                    value={label}
                    placeholder="contoso"
                    maxLength={12}
                    disabled={instanceSaved}
                    aria-invalid={!!labelError}
                    onChange={(e) => {
                      setLabel(e.target.value)
                      setLabelRefused(null)
                    }}
                  />
                </Field>
              )}

              {mainFields.filter(f => id !== 'linear' || !['workspace_id','team_id','project_id'].includes(f.name)).map(renderField)}
              {id === 'linear' && <LinearSettings keySaved={secretsSet.api_key} config={config} set={set} />}

              {Object.entries(sections).map(([name, secFields]) => (
                <div key={name} className="card card-sq shrink-0">
                  <button
                    className="card-h w-full text-left"
                    style={{ cursor: 'pointer' }}
                    onClick={() => setProxyOpen((o) => !o)}
                  >
                    <h3 className="flex-1">{SECTION_LABELS[name] || name}</h3>
                    <Icon name={proxyOpen ? 'chevD' : 'chevR'} size={15} />
                  </button>
                  {proxyOpen && <div className="card-b flex flex-col gap-3.5">{secFields.map(renderField)}</div>}
                </div>
              ))}

              {instancesAllowed && (
                <div className="int-sec">
                  <span className="int-sec-h">Another instance</span>
                  {instancesAllowed.allowed ? (
                    <>
                      <span className="int-sec-row">Connect a second tenant or account under its own name and credentials{isServerless(integration.id) ? '.' : ' and server.'}</span>
                      <div>
                        <button type="button" className="btn" onClick={onAddAnother} disabled={!onAddAnother}>
                          <Icon name="plus" /> Add another
                        </button>
                      </div>
                    </>
                  ) : (
                    <span className="int-sec-row">{instancesAllowed.reason || 'This integration cannot have another instance.'}</span>
                  )}
                </div>
              )}
            </>
          )}
          {step === 1 && (id === 'linear' ? <LinearSettings config={config} set={set} verify checks={linearChecks} onCheck={onLinearCheck} /> : <VerifyStep probe={probe} onRun={runTest} />)}
          {step === 2 && (
            <StepLink to="/settings?section=alert-collection" label="Open Alert collection">
              Pull alerts from this tool on a schedule so agents can start on them. That is set in Alert collection.
            </StepLink>
          )}
          {step === 3 && (
            <StepLink to="/settings?section=autoinvestigate" label="Open Limits & autonomy">
              Choose whether agents start on new alerts by themselves, and how much they may run and spend. That is set in Limits &amp; autonomy.
            </StepLink>
          )}

          {hasSecret && (
            <div className="int-sec">
              <span className="int-sec-h">Security controls</span>
              <span className="int-sec-row">
                <Icon name="check2" size={13} />
                Secrets are stored encrypted and never shown again; a blank field keeps the saved one.
              </span>
            </div>
          )}

          <div className="vg-side-foot">
            <button type="button" className="vg-side-btn" onClick={onClose} disabled={saving}>
              {step === 0 ? 'Cancel' : 'Close'}
            </button>
            {step === 0 && (
              <button type="button" className="vg-side-btn primary" onClick={handleSave} disabled={saving || lostAccess}>
                {saving ? 'Saving…' : id === 'linear' && config.api_key && !config.team_id ? 'Save API key' : 'Save and verify'}
              </button>
            )}
          </div>
        </aside>
      </div>
    </OverlayPortal>
  )
}

function StepLink({ to, label, children }: { to: string; label: string; children: string }) {
  return (
    <div className="flex flex-col gap-3 items-start">
      <p className="text-[13px] text-tx-2 leading-[1.5]">{children}</p>
      <Link className="btn" to={to}>{label}</Link>
    </div>
  )
}

/** Step 2: POST .../test probes the stored config; one row per MCP server behind the integration. */
function VerifyStep({ probe, onRun }: { probe: Probe; onRun: () => void }) {
  const again = (
    <div>
      <button className="btn" onClick={onRun} disabled={probe.state === 'running'}>
        <Icon name="refresh" /> {probe.state === 'error' || probe.state === 'done' ? 'Run the test again' : 'Run the test'}
      </button>
    </div>
  )
  const note = (text: string) => <p className="text-[13px] text-tx-2 leading-[1.5]">{text}</p>
  if (probe.state === 'idle') return <>{note('Vigil connects to each server behind this integration with the saved settings, then reads from the service with the saved URL and credentials.')}{again}</>
  if (probe.state === 'running') return <p className="text-[13px] text-tx-3" role="status">Running the test…</p>
  if (probe.state === 'error') {
    return (
      <>
        <Banner kind="err">
          {probe.notConfigured ? 'Nothing is saved for this integration yet. Save the connection in step 1, then run the test.' : probe.message}
        </Banner>
        {again}
      </>
    )
  }
  const { result } = probe
  if (result.reason === 'not_testable') return note('This integration has no server Vigil can test.')
  if (result.reason === 'not_checked') return note(result.message || 'not checked: no read-only call exists')
  const servers = result.servers ?? []
  const cred = result.credentials
  const credState = cred?.success === true ? 'pass' : cred?.success === false ? 'fail' : 'skip'
  // A connector integration has no servers; its message says what was checked.
  return (
    <>
      {servers.length > 0 && note('Vigil connects to each server behind this integration with the saved settings, then reads from the service with the saved URL and credentials.')}
      {servers.length === 0 && !cred && result.reason !== 'not_checked' && <Banner kind={result.success ? 'ok' : 'err'}>{result.message || 'Nothing was tested.'}</Banner>}
      {servers.length === 0 && !cred && result.reason === 'not_checked' && note(result.message || 'Not checked.')}
      {servers.map((sv) => (
        <div key={sv.name} className={`int-probe ${sv.success ? 'pass' : 'fail'}`}>
          <span className="int-probe-ic"><Icon name={sv.success ? 'check2' : 'close'} size={15} /></span>
          <span className="int-probe-name">{sv.name}</span>
          <span className="int-probe-detail" style={sv.success ? { color: 'var(--tx2)' } : undefined}>
            {sv.success ? 'Connected' : [sv.error, sv.missing_credentials?.length ? `Missing ${sv.missing_credentials.join(', ')}` : ''].filter(Boolean).join(' · ') || 'Failed'}
          </span>
        </div>
      ))}
      {cred && (
        <div className={`int-probe ${credState}`}>
          <span className="int-probe-ic"><Icon name={cred.success === true ? 'check2' : cred.success === false ? 'close' : 'info'} size={15} /></span>
          <span className="int-probe-name">Saved URL and credentials</span>
          <span className="int-probe-detail" style={cred.success === false ? undefined : { color: 'var(--tx2)' }}>
            {/* A pass says what was read (Security Lake's regions, a workspace), so show it too. */}
            {cred.message || (cred.success === true ? 'Accepted' : cred.success === false ? 'Failed' : 'Not checked')}
          </span>
        </div>
      )}
      {again}
    </>
  )
}
