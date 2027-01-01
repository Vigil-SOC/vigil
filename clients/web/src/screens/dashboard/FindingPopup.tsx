/* The embedded VStrike NetworkContextPanel is deliberately not ported: it needs
   the VStrike provider, which isn't mounted under the console shell. */
import { useEffect, useMemo, useRef, useState } from 'react'
import { format } from 'date-fns'
import { Link } from 'react-router-dom'
import { CopyButton } from '../../shared/CopyButton'
import { exclusionsApi, findingsApi, type FindingExclusionRef } from '../../services/api'
import { findingIps } from '../../data/findingIps'
import {
  MAX_EXCLUSION_ENTITY_KEYS,
  findingEntities,
  formatExclusionLabel,
  splitEntityKey,
  todayUtcYmd,
} from '../../data/exclusionEntities'
import { ipRoleLabels } from '../../data/ipRoles'
import { useToast } from '../../shell/toast'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { mapApiFinding, formatFindingScore, rankTechniques, type ApiFinding } from '../../data/mappers'
import { techniqueName } from '../../data/mitre'
import { CauseSelect } from '../../shared/falsePositiveCause'
import { Popup } from '../../shared/ui'
import { stateWord } from '../../shared/findingState'
import { SEND_TO_TRIAGE_FAILED, sendFindingToTriage } from '../../shared/sendToTriage'
import SourceChip from '../../shared/SourceChip'
import { Pseudonym } from '../../shared/PseudonymPivot'
import type { Phase } from '../cases/useCases'
import { parseSourceEvidence } from '../../data/sourceEvidence'
import { SourceEvidenceSection } from './SourceEvidenceSection'
import { ExclusionPreviewBox, useExclusionPreview } from './ExclusionPreviewBox'
import { RuleGuide } from '../../shared/RuleGuide'
import { ruleGuideOf } from '../../shared/ruleGuideOf'
import { apiError } from './useExclusions'

/** core.detections.inventory.catalog.rule_for_finding */
interface DetectionRuleRef {
  resolved: boolean
  reason?: string
  name?: string
  version?: number
  first_seen?: string
  checks?: { runs?: { result?: string } }
}

interface RawFinding extends ApiFinding {
  description?: string
  cluster_id?: string | null
  detection_rule?: DetectionRuleRef | null
  excluded_by?: FindingExclusionRef[]
}

// One line: the rule and version that fired the finding, or why it is unknown.
function RuleLine({ rule }: { rule: DetectionRuleRef }) {
  if (!rule.resolved) return <span style={{ color: 'var(--tx-2)' }}>Unknown: {rule.reason}</span>
  const seen = rule.first_seen ? new Date(rule.first_seen) : null
  const runs = rule.checks?.runs?.result
  return (
    <span>
      {rule.name} <span className="mono">v{rule.version}</span>
      <span style={{ color: 'var(--tx-2)' }}>
        {seen && !Number.isNaN(seen.getTime()) && <> · first seen {format(seen, 'MMM d, HH:mm')}</>}
        {' · '}Runs {runs ?? 'unchecked'}
      </span>
    </span>
  )
}

export default function FindingPopup({
  id,
  onClose,
  onChanged,
}: {
  id: string | null
  onClose: () => void
  onChanged?: () => void
}) {
  const [raw, setRaw] = useState<RawFinding | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [error, setError] = useState<string | null>(null)
  const [refused, setRefused] = useState(false)
  const [loadAttempt, setLoadAttempt] = useState(0)

  const [acting, setActing] = useState(false)
  const [cause, setCause] = useState('')
  const [dismissError, setDismissError] = useState<string | null>(null)
  const [triageNote, setTriageNote] = useState<string | null>(null)
  const [triageError, setTriageError] = useState<string | null>(null)
  const [triaging, setTriaging] = useState(false)
  // the finding the triage note belongs to; a reply for any other finding is dropped
  const triageFor = useRef<string | null>(null)

  // excluding an address or entity combination from here, while looking at the finding
  const { notify } = useToast()
  // each action is offered only when the server would take it (a hidden-identity role reads, #6994)
  const { can, refreshUser } = useAuth()
  // A refused action re-reads permissions, so the control goes; the typed reason and chosen cause stay.
  const refusedAs = (e: unknown, text: string): string | null => {
    if (refusalOf(e) !== 'permission') return null
    void refreshUser()
    return text
  }
  const canDismiss = can('post /api/findings/{finding_id}/noise') && can('delete /api/findings/{finding_id}/noise')
  const canExclude = can('post /api/exclusions')
  const canTriage = can('post /api/findings/{finding_id}/intake')

  const [excludeIp, setExcludeIp] = useState<string | null>(null)
  const [excludeReason, setExcludeReason] = useState('')
  const [excludeExpiresAt, setExcludeExpiresAt] = useState('')
  const [excluding, setExcluding] = useState(false)
  const [excludeError, setExcludeError] = useState<string | null>(null)
  const [justExcluded, setJustExcluded] = useState<Set<string>>(new Set())

  const [comboOpen, setComboOpen] = useState(false)
  const [comboSelected, setComboSelected] = useState<string[]>([])
  const [comboReason, setComboReason] = useState('')
  const [comboExpiresAt, setComboExpiresAt] = useState('')
  const [comboBusy, setComboBusy] = useState(false)
  const [comboError, setComboError] = useState<string | null>(null)

  useEffect(() => {
    if (!id) return
    let cancelled = false
    setPhase('loading')
    setError(null)
    setRaw(null)
    triageFor.current = id
    setTriageNote(null)
    setTriageError(null)
    setExcludeIp(null)
    setExcludeReason('')
    setExcludeExpiresAt('')
    setExcluding(false)
    setExcludeError(null)
    setJustExcluded(new Set())
    setComboOpen(false)
    setComboSelected([])
    setComboReason('')
    setComboExpiresAt('')
    setComboBusy(false)
    setComboError(null)
    setDismissError(null)
    setCause('')
    findingsApi
      .getById(id)
      .then((res) => {
        if (cancelled) return
        const data = res.data as RawFinding
        setRaw(data)
        setPhase('ready')
      })
      .catch((e) => {
        if (cancelled) return
        const code = (e as { code?: string })?.code
        setRefused(refusalOf(e) === 'permission')
        setError(
          code === 'ECONNABORTED'
            ? 'The local Vigil API did not respond. It may be restarting.'
            : (e as { message?: string })?.message || 'Failed to load finding',
        )
        setPhase('error')
      })
    return () => {
      cancelled = true
    }
  }, [id, loadAttempt])

  const refreshFinding = (target: string) => {
    findingsApi
      .getById(target)
      .then((res) => {
        if (triageFor.current === target) setRaw(res.data as RawFinding)
      })
      .catch(() => {
        // Leave current finding visible if the follow-up read fails.
      })
  }

  const ipPreviewKeys = useMemo(
    () => (excludeIp ? [`ip:${excludeIp.replace(/^\[|\]$/g, '')}`] : []),
    [excludeIp],
  )
  const ipPreview = useExclusionPreview(ipPreviewKeys, Boolean(excludeIp && canExclude))
  const comboPreview = useExclusionPreview(comboSelected, Boolean(comboOpen && canExclude))

  const submitExclusion = () => {
    if (!id || !excludeIp || !excludeReason.trim()) return
    const target = id
    const cleanIp = excludeIp.replace(/^\[|\]$/g, '')
    setExcluding(true)
    setExcludeError(null)
    exclusionsApi
      .create({
        entity_keys: [`ip:${cleanIp}`],
        reason: excludeReason.trim(),
        origin: 'finding',
        origin_ref: target,
        ...(excludeExpiresAt ? { expires_at: excludeExpiresAt } : {}),
      })
      .then((res) => {
        const label = formatExclusionLabel(res.data)
        notify('ok', `Excluded ${label}. Findings naming it are hidden from the queue.`)
        if (triageFor.current === target) {
          setJustExcluded((prev) => new Set(prev).add(cleanIp.toLowerCase()).add(label.toLowerCase()))
          setExcludeIp(null)
          setExcludeReason('')
          setExcludeExpiresAt('')
          refreshFinding(target)
        }
        onChanged?.()
      })
      .catch((e) => {
        if (triageFor.current === target) {
          setExcludeError(
            refusedAs(e, 'Your role can no longer exclude addresses.') ??
              apiError(e, 'Could not exclude this address'),
          )
        }
      })
      .finally(() => {
        if (triageFor.current === target) setExcluding(false)
      })
  }

  const submitCombo = () => {
    if (!id || comboSelected.length < 2 || comboSelected.length > MAX_EXCLUSION_ENTITY_KEYS || !comboReason.trim()) {
      return
    }
    const target = id
    setComboBusy(true)
    setComboError(null)
    exclusionsApi
      .create({
        entity_keys: comboSelected,
        reason: comboReason.trim(),
        origin: 'finding',
        origin_ref: target,
        ...(comboExpiresAt ? { expires_at: comboExpiresAt } : {}),
      })
      .then((res) => {
        notify('ok', `Excluded ${formatExclusionLabel(res.data)}. Matching findings are hidden from the queue.`)
        if (triageFor.current === target) {
          setComboOpen(false)
          setComboSelected([])
          setComboReason('')
          setComboExpiresAt('')
          refreshFinding(target)
        }
        onChanged?.()
      })
      .catch((e) => {
        if (triageFor.current === target) {
          setComboError(
            refusedAs(e, 'Your role can no longer add exclusions.') ??
              apiError(e, 'Could not add this exclusion'),
          )
        }
      })
      .finally(() => {
        if (triageFor.current === target) setComboBusy(false)
      })
  }

  // Dismiss is the noise mark; the finding is re-read so the Status row shows the state it lands in.
  const dismissed = raw?.terminal_state === 'dismissed'
  const toggleDismiss = () => {
    if (!id || acting) return
    const target = id
    setActing(true)
    setDismissError(null)
    ;(dismissed ? findingsApi.clearNoise(target) : findingsApi.markNoise(target, cause || undefined))
      .then(() => findingsApi.getById(target))
      .then((res) => {
        if (triageFor.current === target) setRaw(res.data as RawFinding)
        onChanged?.()
      })
      .catch((e) => {
        if (triageFor.current === target) setDismissError(refusedAs(e, 'Your role can no longer dismiss findings.') ?? (dismissed ? 'Couldn’t undo the dismissal' : 'Couldn’t dismiss this finding'))
      })
      .finally(() => setActing(false))
  }

  const sendToTriage = () => {
    if (!id || triaging) return
    const target = id
    setTriaging(true)
    setTriageNote(null)
    setTriageError(null)
    sendFindingToTriage(target)
      .then(note => { if (triageFor.current === target) setTriageNote(note) })
      .catch((e) => { if (triageFor.current === target) setTriageError(refusedAs(e, 'Your role can no longer send findings to triage.') ?? SEND_TO_TRIAGE_FAILED) })
      .finally(() => setTriaging(false))
  }

  const f = raw ? mapApiFinding(raw) : null
  const preds = rankTechniques(raw?.mitre_predictions)
  const ec = raw?.entity_context || {}
  const sourceEvidence = parseSourceEvidence(ec.source_evidence)
  const guide = ruleGuideOf((ec as Record<string, unknown>).rule_guide)
  const ips = findingIps(ec)
  const ipRoles = ipRoleLabels(ec)
  const candidates = useMemo(() => findingEntities(raw?.entity_context), [raw?.entity_context])
  const excludedSet = new Set((raw?.excluded_ips ?? []).map((ip) => ip.toLowerCase()))
  const excludedBy = raw?.excluded_by ?? []
  const canCombo = canExclude && candidates.length >= 2

  const openCombo = () => {
    setComboSelected(candidates.slice(0, 2).map((c) => c.key))
    setComboReason('')
    setComboExpiresAt('')
    setComboError(null)
    setComboOpen(true)
  }

  const toggleComboKey = (key: string) => {
    setComboError(null)
    setComboSelected((prev) => {
      if (prev.includes(key)) return prev.filter((k) => k !== key)
      if (prev.length >= MAX_EXCLUSION_ENTITY_KEYS) return prev
      return [...prev, key]
    })
  }

  const title =
    phase === 'ready' && f ? (
      <span className="fp-title">
        <span className={`sev ${f.sev.toLowerCase()}`}><span className="dot" />{f.sev}</span>
        <span className="mono fp-id">{id}</span>
        {id && <CopyButton text={id} label="finding id" />}
      </span>
    ) : (
      id || 'Finding'
    )

  return (
    <Popup open={id !== null} onClose={onClose} title={title} width={640}>
      {phase === 'loading' && (
        <div className="fp-ai-progress muted flex items-center gap-2" aria-live="polite">
          <span className="spin" aria-hidden="true" />
          <span>Loading finding details…</span>
        </div>
      )}
      {phase === 'error' && refused && <div className="muted">Finding not shown: your role can’t read findings.</div>}
      {phase === 'error' && !refused && (
        <div className="muted">
          Couldn’t load finding: {error}{' '}
          <button className="btn ghost" onClick={() => setLoadAttempt((attempt) => attempt + 1)}>
            Retry
          </button>
        </div>
      )}
      {phase === 'ready' && f && raw && (
        <>
          <div className="kv-grid fp-grid">
            <span className="k">Source</span><span className="v"><SourceChip source={f.src} /></span>
            {raw.detection_rule && (
              <><span className="k">Rule</span><span className="v"><RuleLine rule={raw.detection_rule} /></span></>
            )}
            <span className="k">Host</span><span className="v mono"><Pseudonym value={f.host} findingId={f.id} /></span>
            <span className="k">User</span><span className="v mono"><Pseudonym value={f.user} findingId={f.id} /></span>
            <span className="k">Time</span><span className="v">{f.time}</span>
            {typeof f.score === 'number' && (
              <><span className="k">Score</span><span className="v mono">{formatFindingScore(f.score)}</span></>
            )}
            <span className="k" style={{ alignSelf: 'center' }}>Status</span>
            <span className="v flex items-center gap-2 flex-wrap">
              {raw.case_id && !raw.case_restricted && stateWord(raw.terminal_state, raw.case_id).startsWith('Case ') ? (
                <Link className="underline" to={`/cases?case=${encodeURIComponent(raw.case_id)}`}>
                  {stateWord(raw.terminal_state, raw.case_id)}
                </Link>
              ) : (
                <span>{stateWord(raw.terminal_state, raw.case_id, raw.case_restricted)}</span>
              )}
              {canDismiss && !dismissed && <CauseSelect value={cause} onSelect={setCause} />}
              {canDismiss && (
                <button type="button" className="btn ghost" onClick={toggleDismiss} disabled={acting}>
                  {dismissed ? 'Undo' : 'Dismiss'}
                </button>
              )}
            </span>
          </div>
          {dismissError && <div className="field-hint err" role="alert" style={{ marginTop: 6 }}>{dismissError}</div>}

          {raw.description && (
            <div className="modal-section">
              <h4>Description</h4>
              <p style={{ fontSize: 13, color: 'var(--tx-2)', margin: 0, lineHeight: 1.5 }}>{raw.description}</p>
            </div>
          )}

          {preds.length > 0 && (
            <div className="modal-section">
              <h4>MITRE predictions</h4>
              <div className="fp-preds">
                {preds.map(([tid, c]) => (
                  <div className="fp-pred" key={tid}>
                    <span className="tag">{tid}</span>
                    <span className="fp-pred-name">{techniqueName(tid)}</span>
                    {c !== null && (
                      <>
                        <span className="fp-pred-bar"><i style={{ width: `${Math.round(c * 100)}%` }} /></span>
                        <span className="mono fp-pred-pct">{Math.round(c * 100)}%</span>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {!!(ec.hostnames?.length || ec.usernames?.length) && (
            <div className="modal-section">
              <h4>Entities</h4>
              <div className="fp-entities">
                {ec.hostnames?.length ? (
                  <div className="fp-ent-row"><span className="fp-ent-lab">Hosts</span><div className="fp-chips">{ec.hostnames.map((h) => <span className="chip mono" key={h}><Pseudonym value={h} findingId={f.id} /></span>)}</div></div>
                ) : null}
                {ec.usernames?.length ? (
                  <div className="fp-ent-row"><span className="fp-ent-lab">Users</span><div className="fp-chips">{ec.usernames.map((u) => <span className="chip mono" key={u}><Pseudonym value={u} findingId={f.id} /></span>)}</div></div>
                ) : null}
              </div>
            </div>
          )}

          {ips.length > 0 && (
            <div className="modal-section">
              <h4>IP addresses</h4>
              <ul className="fp-ips">
                {ips.map((ip) => {
                  const excluded = excludedSet.has(ip.toLowerCase()) || justExcluded.has(ip.toLowerCase())
                  return (
                    <li key={ip} className="fp-ip">
                      <span className="chip mono"><Pseudonym value={ip} findingId={f.id} /></span>
                      {ipRoles.get(ip.toLowerCase()) && <span className="fp-ip-role mono">{ipRoles.get(ip.toLowerCase())}</span>}
                      {excluded ? (
                        <span className="tag excluded-tag" title="Findings naming this address are hidden from the queue">excluded</span>
                      ) : (
                        canExclude && excludeIp !== ip && (
                          <button
                            className="btn ghost fp-ip-exclude"
                            onClick={() => {
                              setExcludeIp(ip)
                              setExcludeReason('')
                              setExcludeExpiresAt('')
                              setExcludeError(null)
                            }}
                            title="Hide findings naming this address from every analyst's queue"
                          >
                            Exclude
                          </button>
                        )
                      )}
                      {excludeIp === ip && (
                        <div className="fp-ip-form-wrap">
                          <form
                            className="fp-ip-form"
                            onSubmit={(e) => { e.preventDefault(); submitExclusion() }}
                          >
                            <input
                              className="field-input"
                              aria-label={`Reason for excluding ${ip}`}
                              placeholder="Why exclude it? (required)"
                              value={excludeReason}
                              maxLength={2000}
                              autoFocus
                              onChange={(e) => setExcludeReason(e.target.value)}
                            />
                            <label className="exclusions-date-wrap">
                              <span className="muted">End date (UTC)</span>
                              <input
                                className="field-input exclusions-date"
                                type="date"
                                aria-label="End date (UTC, optional)"
                                min={todayUtcYmd()}
                                value={excludeExpiresAt}
                                onChange={(e) => setExcludeExpiresAt(e.target.value)}
                              />
                            </label>
                            <button className="btn primary" type="submit" disabled={excluding || !excludeReason.trim()}>
                              {excluding ? 'Excluding…' : 'Exclude'}
                            </button>
                            <button className="btn ghost" type="button" onClick={() => setExcludeIp(null)} disabled={excluding}>
                              Cancel
                            </button>
                          </form>
                          <ExclusionPreviewBox preview={ipPreview} onNavigateCase={onClose} />
                        </div>
                      )}
                    </li>
                  )
                })}
              </ul>
              {excludeError && <div className="field-hint err" role="alert">{excludeError}</div>}
              {canExclude && (
                <p className="fp-ip-note muted">
                  Excluding hides matching findings from every analyst’s queue. Vigil keeps ingesting and storing them,
                  and removing the exclusion (Findings → Exclusions) brings them back unchanged.
                </p>
              )}
            </div>
          )}

          {(excludedBy.length > 0 || canCombo) && (
            <div className="modal-section">
              <div className="fp-excl-head">
                <h4>Exclusions</h4>
                {canCombo && !comboOpen && (
                  <button
                    type="button"
                    className="btn ghost fp-ip-exclude"
                    onClick={openCombo}
                  >
                    Exclude combination
                  </button>
                )}
              </div>

              {excludedBy.length > 0 && (
                <ul className="fp-excl-list">
                  {excludedBy.map((ex) => (
                    <li key={ex.exclusion_id} className="fp-excl-row">
                      <span className="tag excluded-tag">excluded</span>
                      <div className="fp-chips">
                        {(ex.entity_keys ?? []).map((key) => {
                          const { type, value } = splitEntityKey(key)
                          return (
                            <span key={key} className="chip mono excl-row-chip">
                              <span className="excl-key-text">
                                {type && <span className="excl-key-type">{type}:</span>}
                                <Pseudonym value={value} findingId={f.id} />
                              </span>
                            </span>
                          )
                        })}
                      </div>
                    </li>
                  ))}
                </ul>
              )}

              {comboOpen && (
                <form
                  className="fp-combo-form"
                  onSubmit={(e) => { e.preventDefault(); submitCombo() }}
                >
                  <div className="muted fp-combo-hint">
                    Select 2–{MAX_EXCLUSION_ENTITY_KEYS} entities from this finding to exclude together.
                  </div>
                  <div className="fp-combo-picks">
                    {candidates.map((c) => {
                      const checked = comboSelected.includes(c.key)
                      const disabled = !checked && comboSelected.length >= MAX_EXCLUSION_ENTITY_KEYS
                      return (
                        <label
                          key={c.key}
                          className={`chip mono fp-combo-pick${checked ? ' selected' : ''}${disabled ? ' disabled' : ''}`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={disabled}
                            onChange={() => toggleComboKey(c.key)}
                          />
                          <span className="excl-key-text">
                            <span className="excl-key-type">{c.type}:</span>
                            {c.value}
                          </span>
                        </label>
                      )
                    })}
                  </div>
                  {comboSelected.length < 2 && (
                    <div className="field-hint">Select at least 2 entities to exclude a combination.</div>
                  )}
                  <div className="fp-ip-form">
                    <input
                      className="field-input"
                      aria-label="Reason for excluding combination"
                      placeholder="Why exclude this combination? (required)"
                      value={comboReason}
                      maxLength={2000}
                      onChange={(e) => setComboReason(e.target.value)}
                    />
                    <label className="exclusions-date-wrap">
                      <span className="muted">End date (UTC)</span>
                      <input
                        className="field-input exclusions-date"
                        type="date"
                        aria-label="End date (UTC, optional)"
                        min={todayUtcYmd()}
                        value={comboExpiresAt}
                        onChange={(e) => setComboExpiresAt(e.target.value)}
                      />
                    </label>
                  </div>
                  <ExclusionPreviewBox preview={comboPreview} onNavigateCase={onClose} />
                  {comboError && <div className="field-hint err" role="alert">{comboError}</div>}
                  <div className="fp-combo-actions">
                    <button
                      className="btn primary"
                      type="submit"
                      disabled={comboBusy || comboSelected.length < 2 || !comboReason.trim()}
                    >
                      {comboBusy ? 'Excluding…' : 'Exclude'}
                    </button>
                    <button
                      className="btn ghost"
                      type="button"
                      disabled={comboBusy}
                      onClick={() => setComboOpen(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}

          <SourceEvidenceSection evidence={sourceEvidence} />

          {guide && (
            <div className="modal-section">
              <RuleGuide guide={guide} />
            </div>
          )}

          {/* actions */}
          {canTriage && (
            <div className="fp-actions">
              <button className="btn ghost" onClick={sendToTriage} disabled={triaging}>Send to triage</button>
            </div>
          )}
          {triageNote && <div className="field-hint" style={{ marginTop: 10 }}>{triageNote}</div>}
          {triageError && <div className="field-hint err" role="alert" style={{ marginTop: 10 }}>{triageError}</div>}
        </>
      )}
    </Popup>
  )
}
