import { useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { HoldButton } from '../../shared/HoldButton'
import { Icon } from '../../shared/icons'
import { Popup } from '../../shared/ui'
import { skillsApi, skillsManagedText, type ApiSkillDetail, type ApiSkillScanDetail, type ApiSkillTest } from '../../services/skillsApi'
import { skillUsageText, type Skill } from '../../data/appData'
import { SkillLibraryDialog } from './SkillLibraryDialog'
import { readRefused, useFailText } from './refused'
import { refusalOf } from '../../shared/decisionOffer'

const PATH_OFF = 'Skills are off (VIGIL_SKILLS_PATH is empty). Unset it, or set it to a directory, to save skills.'
// A skill's description reaches every agent's prompt, so saving one is an edit to the agents.
const READ_ONLY = 'Your role can read skills but not save them. Saving one needs a role that can edit workflows and agents.'

/** What the scan section says; null when the skill is not held and was not approved. */
function scanText(scan: ApiSkillScanDetail, canApprove: boolean): string | null {
  const verdict = [scan.recommendation, scan.score != null ? `score ${scan.score}` : null].filter(Boolean).join(', ')
  const release = canApprove
    ? ' Approve anyway releases this version to agents; editing it starts a new scan.'
    : ' Someone who can approve skills can release it anyway.'
  switch (scan.state) {
    case 'pending':
      return 'Held from agents until its scan finishes. Agents can use it once the scan clears it.'
    case 'flagged':
      return `Held from agents: the scan flagged it${verdict ? ` (${verdict})` : ''}. Read the findings below.${release}`
    case 'failed':
      return `Held from agents: the scan could not finish${scan.error ? ` (${scan.error})` : ''}.${release}`
    case 'refused':
      return 'Held from agents: the folder contains a symlink, which is never allowed. Remove the link to have it scanned.'
    case 'approved':
      // approved_by is an account id, not a name; the audit trail names who approved.
      // approved_at is UTC sent without a zone, as the database stores it.
      return `Approved${scan.approved_at ? ` on ${new Date(/(?:[zZ]|[+-]\d\d:?\d\d)$/.test(scan.approved_at) ? scan.approved_at : scan.approved_at + 'Z').toLocaleString()}` : ''}${verdict ? ` (scan: ${verdict})` : ''}. Agents can use this version; editing it starts a new scan.`
    default:
      return null
  }
}

function errMsg(e: unknown): string {
  const r = e as { response?: { data?: { detail?: string } }; message?: string }
  return r?.response?.data?.detail || r?.message || 'Something went wrong'
}

/** `name` null opens a blank editor that builds a new skill; `existingNames` are the skills already loaded. */
export function SkillDrawer({
  name,
  existingNames,
  onClose,
  onSaved,
}: {
  name: string | null
  existingNames: string[]
  onClose: () => void
  onSaved: () => void
}) {
  const creating = name === null
  const { can } = useAuth()
  const failText = useFailText()
  // the routes each control calls; without saving, the skill shows as plain text
  const canWrite = can('post /api/skills')
  const canGenerate = can('post /api/skills/generate')
  const canTest = can('post /api/skills/{name}/test')
  const canApprove = can('post /api/skills/{name}/approve')
  const canUpdateLibrary = can('get /api/skills/{name}/library/latest') && can('post /api/skills/{name}/library/preview') && can('post /api/skills/{name}/library/update')
  const [approving, setApproving] = useState(false)
  const [detail, setDetail] = useState<ApiSkillDetail | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [skillName, setSkillName] = useState(name ?? '')
  const [description, setDescription] = useState('')
  const [body, setBody] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [rootUnset, setRootUnset] = useState(false)
  // Create mode's copy of detail.managed, read off any loaded skill like rootUnset.
  const [rootManaged, setRootManaged] = useState<string | null>(null)
  // The file shown read-only in place of the steps; null is the editable SKILL.md.
  const [openFile, setOpenFile] = useState<string | null>(null)
  // "Test with a sample": null until run; one synchronous request, so only `testing` marks the wait.
  const [testing, setTesting] = useState(false)
  const [test, setTest] = useState<ApiSkillTest | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const panel = useRef<HTMLDivElement>(null)
  const [file, setFile] = useState<{ content?: string; error?: string }>({})
  const [aiText, setAiText] = useState('')
  const [aiBusy, setAiBusy] = useState(false)
  const [aiErr, setAiErr] = useState<string | null>(null)
  // the draft was refused for a missing permission: what was described stays shown with the refusal
  const [aiRefused, setAiRefused] = useState(false)
  // A repo-installed skill's repo commit now, checked when the panel opens; null until known.
  const [latest, setLatest] = useState<string | null>(null)
  const [updating, setUpdating] = useState(false)

  // Popup focuses its panel in its own effect, which runs before this one; autoFocus would lose to it.
  const describeRef = useRef<HTMLTextAreaElement>(null)
  const nameRef = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (creating) (describeRef.current ?? nameRef.current)?.focus()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (name === null) return
    let cancelled = false
    skillsApi
      .get(name)
      .then((loaded) => {
        if (cancelled) return
        setDetail(loaded)
        setSkillName(loaded.name)
        setDescription(loaded.description)
        setBody(loaded.body)
      })
      .catch((e) => {
        if (!cancelled) setLoadError(readRefused(e, 'skills') ?? errMsg(e))
      })
    return () => {
      cancelled = true
    }
  }, [name])

  const source = detail?.source ?? null
  useEffect(() => {
    if (name === null || !source || !canUpdateLibrary) return
    let cancelled = false
    skillsApi
      .latest(name)
      .then((commit) => { if (!cancelled) setLatest(commit) })
      .catch(() => undefined) // the button still works; it just cannot say "new version"
    return () => { cancelled = true }
  }, [name, source, canUpdateLibrary])

  useEffect(() => {
    if (name === null || openFile === null) return
    let cancelled = false
    setFile({})
    skillsApi
      .file(name, openFile)
      .then((r) => { if (!cancelled) setFile({ content: r.content }) })
      .catch((e) => { if (!cancelled) setFile({ error: readRefused(e, 'skill files') ?? errMsg(e) }) })
    return () => { cancelled = true }
  }, [name, openFile])

  // Create mode has no skill of its own to read the flag from; any loaded skill carries it.
  useEffect(() => {
    if (name !== null || existingNames.length === 0) return
    let cancelled = false
    skillsApi
      .get(existingNames[0])
      .then((loaded) => {
        if (cancelled) return
        setRootUnset(!loaded.operator_root_set)
        setRootManaged(loaded.managed ? skillsManagedText(loaded.managed) : null)
      })
      .catch(() => undefined)
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name])

  const managedText = detail?.managed ? skillsManagedText(detail.managed) : rootManaged
  const pathUnset = rootUnset || (detail !== null && !detail.operator_root_set) || managedText !== null
  const canDescribe = creating && canWrite && canGenerate && !pathUnset
  const nameLocked = detail !== null && !detail.bundled
  const needsNewName = detail?.bundled === true && skillName.trim() === detail.name
  // POST /api/skills overwrites an operator skill of the same name, so a taken name is refused here.
  const nameTaken = !nameLocked && !needsNewName && existingNames.includes(skillName.trim())
  const ready = creating || detail !== null
  const saveDisabled = busy || !ready || !canWrite || pathUnset || needsNewName || nameTaken || !skillName.trim() || !description.trim() || !body.trim()

  const save = () => {
    if (saveDisabled) return
    setBusy(true)
    setError(null)
    skillsApi
      .save({
        name: nameLocked && detail ? detail.name : skillName.trim(),
        description: description.trim(),
        body,
        // A built-in is never written to: its folder is copied under the new name.
        // A custom skill sends the version it opened so a stale save is refused.
        ...(detail?.bundled ? { source: detail.name } : detail ? { version: detail.version } : {}),
      })
      .then(onSaved)
      .catch((e) => {
        // a refusal re-reads the person: the fields turn to plain text and keep what was typed
        setError(failText(e, 'save skills'))
        setBusy(false)
      })
  }

  const generate = () => {
    setAiBusy(true)
    setAiErr(null)
    skillsApi
      .generate(aiText.trim())
      .then((d) => {
        setSkillName((typed) => (typed.trim() ? typed : d.name))
        setDescription(d.description)
        setBody(d.body)
      })
      .catch((e) => { setAiRefused(refusalOf(e) === 'permission'); setAiErr(failText(e, 'draft skills')) })
      .finally(() => setAiBusy(false))
  }

  // The modal body scrolls and the panel sits below the fields: bring it into view when a run starts and when it lands.
  useEffect(() => {
    if (testing || test || testError) panel.current?.scrollIntoView?.({ block: 'nearest' })
  }, [testing, test, testError])

  const runTest = () => {
    if (name === null || testing) return
    setTesting(true)
    setTest(null)
    setTestError(null)
    skillsApi
      .test(name)
      .then(setTest)
      .catch((e) => setTestError(failText(e, 'test skills')))
      .finally(() => setTesting(false))
  }

  // A flagged or failed verdict can be released; pending has no verdict yet and refused never can.
  const scan = detail?.scan
  const approvable = canApprove && !!scan?.digest && (scan.state === 'flagged' || scan.state === 'failed')
  const scanLine = scan ? scanText(scan, approvable) : null

  const approveSkill = () => {
    if (!detail || !scan?.digest || approving) return
    setApproving(true)
    setError(null)
    skillsApi
      .approve(detail.name, scan.digest)
      .then(onSaved)
      .catch((e) => {
        setError(failText(e, 'approve skills'))
        setApproving(false)
      })
  }

  const origin = source
    ? `From ${source.label} · commit ${source.commit.slice(0, 7)}`
    : creating || !detail?.bundled ? 'Yours' : 'Built in'
  const behind = source !== null && latest !== null && latest !== source.commit
  const held = scan?.held ? ' · held' : ''
  const subtitle = detail ? `${origin}${held} · version ${detail.version} · ${skillUsageText(detail.reads_7d ?? 0, detail.agents_7d ?? 0)}` : origin
  const err = (text: string) => <span className="text-[12px]" style={{ color: 'var(--crit)' }}>{text}</span>

  return (
    <>
      <Popup open centered onClose={onClose} title={<span className="break-words">{creating ? 'Build a skill' : `Skill · ${name}`}</span>} width={760}>
        <div className="sk-editor flex min-w-0 flex-col gap-4">
          {ready && <span className="vg-side-hint">{subtitle}</span>}
          {loadError && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{loadError}</div>}
          {!ready && !loadError && <p className="text-[13px] text-tx-3">Loading skill…</p>}
          {ready && (
            <>
              {scan && scanLine && (
                <div className="vg-side-field" aria-label="Scan">
                  <span className="vg-skill-files-title">Scan</span>
                  <span className="text-[13px] text-tx-2 leading-[1.5]">{scanLine}</span>
                  {scan.findings.map((f, i) => (
                    <div key={`${f.rule_id}-${i}`} className="vg-skill-result" data-passed={false}>
                      <span className="vg-skill-result-head">
                        <span className="vg-skill-result-mark">{f.severity}</span>
                        <span className="min-w-0 break-words">{f.message}</span>
                      </span>
                      <span className="vg-skill-missing">{f.rule_id}{f.file ? ` · ${f.file}` : ''}</span>
                    </div>
                  ))}
                </div>
              )}
              {!canWrite && <p className="text-[13px] text-tx-2 leading-[1.5]">{READ_ONLY}</p>}
              {canWrite && pathUnset && <p className="text-[13px] text-tx-2 leading-[1.5] break-words">{managedText ?? PATH_OFF}</p>}
              {detail?.bundled && !managedText && (
                <p className="text-[13px] text-tx-2 leading-[1.5]">
                  Saving writes a new skill under the operator root and leaves the bundled directory unchanged.
                </p>
              )}
              {aiRefused && (
                <div className="vg-side-field">
                  <span className="vg-side-label">Describe the skill</span>
                  {aiText.trim() && <span className="text-[13px] text-tx-2 leading-[1.5] break-words whitespace-pre-wrap">{aiText}</span>}
                  <span className="vg-side-err">{aiErr}</span>
                </div>
              )}
              {canDescribe && !aiRefused && (
                <div className="vg-side-field">
                  <label htmlFor="vg-s-describe" className="vg-side-label">Describe the skill</label>
                  <textarea
                    id="vg-s-describe"
                    className="vg-side-input"
                    ref={describeRef}
                    rows={2}
                    value={aiText}
                    placeholder="e.g. Decides whether a reported login from a new country is the user travelling or a stolen account."
                    onChange={(e) => setAiText(e.target.value)}
                  />
                  <span className="vg-side-hint">Vigil drafts the fields below for you to edit, replacing what they hold. Nothing is saved until Save.</span>
                  <div className="flex items-center justify-end gap-2.5">
                    {aiErr && <span className="vg-side-err mr-auto">{aiErr}</span>}
                    <button type="button" className="vg-side-btn small line" disabled={aiBusy || !aiText.trim()} onClick={generate}>
                      <Icon name="sparkle" size={13} />&nbsp;{aiBusy ? 'Generating…' : 'Generate draft'}
                    </button>
                  </div>
                </div>
              )}
              {!canWrite ? (
                <>
                  <div className="vg-side-field">
                    <span className="vg-side-label">Name</span>
                    <span className="mono text-[13px] text-tx break-all">{skillName || '—'}</span>
                  </div>
                  <div className="vg-side-field">
                    <span className="vg-side-label">When to use it</span>
                    <span className="text-[13px] text-tx-2 leading-[1.5] break-words whitespace-pre-wrap">{description || '—'}</span>
                  </div>
                </>
              ) : (<>
              <div className="vg-side-field">
                <label htmlFor="vg-s-name" className="vg-side-label">Name</label>
                <input
                  id="vg-s-name"
                  className="vg-side-input mono"
                  value={skillName}
                  maxLength={64}
                  disabled={nameLocked}
                  autoComplete="off"
                  placeholder={creating ? 'lowercase-with-hyphens' : undefined}
                  ref={nameRef}
                  onChange={(e) => setSkillName(e.target.value)}
                />
                <span className="vg-side-hint">Lower case and hyphens, 64 characters at most</span>
                {nameTaken && err(`A skill named ${skillName.trim()} already exists. Choose another name.`)}
                {needsNewName && <span className="vg-side-hint">Choose a new name. A bundled skill cannot be overwritten.</span>}
              </div>
              <div className="vg-side-field">
                <label htmlFor="vg-s-desc" className="vg-side-label">When to use it</label>
                <textarea
                  id="vg-s-desc"
                  className="vg-side-input"
                  rows={3}
                  maxLength={1024}
                  value={description}
                  readOnly={aiBusy}
                  onChange={(e) => setDescription(e.target.value)}
                />
                <span className="vg-side-hint">Agents read this to decide whether the skill applies (1,024 characters at most)</span>
                {!description.trim() && err('Describe when an agent should use this skill.')}
              </div>
              </>)}
              {openFile === null && !canWrite ? (
                <div className="vg-side-field">
                  <span className="vg-side-label">Steps (SKILL.md)</span>
                  <pre className="vg-side-pre">{body}</pre>
                </div>
              ) : openFile === null ? (
                <div className="vg-side-field">
                  <label htmlFor="vg-s-body" className="vg-side-label">Steps (SKILL.md)</label>
                  <textarea
                    id="vg-s-body"
                    className="vg-side-input mono"
                    rows={9}
                    value={body}
                    readOnly={aiBusy}
                    onChange={(e) => setBody(e.target.value)}
                  />
                  {!body.trim() && err('Add the steps an agent should follow.')}
                </div>
              ) : (
                <div className="vg-side-field">
                  <div className="flex items-center justify-between gap-3">
                    <label htmlFor="vg-s-file" className="vg-side-label mono">
                      <span className="break-all">{openFile}</span>{' '}
                      <span className="whitespace-nowrap">· read-only</span>
                    </label>
                    <button type="button" className="vg-side-btn" onClick={() => setOpenFile(null)}>Back to steps</button>
                  </div>
                  {file.error && err(file.error)}
                  {!file.error && file.content === undefined && <span className="vg-side-hint">Loading file…</span>}
                  {file.content !== undefined && (
                    <textarea id="vg-s-file" className="vg-side-input mono" rows={9} readOnly value={file.content} />
                  )}
                </div>
              )}
              {detail && detail.files.length > 0 && (
                <div className="vg-side-field">
                  <span className="vg-skill-files-title">Files in this skill</span>
                  {detail.files.map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      className="vg-skill-file"
                      aria-current={(openFile ?? 'SKILL.md') === f.path}
                      onClick={() => setOpenFile(f.path === 'SKILL.md' ? null : f.path)}
                    >
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--tx2)" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="M5 4h10l4 4v12H5zM15 4v4h4M8.5 12h7M8.5 15.5h5" />
                      </svg>
                      <span className="min-w-0 break-all">{f.path}</span>
                    </button>
                  ))}
                </div>
              )}
              {(testing || test || testError) && (
                <div ref={panel} className="vg-side-field" role="status" aria-label="Test results">
                  <span className="vg-skill-files-title">Test results</span>
                  {testing && <span className="vg-side-hint vg-skill-wait"><span className="vg-skill-spin" aria-hidden="true" />Running the cases on the chat model…</span>}
                  {testError && err(testError)}
                  {test?.no_cases && <span className="vg-side-hint">This skill has no test cases.</span>}
                  {test && !test.no_cases && (
                    <>
                      <span className="vg-side-hint">
                        {test.results.filter((r) => r.passed).length} of {test.results.length} passed
                        {test.model && <> · {test.model}</>}
                      </span>
                      {test.results.map((r) => (
                        <div key={r.name} className="vg-skill-result" data-passed={r.passed}>
                          <span className="vg-skill-result-head">
                            <span className="vg-skill-result-mark">{r.passed ? 'Pass' : 'Fail'}</span>
                            <span className="min-w-0 break-words">{r.name}</span>
                          </span>
                          {r.missing.length > 0 && (
                            <span className="vg-skill-missing">Missing: {r.missing.join(' · ')}</span>
                          )}
                        </div>
                      ))}
                    </>
                  )}
                </div>
              )}
              {error && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{error}</div>}
              <div className="vg-side-foot">
                {!creating && canTest && (
                  <button type="button" className="vg-side-btn" disabled={testing} onClick={runTest}>
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M9.5 3.5h5M10.5 3.5v6L5.4 18.2a1.6 1.6 0 0 0 1.4 2.3h10.4a1.6 1.6 0 0 0 1.4-2.3l-5.1-8.7v-6" />
                    </svg>
                    {testing ? 'Testing…' : 'Test with a sample'}
                  </button>
                )}
                {source && canUpdateLibrary && (
                  <button type="button" className="vg-side-btn" disabled={managedText !== null} title={managedText ?? undefined} onClick={() => setUpdating(true)}>
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M20 11a8 8 0 1 0-2.3 5.7M20 4.5V11h-6.5" />
                    </svg>
                    {behind ? 'Update library · new version' : 'Update library'}
                  </button>
                )}
                <span className="vg-skill-foot-end">
                  <button type="button" className="vg-side-btn" onClick={onClose}>{canWrite ? 'Cancel' : 'Close'}</button>
                  {approvable && (
                    <HoldButton label={approving ? 'Approving…' : 'Approve anyway'} name={`Approve ${detail?.name}`} disabled={approving} onConfirm={approveSkill} />
                  )}
                  {canWrite && (
                    <button type="button" className="vg-side-btn primary" disabled={saveDisabled} title={managedText ?? undefined} onClick={save}>
                      {busy ? 'Saving…' : creating ? 'Save' : 'Save new version'}
                    </button>
                  )}
                </span>
              </div>
            </>
          )}
        </div>
      </Popup>
      {/* A sibling Popup, so its Escape layer sits above the editor's and closes first */}
      {updating && source && name && (
        <SkillLibraryDialog name={name} label={source.label} onClose={() => setUpdating(false)} onUpdated={onSaved} />
      )}
    </>
  )
}

export function SkillDeleteModal({
  skill,
  onClose,
  onDeleted,
  wholeLibrary = false,
}: {
  skill: Skill
  onClose: () => void
  onDeleted: () => void
  /** Delete the skill's whole library with no choice offered: the library card's own delete. */
  wholeLibrary?: boolean
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Only a skill that came with others from a repo offers the whole library.
  const library = skill.library && skill.library.skills > 1 ? skill.library : null
  const [whole, setWhole] = useState(wholeLibrary && library !== null)

  const del = () => {
    setBusy(true)
    setError(null)
    ;(whole ? skillsApi.deleteLibrary(skill.name) : skillsApi.delete(skill.name))
      .then(onDeleted)
      .catch((e) => { setError(errMsg(e)); setBusy(false) })
  }

  return (
    <Popup open onClose={onClose} title={wholeLibrary && library ? 'Delete library' : 'Delete skill'} width={library ? 560 : 460}>
      <div className="flex flex-col gap-3.5">
        {library && wholeLibrary ? (
          <p className="text-[13px] text-tx-2 leading-[1.5]">Delete all <strong>{library.skills} skills</strong> from <strong>{library.label}</strong>? Vigil stops tracking the repo.</p>
        ) : library ? (
          <>
            <p className="text-[13px] text-tx-2 leading-[1.5]"><strong>{skill.name}</strong> came from <strong>{library.label}</strong>.</p>
            <fieldset className="sk-pick">
              <legend>What to delete</legend>
              <label>
                <input type="radio" name="sk-del" checked={!whole} disabled={busy} onChange={() => setWhole(false)} />
                <span>
                  <b>This skill</b>
                  <span>An update offers it again as new</span>
                </span>
              </label>
              <label>
                <input type="radio" name="sk-del" checked={whole} disabled={busy} onChange={() => setWhole(true)} />
                <span>
                  <b>The whole library</b>
                  <span>{library.skills} {library.skills === 1 ? 'skill' : 'skills'} from {library.label}; Vigil stops tracking the repo</span>
                </span>
              </label>
            </fieldset>
          </>
        ) : (
          <p className="text-[13px] text-tx-2 leading-[1.5]">Delete <strong>{skill.name}</strong>? This removes the skill directory from the operator root.</p>
        )}
        {error && <div className="text-[12.5px]" style={{ color: 'var(--crit)' }}>{error}</div>}
        <div className="flex justify-end gap-2.5 pt-1">
          <button className="btn ghost" onClick={onClose}>Cancel</button>
          <HoldButton label={whole && library ? `Delete ${library.skills} skills` : 'Delete'} disabled={busy} onConfirm={del} />
        </div>
      </div>
    </Popup>
  )
}
