import { useState } from 'react'
import { Icon } from '../../shared/icons'
import { EmptyState, Field, Popup, Select, SettingsCard, TextInput, Toggle, ToggleRow } from '../../shared/ui'
import { useDetectionRules, type AddSourcePayload, type DetectionSource } from './useSettings'
import type { SectionProps } from './types'
import { RuleLibraryDialog } from '../detections/RuleLibraryDialogs'
import { FORMAT_OPTIONS } from '../detections/ruleFormats'
import { stepUpDetailOf } from '../../services/stepUp'
import { useAuth } from '../../contexts/AuthContext'
import { AccessNote, CHANGES_RULES, useWriteFailure } from './access'

// Show a repo as host/path, the way the board does; local sources keep their path.
const whereOf = (url: string) => url.replace(/^https?:\/\//, '').replace(/\.git$/, '')

// Formats arrive as free-form strings: the short name of a known one, else the raw id.
const formatName = (format: string) =>
  FORMAT_OPTIONS.find((o) => o.value === format)?.label.replace(/ \(.*\)$/, '') ?? format

// Settings adds local directories only: a git repo is imported as a rule library.
const EMPTY_SOURCE: AddSourcePayload = {
  name: '',
  source_type: 'local',
  format: 'sigma',
  path: '',
  subdirectory: '',
  story_subdirectory: '',
}

const fmtNum = (n: number) => n.toLocaleString()

// Formats whose overlay rules Vigil offers to a customer git repo by pull request: a
// Falco, Tetragon or SecLang copy from shadow, as its sensor or web edge must run it to observe.
const DEPLOY_FORMATS = ['splunk', 'elastic', 'falco', 'tetragon', 'seclang']
// A runtime rule must be on its sensor or edge to observe: its PR opens in shadow.
const RUNTIME_FORMATS = ['falco', 'tetragon', 'seclang']
const whenDeployed = (fmt: string) => (RUNTIME_FORMATS.includes(fmt) ? 'enters shadow' : 'goes live')
const deployable = (s: DetectionSource) => s.type === 'git' && DEPLOY_FORMATS.includes(s.format)

// Why a row can't be a deploy target at all; '' when it can.
const notDeployable = (s: DetectionSource) =>
  !DEPLOY_FORMATS.includes(s.format)
    ? `${formatName(s.format)} rules can't be a deploy target; only Splunk, Elastic, Falco, Tetragon and SecLang rules are deployed.`
    : s.type !== 'git'
      ? "A local folder can't be a deploy target; Vigil opens pull requests, so it needs a git repo."
      : ''

// Why a deploy target of this format can't be turned on: another source already is one.
const targetTaken = (format: string, other: DetectionSource | undefined) =>
  other ? `${other.name} is already the ${formatName(format)} deploy target; turn it off first.` : ''

// A git URL's host, lowercased: https/ssh URLs and scp-style user@host:path.
const hostOf = (url: string) => {
  const u = url.trim()
  const m = /^[a-z][\w+.-]*:\/\/(?:[^/@]+@)?([^/:]+)/i.exec(u) || /^(?:[^@/]+@)?([^:/]+):/.exec(u)
  return (m?.[1] ?? '').toLowerCase()
}
// Vigil opens deploy pull requests with its GitHub token, so a deploy target is
// github.com, or a host the person says is GitHub Enterprise; the server refuses the rest.
const isGithubCom = (url: string) => hostOf(url) === 'github.com'
// Hosted services that are never GitHub: no GitHub Enterprise mark is offered for them.
const NEVER_GITHUB = ['gitlab.com', 'bitbucket.org', 'dev.azure.com', 'ssh.dev.azure.com', 'codeberg.org', 'gitea.com', 'git.sr.ht']
const neverGithub = (url: string) => NEVER_GITHUB.includes(hostOf(url)) || hostOf(url).endsWith('.visualstudio.com')
const GITHUB_ONLY = 'Only GitHub repos (github.com or GitHub Enterprise) can be deploy targets.'
const notGithub = (url: string) => `${GITHUB_ONLY} ${hostOf(url)} is not GitHub.`

// A deploy target awaiting the person's confirmation.
type PendingTarget = { name: string; url: string; format: string; source: DetectionSource }

export default function DetectionRulesPanel({ notify }: SectionProps) {
  const { sources, stats, phase, error, refused, writesRefused, reload, addSource, removeSource, removeLibrary, updateSource, updateAll, setDeployTarget } =
    useDetectionRules()
  // A rule library (type git) row's Update library and Remove library.
  const [updatingLib, setUpdatingLib] = useState<DetectionSource | null>(null)
  const [confirmLib, setConfirmLib] = useState<DetectionSource | null>(null)
  const [removingLib, setRemovingLib] = useState(false)
  const [updating, setUpdating] = useState<string | null>(null)
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  // each control on the route it calls; Update library reads the library, then imports from it
  const may = {
    add: can('post /api/detection-rules/sources'),
    update: can('post /api/detection-rules/sources/{source_id}/update'),
    updateAll: can('post /api/detection-rules/update-all'),
    remove: can('delete /api/detection-rules/sources/{source_id}'),
    target: can('post /api/detection-rules/sources/{source_id}/deploy-target'),
    library: can('post /api/detection-rules/libraries/read') && can('post /api/detection-rules/libraries/import'),
    removeLibrary: can('delete /api/detection-rules/libraries/{source_id}'),
  }
  const mayAll = Object.values(may).every(Boolean)
  const [addOpen, setAddOpen] = useState(false)
  // an add refused for a missing permission: the dialog keeps what was typed, without Add
  const [addRefused, setAddRefused] = useState<string | null>(null)
  const [form, setForm] = useState<AddSourcePayload>(EMPTY_SOURCE)
  const [saving, setSaving] = useState(false)
  const [confirmDel, setConfirmDel] = useState<DetectionSource | null>(null)
  const [confirmTarget, setConfirmTarget] = useState<PendingTarget | null>(null)
  // In the confirm, for a host other than github.com: the person says it is GitHub Enterprise.
  const [confirmGhe, setConfirmGhe] = useState(false)
  const askTarget = (t: PendingTarget) => {
    setConfirmGhe(!!t.source?.github_enterprise)
    setConfirmTarget(t)
  }

  const title = 'Detection rule sources'
  const desc = 'Rules agents can search and compare against when they explain coverage.'
  if (phase === 'loading' && !stats) { // a reload keeps the table on screen
    return <SettingsCard title={title} desc={desc}><EmptyState compact loading icon="shield" title="Loading detection rules…" /></SettingsCard>
  }
  if (phase === 'error' && refused) {
    return <SettingsCard title={title} desc={desc}><p className="text-sm text-tx-3">Detection rule sources are not shown: your role can’t read them.</p></SettingsCard>
  }
  if (phase === 'error') {
    return (
      <SettingsCard title={title} desc={desc}>
        <EmptyState compact error icon="alert" title="Couldn’t load detection rules" body={error} primary={{ label: 'Retry', onClick: reload, icon: 'refresh' }} />
      </SettingsCard>
    )
  }

  const onUpdateSource = async (id: string) => {
    setUpdating(id)
    try {
      await updateSource(id)
      notify('ok', 'Source updated and MCP server restarted.')
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer update rule sources.', () => (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Failed to update source.').text)
    } finally {
      setUpdating(null)
    }
  }

  const onUpdateAll = async () => {
    setUpdating('all')
    try {
      const results = await updateAll()
      const ok = results.filter((r) => r.success).length
      notify(ok === results.length ? 'ok' : 'err', `Updated ${ok}/${results.length} sources.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer update rule sources.', () => (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Failed to update sources.').text)
    } finally {
      setUpdating(null)
    }
  }

  const onDeployTarget = async (s: DetectionSource, on: boolean, githubEnterprise?: boolean) => {
    setUpdating(`target:${s.id}`)
    try {
      await setDeployTarget(s.id, on, githubEnterprise)
      notify('ok', on ? `${s.name} is the ${formatName(s.format)} deploy target.` : `${s.name} is no longer a deploy target.`)
    } catch (e) {
      notify('err', writeFailure(e, 'Your role can no longer change deploy targets.', () => (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Failed to change the deploy target.').text)
    } finally {
      setUpdating(null)
    }
  }

  const onConfirmTarget = () => {
    if (!confirmTarget) return
    setConfirmTarget(null)
    const ghe = isGithubCom(confirmTarget.url) ? undefined : confirmGhe
    void onDeployTarget(confirmTarget.source, true, ghe)
  }

  const onAdd = async () => {
    setSaving(true)
    try {
      await addSource({
        name: form.name,
        source_type: 'local',
        format: form.format,
        path: form.path,
        subdirectory: form.subdirectory,
        story_subdirectory: form.story_subdirectory,
      })
      notify('ok', `Added source: ${form.name}.`)
      setAddOpen(false)
      setForm(EMPTY_SOURCE)
    } catch (e) {
      const failure = writeFailure(e, 'Your role can no longer add rule sources. What you typed is kept here.', () => (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Failed to add source.')
      if (failure.refused) setAddRefused(failure.text)
      notify('err', failure.text)
    } finally {
      setSaving(false)
    }
  }

  const onDelete = async (deleteFiles: boolean) => {
    if (!confirmDel) return
    try {
      await removeSource(confirmDel.id, deleteFiles)
      notify('ok', 'Source removed.')
      setConfirmDel(null)
    } catch (e) {
      if (stepUpDetailOf(e)) return
      const failure = writeFailure(e, 'Your role can no longer remove rule sources.', () => { const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail; return typeof d === 'string' && d ? d : 'Failed to remove source.' })
      notify('err', failure.text)
      if (failure.refused) setConfirmDel(null)
    }
  }

  const onRemoveLibrary = async () => {
    if (!confirmLib) return
    setRemovingLib(true)
    try {
      await removeLibrary(confirmLib.id)
      notify('ok', `Removed library ${confirmLib.name}.`)
      setConfirmLib(null)
    } catch (e) {
      if (stepUpDetailOf(e)) return
      const failure = writeFailure(e, 'Your role can no longer remove libraries.', 'Failed to remove the library.')
      notify('err', failure.text)
      if (failure.refused) setConfirmLib(null)
    } finally {
      setRemovingLib(false)
    }
  }

  // The source each format already deploys to (at most one per format; the server refuses a second).
  const targetOf = (format: string) => sources.find((s) => s.deploy_target && s.format === format)
  const confirmNeedsGhe = !!confirmTarget && !isGithubCom(confirmTarget.url)
  const addValid = !!form.name && !!form.path

  return (
    <>
      <SettingsCard
        title={title}
        desc={desc}
        actions={
          <>
            <button className="btn ghost" onClick={reload}><Icon name="refresh" /> Refresh</button>
            {may.updateAll && (
              <button className="btn ghost" onClick={onUpdateAll} disabled={!!updating || !!writesRefused}>
                <Icon name="download" /> {updating === 'all' ? 'Updating…' : 'Update All'}
              </button>
            )}
            {may.add && <button className="btn ghost" disabled={!!writesRefused} onClick={() => { setAddRefused(null); setAddOpen(true) }}><Icon name="plus" /> Add source</button>}
          </>
        }
      >
        {writesRefused && (may.add || may.update || may.updateAll || may.library) && (
          <div className="settings-banner warn mb-3" role="status"><Icon name="alert" size={14} /><span>{writesRefused}</span></div>
        )}
        {sources.length === 0 ? (
          <EmptyState
            compact
            icon="shield"
            title="No detection rule sources configured"
            body={may.add && !writesRefused ? 'Add a local directory, or let the service seed defaults on first load.' : 'The service seeds defaults on first load.'}
            primary={may.add && !writesRefused ? { label: 'Add source', onClick: () => { setAddRefused(null); setAddOpen(true) }, icon: 'plus' } : undefined}
            secondary={{ label: 'Refresh', onClick: reload, icon: 'refresh' }}
          />
        ) : (
          <div className="table-wrap">
          <table className="tbl data-table data-rules">
            <thead>
              <tr>
                <th>
                  Rule source
                  <span className="col-low-note">Format, deploy target and where are hidden while Ask Vigil is open</span>
                </th>
                <th className="col-low">Format</th>
                <th className="col-low">Deploy target</th>
                <th className="col-low">Where</th>
                <th>Rules</th>
                <th className="col-act" aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {sources.map((s) => {
                const where = whereOf(s.git_url || '')
                const updated = s.last_updated ? `Last updated ${new Date(s.last_updated).toLocaleString()}` : ''
                const other = targetOf(s.format)
                const taken = other && other.id !== s.id ? targetTaken(s.format, other) : ''
                return (
                  <tr key={s.id}>
                    <td title={updated || undefined}>
                      <div className="data-name">
                        <b>{s.name}</b>
                        {s.status !== 'ready' && (
                          <span className={`level-pill ${s.status === 'error' ? 'poor' : 'idle'}`}>
                            {s.status === 'not_cloned' ? 'Not cloned' : s.status}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="col-low">{formatName(s.format)}</td>
                    <td
                      className="col-low"
                      title={
                        !deployable(s) ? notDeployable(s)
                        : s.vendor_repo ? 'A vendor’s public repo can’t be a deploy target; add your own repo for that.'
                        : neverGithub(s.git_url) ? notGithub(s.git_url)
                        : taken ||
                          `When one of Vigil's ${formatName(s.format)} rules ${whenDeployed(s.format)}, Vigil opens a pull request adding it here; it waits for approval.`
                      }
                    >
                      {!deployable(s) ? (
                        <span className="text-tx-3" aria-label={notDeployable(s)}>—</span>
                      ) : s.vendor_repo ? (
                        <span className="text-xs text-tx-3">Vendor repo</span>
                      ) : !may.target ? (
                        <span className="text-xs text-tx-2">{s.deploy_target ? 'Deploy target' : 'Not a target'}</span>
                      ) : (
                        <Toggle
                          checked={!!s.deploy_target}
                          disabled={!!updating || ((!!taken || neverGithub(s.git_url)) && !s.deploy_target)}
                          label={`${s.name}: deploy target for ${formatName(s.format)} rules`}
                          title={(neverGithub(s.git_url) && notGithub(s.git_url)) || taken || undefined}
                          onChange={(on) =>
                            on ? askTarget({ name: s.name, url: s.git_url, format: s.format, source: s }) : onDeployTarget(s, false)
                          }
                        />
                      )}
                    </td>
                    <td className="font-mono col-low" title={s.git_url || undefined}>
                      {where ? `${where}${s.subdirectory && s.type === 'git' ? `/${s.subdirectory}` : ''}` : '—'}
                      {s.type === 'git' && (s.ref || s.commit) && (
                        <div className="text-xs text-tx-2">
                          {[s.ref && `@${s.ref}`, s.commit && s.commit.slice(0, 7)].filter(Boolean).join(' · ')}
                        </div>
                      )}
                    </td>
                    <td>{fmtNum(s.rule_count)}</td>
                    {s.type === 'git' ? (
                    <td className="data-act col-act">
                      {may.library && <button className="data-link" disabled={!!updating || !!writesRefused} onClick={() => setUpdatingLib(s)}>Update library</button>}
                      {may.removeLibrary && (
                        <button className="btn ghost icon" title="Remove library" aria-label={`Remove library ${s.name}`} onClick={() => setConfirmLib(s)}>
                          <Icon name="trash" size={15} />
                        </button>
                      )}
                    </td>
                    ) : (
                    <td className="data-act col-act">
                      {may.update && (
                        <button className="data-link" disabled={!!updating || !!writesRefused} onClick={() => onUpdateSource(s.id)}>
                          {updating === s.id ? 'Working…' : s.status === 'not_cloned' ? 'Clone' : 'Update'}
                        </button>
                      )}
                      {may.remove && (
                        <button className="btn ghost icon" title="Remove source" aria-label={`Remove ${s.name}`} onClick={() => setConfirmDel(s)}>
                          <Icon name="trash" size={15} />
                        </button>
                      )}
                    </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table>
          </div>
        )}

        <p className="text-xs text-tx-3 mt-3">
          Sources feed the Security-Detections MCP server. When an agent analyzes findings it searches across{' '}
          {stats ? fmtNum(stats.total_rules) : '…'} rules. Updating a source restarts the MCP server to rebuild its index.
        </p>
        {!mayAll && <AccessNote>{CHANGES_RULES}</AccessNote>}
      </SettingsCard>

      {/* Add source dialog */}
      <Popup open={addOpen} onClose={() => setAddOpen(false)} title="Add Detection Rule Source" width={480}>
        <div className="flex flex-col gap-3.5">
          <Field label="Source Name">
            <TextInput value={form.name} placeholder="e.g. My Custom Rules" onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
          <Field label="Rule Format">
            <Select value={form.format} options={FORMAT_OPTIONS} onSelect={(v) => setForm({ ...form, format: v as AddSourcePayload['format'] })} />
          </Field>
          <Field label="Local Directory Path">
            <TextInput value={form.path} placeholder="/path/to/rules" onChange={(e) => setForm({ ...form, path: e.target.value })} />
          </Field>
          <Field label="Subdirectory (optional)" hint="Subdirectory within the path that contains the rules.">
            <TextInput value={form.subdirectory} placeholder="e.g. rules" onChange={(e) => setForm({ ...form, subdirectory: e.target.value })} />
          </Field>
          {form.format === 'splunk' && (
            <Field label="Story Subdirectory (optional)" hint="Subdirectory for Splunk story files.">
              <TextInput value={form.story_subdirectory} placeholder="e.g. stories" onChange={(e) => setForm({ ...form, story_subdirectory: e.target.value })} />
            </Field>
          )}
          {addRefused && <p className="text-sm" style={{ color: 'var(--fair)' }} role="alert">{addRefused}</p>}
          <div className="flex justify-end gap-2.5 mt-1">
            <button className="btn ghost" onClick={() => setAddOpen(false)} disabled={saving}>Cancel</button>
            <button className="btn primary" onClick={() => onAdd()} disabled={!addValid || saving || !!addRefused}>
              {saving ? 'Adding…' : 'Add Source'}
            </button>
          </div>
        </div>
      </Popup>

      {/* Deploy target confirm: Vigil will open pull requests into this repo */}
      <Popup open={!!confirmTarget} onClose={() => setConfirmTarget(null)} title="Make this the deploy target?" width={480}>
        <p className="text-sm text-tx-2 leading-relaxed">
          When one of Vigil's {confirmTarget && formatName(confirmTarget.format)} rules {confirmTarget && whenDeployed(confirmTarget.format)}, Vigil will open a pull
          request adding it to <strong>{confirmTarget?.name}</strong>:
        </p>
        <p className="text-sm font-mono mt-2 break-all">{confirmTarget?.url}</p>
        <p className="text-sm text-tx-2 leading-relaxed mt-2">
          Each pull request waits for a person's approval. Only choose a repo your organisation owns.
        </p>
        {confirmNeedsGhe && confirmTarget && (
          <div className="mt-3">
            <p className="text-sm text-tx-2 leading-relaxed">
              {GITHUB_ONLY} Vigil opens each pull request with its GitHub token, sent to{' '}
              <span className="font-mono">{hostOf(confirmTarget.url)}/api/v3</span>.
            </p>
            <ToggleRow
              label={`${hostOf(confirmTarget.url)} is GitHub Enterprise`}
              hint="Turn this on only if it is. GitLab, Bitbucket and other hosts are refused."
              checked={confirmGhe}
              onChange={setConfirmGhe}
            />
          </div>
        )}
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn ghost" onClick={() => setConfirmTarget(null)}>Cancel</button>
          <button className="btn primary" onClick={onConfirmTarget} disabled={confirmNeedsGhe && !confirmGhe}>Make deploy target</button>
        </div>
      </Popup>

      {updatingLib && (
        <RuleLibraryDialog
          id={updatingLib.id}
          name={updatingLib.name}
          onClose={() => setUpdatingLib(null)}
          onUpdated={(n) => {
            notify('ok', `Took ${n} ${n === 1 ? 'change' : 'changes'} into ${updatingLib.name} and restarted the MCP server.`)
            setUpdatingLib(null)
            reload()
          }}
        />
      )}

      {/* Remove library: the server deletes its files too */}
      <Popup open={!!confirmLib} onClose={() => setConfirmLib(null)} title="Remove library" width={440}>
        <p className="text-sm text-tx-2 leading-relaxed">
          Remove <strong>{confirmLib?.name}</strong> and its {confirmLib ? fmtNum(confirmLib.rule_count) : ''} rules? Its files are deleted,
          and the next sync marks its rules removed. Import it again from Detections to bring it back.
        </p>
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn ghost" onClick={() => setConfirmLib(null)} disabled={removingLib}>Cancel</button>
          <button className="btn danger" onClick={onRemoveLibrary} disabled={removingLib}>{removingLib ? 'Removing…' : 'Remove library'}</button>
        </div>
      </Popup>

      {/* Delete confirm — two destructive options */}
      <Popup open={!!confirmDel} onClose={() => setConfirmDel(null)} title="Remove Detection Rule Source" width={440}>
        <p className="text-sm text-tx-2 leading-relaxed">
          Remove <strong>{confirmDel?.name}</strong> from detection rule sources?
        </p>
        <div className="flex justify-end gap-2.5 mt-5">
          <button className="btn ghost" onClick={() => setConfirmDel(null)}>Cancel</button>
          <button className="btn ghost" onClick={() => onDelete(false)}>Remove (keep files)</button>
          <button className="btn danger" onClick={() => onDelete(true)}>Remove &amp; delete files</button>
        </div>
      </Popup>
    </>
  )
}
