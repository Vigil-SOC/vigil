import { useEffect, useState } from 'react'
import api from '../../services/api'
import { extractApiError } from '../../shared/formKit'
import { Field, Select, TextInput } from '../../shared/ui'

type Named = { id: string; name: string }
type Options = { workspace: Named; teams: Named[]; projects: Named[] }
type Check = 'ticketing' | 'agent'
export type LinearChecks = Partial<Record<Check, { ok: boolean; message: string }>>
const path = '/config/integrations/linear/'
const options = (items: Named[]) => items.map(item => ({ label: item.name, value: item.id }))
const destinations = (id: string, signal?: AbortSignal) =>
  api.get<Options>(path + 'destinations', { params: { team_id: id || undefined }, timeout: 65000, signal })

export function LinearSettings({ config, set, verify = false, checks = {}, onCheck, keySaved }: {
  config: Record<string, unknown>
  set: (field: string, value: string) => void
  verify?: boolean
  checks?: LinearChecks
  onCheck?: (checks: LinearChecks) => void
  keySaved?: boolean
}) {
  const [choices, setChoices] = useState<Options>()
  const [busy, setBusy] = useState<Check | 'load' | null>(null)
  const [error, setError] = useState('')
  const [issue, setIssue] = useState('')
  const team = String(config.team_id || '')
  const project = String(config.project_id || '')
  const workspace = String(config.workspace_id || '')
  const pendingKey = Boolean(config.api_key)

  // Resolve saved names without changing the destination on open or on a failed lookup.
  useEffect(() => {
    if (verify || !team || choices || pendingKey || busy === 'load') return
    const request = new AbortController()
    destinations(team, request.signal).then(({ data }) => {
      if (request.signal.aborted) return
      if (data.workspace.id === workspace && (!project || data.projects.some(p => p.id === project))) {
        setChoices(data)
      } else setError('Saved destination unavailable. Reload teams and choose a destination.')
    }).catch(() => {
      if (!request.signal.aborted) setError('Could not load the saved destination. Check the key and reload teams.')
    })
    return () => request.abort()
  }, [team, workspace, project, verify, choices, pendingKey, busy])

  async function load(id: string) {
    setBusy('load')
    setError('')
    try {
      // Refreshing choices must never clear a saved restriction. Only explicit
      // selections change the draft, even if a team or project disappears.
      if (!id) {
        const { data } = await destinations('')
        if (!team || data.workspace.id !== workspace || !data.teams.some(t => t.id === team)) {
          setChoices(data)
          return
        }
      }
      const { data } = await destinations(id || team)
      setChoices(data)
      if (id) {
        set('workspace_id', data.workspace.id)
        set('team_id', id)
      }
    } catch (e) {
      setError(extractApiError(e, 'Check the saved API key and enable the integration.'))
    } finally { setBusy(null) }
  }

  async function test(kind: Check) {
    setBusy(kind)
    try {
      const { data } = await api.post(path + kind + '-check', kind === 'agent' ? { issue: issue.trim() } : null, { timeout: 65000 })
      onCheck?.({ [kind]: { ok: true, message: data.message } })
    } catch (e) {
      onCheck?.({ [kind]: { ok: false, message: extractApiError(e, 'Connection test failed.') } })
    } finally { setBusy(null) }
  }

  function result(kind: Check) {
    const check = checks[kind]
    return <div role="status">{busy === kind ? 'Checking Linear…' : check &&
      <span className={check.ok ? 'text-green-500' : 'text-red-500'}>{check.ok ? 'Passed. ' : 'Failed. '}{check.message}</span>}
    </div>
  }

  const available = choices && choices.workspace.id === workspace && choices.teams.some(t => t.id === team)
  const missingProject = choices && available && project && !choices.projects.some(p => p.id === project)

  return <fieldset disabled={!!busy} className="flex flex-col gap-3 text-sm">
    {verify ? <>
      <strong>Case ticketing · API key</strong>
      {team ? <button className="vg-side-btn primary" type="button" onClick={() => test('ticketing')}>Test case ticketing</button> :
        <p>Choose Add connection, then load teams with the saved key and select a destination.</p>}
      {result('ticketing')}
      <strong>Agent tools · OAuth</strong>
      <p>Use Connect in the Linear details panel. Select only the intended teams. The console destination does not limit agents.</p>
      <Field label="Test issue identifier"><TextInput value={issue} placeholder="SEC-123" onChange={e => {
        setIssue(e.target.value)
        if (checks.agent) onCheck?.({ agent: undefined })
      }}/></Field>
      <button className="vg-side-btn primary" type="button" disabled={!issue.trim()} onClick={() => test('agent')}>Test agent access</button>
      {result('agent')}
    </> : <>
      <p>{pendingKey || !keySaved ? 'Save the API key first, then load teams. OAuth is independent.' :
        'Choose a team and optional project, enable case ticketing, then save and verify.'}</p>
      <button className="vg-side-btn primary" type="button" disabled={pendingKey || !keySaved} onClick={() => load('')}>
        {busy === 'load' ? 'Loading…' : 'Load teams with saved key'}
      </button>
      {error && <p role="alert">{error}</p>}
      {choices && !pendingKey ? <>
        <strong>Workspace · {choices.workspace.name}</strong>
        <Field label="Team"><Select value={available ? team : ''} placeholder="Choose a team" options={options(choices.teams)} onSelect={id => load(id)}/></Field>
        {team && !available && <p role="alert">Saved team unavailable. Choose a team.</p>}
        {missingProject && <p role="alert">Saved project unavailable. Choose a project or explicitly remove the restriction.</p>}
        {available && <Field label="Project"><Select value={project} placeholder="Choose a project" options={[{ label:'No project restriction', value:'' }, ...options(choices.projects)]} onSelect={id => set('project_id', id)}/></Field>}
      </> : team && !error && !pendingKey && <p role="status">Loading saved destination…</p>}
    </>}
  </fieldset>
}
