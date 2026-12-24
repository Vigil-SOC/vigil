// Add or change a remote MCP source in Settings, with no declared directory
// (#5809). The server checks it with the same rules as sources/*.md; header
// templates and credential values are never read back, so an existing header
// left blank keeps its template and a blank credential keeps its stored value.
import { useState } from 'react'
import { configApi, type DeclaredSource, type DeclaredSources } from '../../services/api'
import { useWriteFailure } from './access'
import { PasswordInput, TextInput } from '../../shared/ui'

type HeaderRow = { name: string; value: string; kept: boolean }
type CredRow = { field: string; value: string; set: boolean }

export default function ConsoleSourceForm({
  source,
  taken = [],
  onSaved,
  onCancel,
  notify,
}: {
  /** absent: a new source */
  source?: DeclaredSource
  /** names already added: PUT would replace one, so Add refuses them */
  taken?: string[]
  onSaved: (view: DeclaredSources) => void
  onCancel: () => void
  notify: (kind: 'ok' | 'err', text: string) => void
}) {
  const [name, setName] = useState(source?.name ?? '')
  const [url, setUrl] = useState(source?.url ?? '')
  const [headers, setHeaders] = useState<HeaderRow[]>(
    source ? source.headers.map((h) => ({ name: h, value: '', kept: true })) : [{ name: 'Authorization', value: '', kept: false }],
  )
  const [creds, setCreds] = useState<CredRow[]>(
    source ? source.credentials.map((c) => ({ field: c.field, value: '', set: c.set })) : [],
  )
  const [saving, setSaving] = useState(false)
  // refused for a missing permission: the form and what was typed stay, with no Save to retry it
  const [refused, setRefused] = useState<string | null>(null)
  const writeFailure = useWriteFailure()

  const setHeader = (i: number, patch: Partial<HeaderRow>) =>
    setHeaders((rows) => rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))
  const setCred = (i: number, patch: Partial<CredRow>) =>
    setCreds((rows) => rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))

  const submit = () => {
    const named = headers.filter((h) => h.name.trim())
    const fields = creds.filter((c) => c.field.trim())
    if (!source && taken.includes(name.trim())) {
      notify('err', `${name.trim()} is already added; edit it instead.`)
      return
    }
    setSaving(true)
    configApi
      .putSource(name.trim(), {
        url: url.trim(),
        // an existing header left blank keeps its template
        headers: Object.fromEntries(named.map((h) => [h.name.trim(), h.kept && !h.value ? null : h.value])),
        credentials: fields.map((c) => c.field.trim()),
        values: Object.fromEntries(fields.filter((c) => c.value).map((c) => [c.field.trim(), c.value])),
      })
      .then((res) => {
        notify('ok', `${name.trim()}: ${source ? 'saved' : 'added'}. It connects in a few seconds.`)
        onSaved(res.data)
      })
      .catch((e) => {
        const failure = writeFailure(e, 'Your role can no longer add or change sources. What you typed was not saved.', `${name.trim() || 'The source'} was not saved.`)
        if (failure.refused) setRefused(failure.text)
        notify('err', failure.text)
      })
      .finally(() => setSaving(false))
  }

  return (
    <form
      className="src-row src-edit"
      onSubmit={(e) => {
        e.preventDefault()
        submit()
      }}
    >
      <div className="text-sm text-tx">{source ? `Edit ${source.name}` : 'Add a source'}</div>
      <div className="src-edit-main">
        <label className="field">
          <span className="field-label">Name</span>
          <TextInput
            className="mono"
            value={name}
            disabled={!!source}
            placeholder="e.g. threat-intel"
            onChange={(e) => setName(e.target.value)}
            required
          />
        </label>
        <label className="field">
          <span className="field-label">URL</span>
          <TextInput className="mono" type="url" value={url} placeholder="https://mcp.example.com/mcp" onChange={(e) => setUrl(e.target.value)} required />
        </label>
      </div>
      <div className="src-meta">
        Lowercase letters, digits and hyphens. A streamable-HTTP MCP server on https. A URL change deletes the stored credentials.
      </div>

      <div className="field-label">Headers</div>
      <div className="src-meta">
        A value may name a credential as <span className="mono">{'{{field}}'}</span>, e.g. <span className="mono">{'Bearer {{token}}'}</span>.
      </div>
      {headers.map((h, i) => (
        <div key={i} className="src-edit-pair">
          <TextInput className="mono" aria-label="Header name" placeholder="Header" value={h.name} disabled={h.kept} onChange={(e) => setHeader(i, { name: e.target.value })} />
          <TextInput
            className="mono"
            aria-label={`${h.name || 'Header'} value`}
            placeholder={h.kept ? 'Unchanged · type to replace' : 'Value'}
            value={h.value}
            onChange={(e) => setHeader(i, { value: e.target.value })}
          />
          <button type="button" className="btn ghost" onClick={() => setHeaders((rows) => rows.filter((_, j) => j !== i))}>
            Remove
          </button>
        </div>
      ))}
      <div>
        <button type="button" className="btn ghost" onClick={() => setHeaders((rows) => [...rows, { name: '', value: '', kept: false }])}>
          Add header
        </button>
      </div>

      <div className="field-label">Credentials</div>
      <div className="src-meta">Stored encrypted as SOURCE_&lt;NAME&gt;_&lt;FIELD&gt;; never shown again.</div>
      {creds.map((c, i) => (
        <div key={i} className="src-edit-pair">
          <TextInput className="mono" aria-label="Credential field" placeholder="field, e.g. token" value={c.field} onChange={(e) => setCred(i, { field: e.target.value })} />
          <PasswordInput
            autoComplete="off"
            aria-label={`${c.field || 'Credential'} value`}
            placeholder={c.set ? 'Set · type to replace' : 'Not set'}
            value={c.value}
            onChange={(e) => setCred(i, { value: e.target.value })}
          />
          <button type="button" className="btn ghost" onClick={() => setCreds((rows) => rows.filter((_, j) => j !== i))}>
            Remove
          </button>
        </div>
      ))}
      <div>
        <button type="button" className="btn ghost" onClick={() => setCreds((rows) => [...rows, { field: '', value: '', set: false }])}>
          Add credential
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2.5 mt-1">
        {refused && <span className="src-meta" role="alert">{refused}</span>}
        <button className="btn primary" type="submit" disabled={saving || !!refused || !name.trim() || !url.trim()}>
          {saving ? 'Saving…' : source ? 'Save' : 'Add source'}
        </button>
        <button className="btn ghost" type="button" onClick={onCancel} disabled={saving}>
          Cancel
        </button>
        <span className="src-meta">Your name goes on the audit trail. Each new tool still asks before it is first used.</span>
      </div>
    </form>
  )
}
