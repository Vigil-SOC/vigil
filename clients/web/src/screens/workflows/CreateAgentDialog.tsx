import { useEffect, useRef, useState } from 'react'
import { Icon } from '../../shared/icons'
import { Field, Popup, Select } from '../../shared/ui'
import type { AgentTemplate } from '../../data/appData'
import { PREFIX, STARTER_BASE, asText, readText } from './agentText'

// the builder's ?new=blank
const BLANK_START = 'blank'
const MAX_BYTES = 1024 * 1024

/** Why a file can't be imported, or its text exactly as read. Nothing is re-serialized, so comments survive. */
async function readAgentFile(file: File): Promise<{ text: string } | { error: string }> {
  if (!/\.ya?ml$/i.test(file.name)) return { error: `${file.name} is not a .yaml or .yml file.` }
  if (file.size > MAX_BYTES) return { error: `${file.name} is larger than 1 MiB.` }
  let text: string
  try {
    // ignoreBOM keeps a leading BOM in the text, so the file is saved as it was
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer())
  } catch {
    return { error: `${file.name} is not UTF-8 text.` }
  }
  const read = readText(text)
  if (read.error !== null) return { error: `${file.name} does not read as YAML: ${read.error.replace(/:$/, '')}.` }
  const id = read.doc.id
  if (typeof id !== 'string' || !id.startsWith(PREFIX) || id.length === PREFIX.length) {
    return { error: `${file.name} needs an id that starts with ${PREFIX}${id === undefined ? '' : `; its id is ${asText(id) || 'empty'}`}.` }
  }
  return { text }
}

/** The Agents tab's one way to make an agent: open the builder from investigate, a blank file or a copy of a saved
 *  agent, or start from a YAML file. Nothing is saved here; the builder saves. */
export function CreateAgentDialog({ customs, onClose, onOpen, onImport }: {
  customs: AgentTemplate[]
  onClose: () => void
  /** STARTER_BASE, BLANK_START or a custom agent's id */
  onOpen: (from: string) => void
  onImport: (name: string, text: string) => void
}) {
  const [from, setFrom] = useState(STARTER_BASE)
  const [error, setError] = useState<string | null>(null)
  const [reading, setReading] = useState(false)
  const [over, setOver] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)
  // a read that ends after Cancel opens nothing
  const open = useRef(true)
  useEffect(() => {
    open.current = true
    return () => { open.current = false }
  }, [])

  const take = async (files: FileList | null | undefined) => {
    if (!files?.length || reading) return
    if (files.length > 1) { setError('Import one file at a time.'); return }
    // held now: clearing the picker empties its FileList while the file is read
    const file = files[0]
    setReading(true)
    setError(null)
    const r = await readAgentFile(file)
    if (!open.current) return
    setReading(false)
    if ('error' in r) setError(r.error)
    else onImport(file.name, r.text)
  }

  const options = [
    { value: STARTER_BASE, label: 'Investigation agent (default)' },
    { value: BLANK_START, label: 'Blank agent' },
    ...customs.map((a) => ({ value: a.handle, label: `Copy of ${a.name}` })),
  ]

  return (
    <Popup open onClose={onClose} title="Create agent" width={500}>
      <div className="flex flex-col gap-4">
        <section className="flex flex-col gap-3" aria-label="Configure in the builder">
          <b className="text-[13px] text-tx">Configure in the builder</b>
          <Field label="Start from" hint="A starting point only. Your edits won’t change the original agent.">
            <Select label="Start from" value={from} options={options} onSelect={setFrom} />
          </Field>
          <button type="button" className="btn primary self-start" onClick={() => onOpen(from)}>Open builder <Icon name="arrowR" /></button>
        </section>
        <hr className="m-0 border-0 border-t border-[var(--line)]" />
        <section className="flex flex-col gap-3" aria-label="Or start from a YAML file">
          <b className="text-[13px] text-tx">Or start from a YAML file</b>
          <div
            className={`vg-ab-drop${over ? ' over' : ''}`}
            // the builder's drop look, laid out for the dialog (its margins and centring are the skills table's)
            style={{ margin: 0, flexDirection: 'column', alignItems: 'flex-start', gap: 10 }}
            onDragOver={(e) => { e.preventDefault(); setOver(true) }}
            onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); void take(e.dataTransfer.files) }}
          >
            <span className="text-[12.5px] text-tx-2">Drop an agent <span className="mono">.yaml</span> or <span className="mono">.yml</span> file here to review it before saving.</span>
            <input ref={fileInput} type="file" accept=".yaml,.yml" hidden aria-label="Agent YAML file" onChange={(e) => { void take(e.target.files); e.target.value = '' }} />
            <button type="button" className="btn ghost" disabled={reading} onClick={() => fileInput.current?.click()}><Icon name="upload" /> {reading ? 'Reading…' : 'Import YAML'}</button>
          </div>
          {error && <div role="alert" className="text-[12.5px] break-words" style={{ color: 'var(--crit)' }}>{error}</div>}
        </section>
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <span className="text-[12.5px] text-tx-2">Nothing is saved until you choose Save agent.</span>
          <button type="button" className="btn ghost" onClick={onClose}>Cancel</button>
        </div>
      </div>
    </Popup>
  )
}
