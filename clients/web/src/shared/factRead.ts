import { stringify as yamlText } from 'yaml'

type Facts = Record<string, unknown>

// The server answers a fact read with every part filled; a person reads and writes the declared form
const compactCall = (c: Facts) => {
  const out: Facts = {}
  for (const [k, v] of Object.entries(c)) {
    if (v == null || v === false || (k === 'args' && !Object.keys(v as Facts).length)) continue
    out[k] = k === 'fields' ? Object.fromEntries(Object.entries(v as Facts).map(([label, f]) => [label, compactField(f as Facts)])) : v
  }
  return out
}
const compactField = (f: Facts) => {
  const path = f.path as string[] | undefined
  const rest = Object.fromEntries(Object.entries(f).filter(([k, v]) => k !== 'path' && v != null))
  // an empty path list stays, so a resave does not drop the field
  const p = !path ? undefined : path.length === 1 ? path[0] : path
  return Object.keys(rest).length ? { ...(p !== undefined ? { path: p } : {}), ...rest } : p
}

/** A fact read as the YAML a person writes it in (docs/entity-facts.md): label, kinds, and any listing and grants. */
export function factReadText(own: Facts): string {
  const kinds = Object.fromEntries(
    Object.entries((own.kinds ?? {}) as Record<string, Facts[]>).map(([k, calls]) => [k, calls.map(compactCall)]),
  )
  // The Day 1 listing part (#5426) is kept, so a resave does not drop it
  const list = own.list as Facts | undefined
  const listed = list && {
    ...Object.fromEntries(Object.entries(list).filter(([, v]) => v != null)),
    calls: ((list.calls ?? []) as Facts[]).map(compactCall),
  }
  // The grant marker (#5806) is kept too
  const grants = own.grants as string[] | undefined
  return yamlText({ label: own.label, kinds, ...(listed ? { list: listed } : {}), ...(grants ? { grants } : {}) })
}
