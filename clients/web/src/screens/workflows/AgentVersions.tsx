import { useEffect, useRef, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { agentsApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { utcDayClock } from '../../shared/utc'
import { errMsg } from './runRead'
import { GUARD_LABELS, VIA_LABEL, asList, asMap, asText, brief, labelOf, linesGone, paragraphMarks, readText, same, shown, type Doc } from './agentText'

type Version = Schema<'AgentVersionResponse'>

/** "Same as <label>" or "Differs from <label>": the one comparison the builder's marks and the versions both use. */
export function SameMark({ label, mine, theirs }: { label: React.ReactNode; mine: unknown; theirs: unknown }) {
  return same(mine, theirs)
    ? <span className="vg-build-mark">Same as {label}</span>
    : <span className="vg-build-mark differs">Differs from {label}</span>
}

// saved_at is UTC without a zone
const when = (iso: string) => utcDayClock(/(?:[zZ]|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`) ?? iso
// lists of skills and tools by their names
const NAMES = new Set(['skills', 'needs', 'optional'])
// prose and mappings in a few words; names, lists and numbers as they are
const value = (key: string, v: unknown) =>
  key === 'description' || key === 'id' ? asText(v) || 'Not set'
    : NAMES.has(key) && Array.isArray(v) ? asList(v).join(', ') || 'None'
    : asMap(v) || (typeof v === 'string' && (v.includes('\n') || v.length > 60)) ? brief(v) : shown(v)

/** Every top-level field of two files, the guard's as its subfields. */
function fields(a: Doc, b: Doc): { key: string; label: string; from: unknown; to: unknown }[] {
  const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])]
  return keys.flatMap((key) => {
    const ga = asMap(a[key]), gb = asMap(b[key])
    if (key !== 'guard' || (!ga && !gb)) return [{ key, label: labelOf(key), from: a[key], to: b[key] }]
    const subs = [...new Set([...GUARD_LABELS.map(([k]) => k), ...Object.keys(gb ?? {}), ...Object.keys(ga ?? {})])]
      .filter((k) => ga?.[k] !== undefined || gb?.[k] !== undefined)
    return subs.map((k) => ({ key: k, label: `${labelOf('guard')}: ${GUARD_LABELS.find(([g]) => g === k)?.[1] ?? labelOf(k)}`, from: ga?.[k], to: gb?.[k] }))
  })
}

/** A saved custom agent's versions: who saved each, when and from where; any two compared field by field; and
 *  Roll back, which hands an old file to the builder to check and save as a new version. */
export function AgentVersions({ agentId, current, dirty, onRollBack }: {
  agentId: string
  /** the version the builder opened or last saved; a change reloads the list */
  current: number | null
  dirty: boolean
  onRollBack: (n: number, manifest: string) => void
}) {
  const canWrite = useAuth().hasPermission('automation.write')
  const [list, setList] = useState<Version[] | null>(null)
  const [listErr, setListErr] = useState<string | null>(null)
  // the picked version and the one it is compared with; unset, the one before the current and the current
  const [pick, setPick] = useState<number | null>(null)
  const [other, setOther] = useState<number | null>(null)
  // a version's file never changes, so each is read once
  const [files, setFiles] = useState<Record<number, { text: string } | { error: string }>>({})
  const asked = useRef(new Set<number>())
  const live = useRef(true)
  useEffect(() => { live.current = true; return () => { live.current = false } }, [])
  const [showSame, setShowSame] = useState(false)

  useEffect(() => {
    let cancelled = false
    agentsApi.listVersions(agentId)
      .then((r) => { if (!cancelled) { setList(r.data.versions ?? []); setListErr(null) } })
      .catch((e) => { if (!cancelled) setListErr(errMsg(e)) })
    return () => { cancelled = true }
  }, [agentId, current])

  const now = current ?? list?.[0]?.version ?? null
  const left = pick ?? list?.find((v) => v.version !== now)?.version ?? now
  const right = other ?? now

  useEffect(() => {
    for (const n of [left, right]) {
      if (n == null || asked.current.has(n)) continue
      asked.current.add(n)
      agentsApi.getVersion(agentId, n).then(
        (r) => live.current && setFiles((f) => ({ ...f, [n]: { text: r.data.manifest } })),
        (e) => live.current && setFiles((f) => ({ ...f, [n]: { error: errMsg(e) } })),
      )
    }
  }, [agentId, left, right])

  if (listErr) return <div className="vg-side-err">Couldn’t list its versions: {listErr}</div>
  if (!list) return <span className="vg-side-hint">Loading its versions…</span>
  if (!list.length) return <span className="vg-side-hint">No versions are recorded for this agent.</span>

  const fa = left == null ? undefined : files[left]
  const fb = right == null ? undefined : files[right]
  const v = (n: number | null) => <span className="mono">v{n}</span>
  const select = (label: string, n: number | null, onPick: (n: number) => void) => (
    <select className="vg-side-input vg-build-version-pick" aria-label={label} value={n ?? ''} onChange={(e) => onPick(Number(e.target.value))}>
      {list.map((r) => <option key={r.version} value={r.version}>v{r.version}{r.version === now ? ' (current)' : ''}</option>)}
    </select>
  )

  const compare = () => {
    if (!fa || !fb) return <span className="vg-side-hint">Reading both files…</span>
    if ('error' in fa || 'error' in fb) return <div className="vg-side-err">Couldn’t read a version: {'error' in fa ? fa.error : (fb as { error: string }).error}</div>
    const ra = readText(fa.text), rb = readText(fb.text)
    if (ra.error !== null || rb.error !== null) return (
      <div className="flex flex-col gap-2">
        {[[left, ra.error, fa.text], [right, rb.error, fb.text]].map(([n, err, raw]) => (
          <div key={String(n)} className="vg-side-field">
            <span className="vg-side-label">v{n}{err ? ` doesn’t read as fields (${err})` : ''}</span>
            <pre className="vg-side-input mono vg-build-version-raw">{raw}</pre>
          </div>
        ))}
      </div>
    )
    const rows = fields(ra.doc, rb.doc)
    const differ = rows.filter((r) => !same(r.from, r.to))
    const alike = rows.filter((r) => same(r.from, r.to))
    const row = (r: typeof rows[number], diff: boolean) => (
      <div key={r.label} className="vg-build-row">
        <span className="vg-build-row-label">{r.label}</span>
        <SameMark label={v(left)} mine={r.to} theirs={r.from} />
        {diff
          ? <span className="vg-build-row-val">{v(left)}: {value(r.key, r.from)} · {v(right)}: {value(r.key, r.to)}</span>
          : <span className="vg-build-row-val">{value(r.key, r.to)}</span>}
      </div>
    )
    const sysA = asText(ra.doc.system), sysB = asText(rb.doc.system)
    const marks = same(sysA, sysB) ? [] : paragraphMarks(sysB, sysA)
    const gone = linesGone(sysB, sysA)
    return (
      <>
        <div className="vg-build-group" aria-label="Fields that differ">
          <span className="vg-build-group-head static">{differ.length ? `${differ.length} field${differ.length === 1 ? ' differs' : 's differ'}` : 'Every field is the same'}</span>
          {differ.map((r) => row(r, true))}
          {alike.length > 0 && (
            <button type="button" className="vg-side-link" aria-expanded={showSame} onClick={() => setShowSame((s) => !s)}>
              {alike.length} same in both
            </button>
          )}
          {showSame && alike.map((r) => row(r, false))}
        </div>
        {marks.some((m) => m.differs) || gone > 0 ? (
          <div className="flex flex-col gap-1.5" aria-label="Paragraphs that differ">
            <span className="vg-side-label">
              {marks.filter((m) => m.differs).length} of {marks.length} paragraphs of {v(right)} differ from {v(left)}
              {gone > 0 && `; ${gone} of its lines are gone`}
            </span>
            {marks.map((m, i) => m.differs && <p key={i} tabIndex={0} className="vg-build-para"><span>{m.text}</span></p>)}
          </div>
        ) : null}
      </>
    )
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="vg-build-group" role="list" aria-label="Versions">
        <span className="vg-build-group-head static">{list.length} version{list.length === 1 ? '' : 's'}, newest first</span>
        {list.map((r) => (
          <div key={r.version} role="listitem" className="flex">
            <button type="button" className="vg-build-row vg-build-version" aria-pressed={r.version === left} onClick={() => { setPick(r.version); setShowSame(false) }}>
              <span className="vg-build-row-label">v{r.version} · {r.saved_by ?? 'unknown'}</span>
              {r.version === now ? <span className="vg-build-mark differs">Current</span> : <span />}
              <span className="vg-build-row-val">{when(r.saved_at)} · from {r.saved_via ? VIA_LABEL[r.saved_via] ?? r.saved_via : 'unknown'}</span>
            </button>
          </div>
        ))}
      </div>
      {list.length === 1 ? <span className="vg-side-hint">Only one version so far: each save makes the next.</span> : (
        <>
          <div className="flex items-center gap-2 flex-wrap text-[12px] text-tx-2">
            Compare {select('Version to compare', left, (n) => { setPick(n); setShowSame(false) })} with {select('Compared with', right, (n) => { setOther(n); setShowSame(false) })}
          </div>
          {compare()}
        </>
      )}
      {canWrite && left != null && left !== now && (
        <div className="flex items-center gap-2.5 flex-wrap">
          <button
            type="button"
            className="vg-side-btn small line"
            disabled={dirty || !fa || 'error' in fa}
            title={dirty ? 'Save or discard your changes first' : `Load v${left}’s file to check and save as a new version`}
            onClick={() => fa && 'text' in fa && onRollBack(left, fa.text)}
          >
            Roll back to v{left}
          </button>
          {dirty && <span className="vg-side-hint">Save or discard your changes first.</span>}
        </div>
      )}
    </div>
  )
}
