// site/*.md is edited where it lives; this card shows the revision the daemon
// applied, any refusal, each item with its file, line and owner, the open site
// proposal for a person to download or discard, the site questions, and the
// agents read: every AI agent declared or sighted, with its state.
import { useEffect, useState, type ReactNode } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { configApi } from '../../services/api'
import type { Schema } from '../../services/apiTypes'
import { DO_NOT_SHARE_NOTE } from '../../shared/doNotShare'
import { noteSiteZones } from '../../shell/siteZones'
import { errorText } from '../../shared/errorText'
import { AccessNote, needs, readFailure, useWriteFailure } from './access'
import type { ConsoleScreenProps } from '../../shared/types'
import { Popup, SettingsCard } from '../../shared/ui'
import { parseUtc, utcDay, utcDayClock } from '../../shared/utc'
import type { SectionProps } from './types'

type Site = Schema<'SiteContextResponse'>
type OwnerRef = Schema<'SiteOwnerRef'>
type Proposal = Schema<'SiteProposalResponse'>
type Provenance = Schema<'SiteProposalProvenance'>
type Question = Schema<'SiteQuestion'>
type Agent = Schema<'SiteAgent'>
type Reach = Schema<'SiteAgentReach'>

const SITE_AGENT = { id: 'site_context', name: 'Site context agent' }
const PROPOSAL_COLOR: Record<string, string> = { open: 'var(--ac)', applied: 'var(--good)', outdated: 'var(--fair)', discarded: 'var(--tx3)' }
const CHANGE_COLOR: Record<string, string> = { added: 'var(--good)', changed: 'var(--fair)', removed: 'var(--poor)' }
const LIST_TITLE: Record<string, string> = { zones: 'Zones', crown_jewels: 'Crown jewels', owners: 'Owners', blind_spots: 'Blind spots', telemetry: 'Telemetry', agents: 'Agents', roles: 'Roles', do_not_share: 'Do not share' }
// Unobserved is never clean: it reads as a gap, not as good.
const AGENT_COLOR: Record<string, string> = { seen: 'var(--good)', unobserved: 'var(--fair)', undeclared: 'var(--poor)' }
const AGENT_TEXT: Record<string, string> = {
  seen: 'Declared and seen',
  unobserved: 'Declared, no Sighting: what it does is not seen',
  undeclared: 'Seen, but no declared agent matches it',
}
const QUESTION_TEXT: Record<string, string> = {
  unplaced: 'In no zone',
  contradicted: 'Stated critical, but no crown jewel covers it',
  unowned: 'No owner resolves',
}

// The proposal's stamps are UTC with no offset, as applied_at is.
const utcStamp = (at?: string | null) =>
  at ? `${utcDayClock(/[Zz]|[+-]\d\d:?\d\d$/.test(at) ? at : `${at}Z`) ?? at} UTC` : null

const STATE_COLOR: Record<string, string> = { ok: 'var(--good)', rejected: 'var(--poor)', degraded: 'var(--fair)' }

// The daemon writes applied_at as UTC with no offset.
const utcText = (at: string) => new Date(/[Zz]|[+-]\d\d:?\d\d$/.test(at) ? at : `${at}Z`).toLocaleString()

function Where({ file, line }: { file: string; line: number }) {
  return (
    <span className="mono text-xs text-tx-3">
      {file}:{line}
    </span>
  )
}

// The server resolved each owner; an unresolved one shows its reason as given.
function Owners({ owners }: { owners?: OwnerRef[] }) {
  if (!owners?.length) return <span className="text-tx-3">no owner declared</span>
  return (
    <>
      {owners.map((o, i) => (
        <span key={`${o.file}:${o.line}`}>
          {i > 0 && ', '}
          {o.resolved ? (
            <span className="text-tx">{o.resolved}</span>
          ) : (
            <span style={{ color: 'var(--fair)' }}>unassigned: {o.unassigned}</span>
          )}
        </span>
      ))}
    </>
  )
}

function Selectors({ selectors }: { selectors: string[] }) {
  return <span className="mono text-xs text-tx-2">{selectors.join(', ')}</span>
}

function Group({
  title,
  count,
  empty = 'None declared.',
  note,
  children,
}: {
  title: string
  count: number
  empty?: string
  note?: string
  children: ReactNode
}) {
  return (
    <div className="mb-4">
      <h4 className="text-sm font-semibold text-tx mb-1.5">
        {title} <span className="text-tx-3 font-normal">{count}</span>
      </h4>
      {note && <p className="text-xs text-tx-3 mb-1.5 [overflow-wrap:anywhere]">{note}</p>}
      {count ? (
        <ul className="list-none m-0 p-0 flex flex-col gap-2 [overflow-wrap:anywhere]">{children}</ul>
      ) : (
        <p className="text-xs text-tx-3">{empty}</p>
      )}
    </div>
  )
}

function Item({ head, at, children }: { head: ReactNode; at?: { file?: string | null; line?: number | null }; children?: ReactNode }) {
  return (
    <li className="text-sm text-tx-2 border-b border-line pb-2 last:border-b-0">
      <div className="flex flex-wrap items-baseline gap-x-2">
        {head}
        {at?.file && <Where file={at.file} line={at.line ?? 0} />}
      </div>
      <div className="flex flex-col gap-0.5 mt-0.5">{children}</div>
    </li>
  )
}

function Files({ files }: { files: { file: string; text: string }[] }) {
  if (!files.length) return null
  return (
    <div className="flex flex-col gap-1.5">
      {files.map((f) => (
        <details key={f.file}>
          <summary className="mono text-xs text-tx-2 cursor-pointer">{f.file}</summary>
          <pre className="mono text-xs text-tx mt-2 px-3 py-2.5 rounded bg-bg-2 whitespace-pre-wrap [overflow-wrap:anywhere] max-h-80 overflow-y-auto">
            {f.text}
          </pre>
        </details>
      ))}
    </div>
  )
}

// What one diffed item rests on: a cited call, or a person's answer quoted as the agent gave it.
function RestsOn({ p, openChat }: { p?: Provenance; openChat?: ConsoleScreenProps['openChat'] }) {
  if (!p) return <span className="text-xs text-tx-3">No provenance recorded.</span>
  if (p.source === 'answer') {
    return (
      <div className="flex flex-col gap-1">
        <span className="text-xs text-tx-3">
          Answered by <span className="text-tx-2">{p.person ?? p.person_id ?? 'unknown'}</span>
          {p.at && <> · {utcStamp(p.at)}</>}
          {p.conversation_id && openChat && (
            <>
              {' · '}
              <button type="button" className="bg-transparent text-accent-2 hover:underline" onClick={() => openChat(undefined, { conversationId: p.conversation_id! })}>
                Open the conversation
              </button>
            </>
          )}
        </span>
        <blockquote
          className="m-0 pl-2.5 text-sm text-tx whitespace-pre-wrap"
          style={{ borderLeft: '2px solid var(--vio)' }}
          aria-label="Quoted answer, as the agent gave it"
        >
          <span className="text-xs text-tx-3 block">Quoted, as the agent gave it</span>“{p.answer}”
        </blockquote>
      </div>
    )
  }
  const args = p.arguments == null ? '' : typeof p.arguments === 'string' ? p.arguments : JSON.stringify(p.arguments)
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs text-tx-3">
        Cites <span className="mono text-tx-2">{p.tool ?? 'a call'}</span>
        {p.server && <> on <span className="mono text-tx-2">{p.server}</span></>}
        {p.ref && <> ({p.ref})</>}
        {p.at && <> · {utcStamp(p.at)}</>}
      </span>
      {args && (
        <code className="mono text-xs text-tx-2 px-2 py-1 rounded bg-bg-2 whitespace-pre-wrap [overflow-wrap:anywhere] max-h-32 overflow-y-auto">
          {args}
        </code>
      )}
    </div>
  )
}

function ProposalBlock({
  proposal,
  canDiscard,
  canApply,
  directory,
  revision,
  openChat,
  onDiscard,
  onApplied,
  notify,
}: {
  proposal: Proposal
  canDiscard: boolean
  canApply: boolean
  directory?: string | null
  revision?: string | null
  openChat?: ConsoleScreenProps['openChat']
  onDiscard: () => void
  onApplied: () => void
  notify?: SectionProps['notify']
}) {
  const { can } = useAuth()
  const writeFailure = useWriteFailure()
  const canDownload = can('get /api/config/site/proposal/archive')
  const [downloading, setDownloading] = useState(false)
  const [applying, setApplying] = useState(false)
  const discarded = proposal.discarded as { at?: string; by?: string; reason?: string } | null
  const by = proposal.saved_by.username ?? proposal.saved_by.person_id ?? proposal.saved_by.agent_id ?? 'unknown'
  const diff = proposal.diff ?? []
  const lists = Array.from(new Set(diff.map((d) => d.kind)))
  const questions = proposal.questions ?? []
  const skipped = proposal.not_evaluated ?? []

  const download = async () => {
    setDownloading(true)
    try {
      const res = await configApi.getSiteProposalArchive().catch(async (e) => {
        // a blob response carries its error body as a Blob
        const data = e?.response?.data
        if (data instanceof Blob) {
          try { e.response.data = JSON.parse(await data.text()) } catch { /* not JSON */ }
        }
        throw e
      })
      const url = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = url
      a.download = `site-proposal-${proposal.id.slice(0, 8)}.tar.gz`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      notify?.('err', readFailure(e, 'Your role can no longer download the site proposal.', 'Could not download the site proposal.').text)
    } finally {
      setDownloading(false)
    }
  }

  // No declared directory: a person's Apply makes the open proposal the site (console:<id>).
  const apply = async () => {
    setApplying(true)
    try {
      await configApi.applySiteProposal()
      notify?.('ok', 'Site proposal applied.')
      onApplied()
    } catch (e) {
      // a missing permission re-reads the person, so Apply goes
      notify?.('err', writeFailure(e, 'Your role can no longer apply the site proposal.', 'Could not apply the site proposal.').text)
    } finally {
      setApplying(false)
    }
  }

  return (
    <div className="mb-4 px-3 py-2.5 rounded border border-line [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 mb-2">
        <h4 className="text-sm font-semibold text-tx m-0">Proposal</h4>
        <span className="chip" style={{ color: PROPOSAL_COLOR[proposal.status] ?? 'var(--tx2)' }}>
          {proposal.status}
        </span>
        <span className="text-xs text-tx-3">
          Saved by <span className="text-tx-2">{by}</span> · {utcStamp(proposal.saved_at)}
          {proposal.base_revision && (
            <> · against revision <span className="mono">{proposal.base_revision}</span></>
          )}
        </span>
      </div>
      {discarded && (
        <p className="text-sm text-tx-2 mb-2">
          Discarded{discarded.by && <> by {discarded.by}</>}
          {discarded.at && <> · {utcStamp(discarded.at)}</>}: {discarded.reason}
        </p>
      )}
      {proposal.status === 'applied' && (
        <p className="text-sm text-tx-2 mb-2">
          The revision applied now
          {!directory && revision && (
            <>
              , <span className="mono">{revision}</span>,
            </>
          )}{' '}
          holds every item it proposed.
        </p>
      )}
      {proposal.status === 'outdated' && (
        <p className="text-sm text-tx-2 mb-2">A newer revision was applied since it was saved; the diff is against that revision.</p>
      )}
      {!discarded && (
        <div className="flex flex-wrap items-center gap-2 mb-3">
          {canDownload && (
            <button className="btn" onClick={download} disabled={downloading}>
              {downloading ? 'Downloading…' : 'Download'}
            </button>
          )}
          {canApply && !directory && proposal.status === 'open' && (
            <button className="btn primary" onClick={apply} disabled={applying}>
              {applying ? 'Applying…' : 'Apply'}
            </button>
          )}
          {canDiscard && (proposal.status === 'open' || proposal.status === 'outdated') && (
            <button className="btn" onClick={onDiscard}>
              Discard…
            </button>
          )}
          {directory ? (
            <span className="text-xs text-tx-3">
              Unpack the archive over <span className="mono">site/</span> in the declared directory and commit it with a new{' '}
              <span className="mono">REVISION</span>; Vigil applies it from there.
            </span>
          ) : (
            proposal.status === 'open' && (
              <span className="text-xs text-tx-3">No declared directory: applying makes this proposal the site.</span>
            )
          )}
        </div>
      )}
      {proposal.status !== 'applied' &&
        (lists.length ? (
          lists.map((kind) => {
            const rows = diff.filter((d) => d.kind === kind)
            return (
              <Group key={kind} title={LIST_TITLE[kind] ?? kind} count={rows.length}>
                {rows.map((d) => (
                  <Item
                    key={`${d.kind}/${d.item}`}
                    head={
                      <>
                        <span className="chip" style={{ color: CHANGE_COLOR[d.change] ?? 'var(--tx2)' }}>
                          {d.change}
                        </span>
                        <span className="text-tx font-medium">{d.item}</span>
                      </>
                    }
                  >
                    <RestsOn p={proposal.provenance?.[`${d.kind}/${d.item}`]} openChat={openChat} />
                  </Item>
                ))}
              </Group>
            )
          })
        ) : (
          <p className="text-xs text-tx-3 mb-3">No item differs from the revision applied now.</p>
        ))}
      {questions.length > 0 && (
        <Group title="Questions for people" count={questions.length}>
          {questions.map((q, i) => (
            <li key={i} className="text-sm text-tx-2">
              {q}
            </li>
          ))}
        </Group>
      )}
      {skipped.length > 0 && (
        <Group title="Sources not evaluated" count={skipped.length}>
          {skipped.map((n) => (
            <li key={n.tool} className="text-sm text-tx-2">
              <span className="mono text-tx">{n.tool}</span>: {n.reason}
              {n.where && <span className="text-xs text-tx-3"> · set its class in {n.where}</span>}
            </li>
          ))}
        </Group>
      )}
      <Files files={proposal.files ?? []} />
    </div>
  )
}

function SiteQuestions({ questions }: { questions: Question[] }) {
  return (
    <Group title="Site questions" count={questions.length} empty="None now.">
      {questions.map((q, i) => (
        <Item
          key={`${q.question}:${q.entity_key ?? q.name}:${i}`}
          head={
            <>
              <span className="chip" style={{ color: 'var(--fair)' }}>
                {q.question}
              </span>
              <span className="mono text-tx">{q.entity_key ?? q.name}</span>
              {q.question === 'unowned' && <span className="text-xs text-tx-3">{q.kind === 'crown_jewel' ? 'crown jewel' : q.kind}</span>}
            </>
          }
          at={q.file ? { file: q.file, line: q.line } : undefined}
        >
          <span className="text-xs">
            {q.declared_role ? (
              <>
                Declared <span className="mono text-tx">{q.declared_role}</span>, but a source states another role
              </>
            ) : (
              (QUESTION_TEXT[q.question] ?? q.question)
            )}
            {q.investigations != null && (
              <>
                {' · '}
                {q.investigations} investigation{q.investigations === 1 ? '' : 's'}
              </>
            )}
            {q.latest && <> · latest {utcStamp(q.latest)}</>}
          </span>
          {/* What a source states, as it states it (#5425); a role too (#5840). */}
          {(q.evidence ?? []).map((e) => (
            <span key={`${e.source}:${e.entity_key}:${e.field}`} className="text-xs text-tx-3">
              {e.label} states {e.field} <span className="text-tx">{e.value}</span>
              {e.entity_key !== q.entity_key && (
                <>
                  {' '}for <span className="mono">{e.entity_key}</span>
                </>
              )}
            </span>
          ))}
        </Item>
      ))}
    </Group>
  )
}

// Per identity read (#6579): a date shows its day and how far from today; a
// label not read says so, never blank.
const DETAIL_TEXT: Record<string, string> = { owners: 'owners', 'last sign-in': 'last sign-in', 'last rotated': 'last rotated', 'next expiry': 'credential ends' }
function detailText(label: string, values: string[]) {
  const t = label === 'owners' ? null : parseUtc(values[0])
  if (!t) return values.join(', ')
  const days = Math.round((t.getTime() - Date.now()) / 86_400_000)
  const n = `${Math.abs(days)} day${Math.abs(days) === 1 ? '' : 's'}`
  return `${utcDay(values[0])} (${days === 0 ? 'today' : days > 0 ? `in ${n}` : `${n} ago`})`
}
const IdentityDetails = ({ identity, details }: { identity: string; details: Record<string, string[] | null> }) => (
  <span>
    <span className="mono">{identity}</span>
    {Object.entries(details).map(([label, values]) => (
      <span key={label}>
        {' · '}
        {DETAIL_TEXT[label] ?? label} {values?.length ? <span className="mono text-tx-2">{detailText(label, values)}</span> : <span className="text-tx-3">not read</span>}
      </span>
    ))}
  </span>
)

const Texts = ({ items, none }: { items?: string[] | null; none: string }) =>
  items?.length ? <span className="mono text-tx-2">{items.join(', ')}</span> : <span className="text-tx-3">{none}</span>

// A declared agent's grants: the declaration, then per source what is held (#5807).
// Unobserved reads as a gap, never as "holds none".
function Grants({ a }: { a: Agent }) {
  return (
    <>
      <span className="text-xs">
        Grants:{' '}
        {a.grants == null ? (
          <span className="text-tx-3">not declared, so held grants are shown and not compared</span>
        ) : (
          <Texts items={a.grants} none="none expected" />
        )}
      </span>
      {a.grants_unobserved && (
        <span className="text-xs" style={{ color: 'var(--fair)' }}>
          Grants unobserved: {a.grants_unobserved}
        </span>
      )}
      {a.reach?.map((r: Reach) =>
        r.unobserved ? (
          <span key={r.source} className="text-xs" style={{ color: 'var(--fair)' }}>
            {r.label}: grants unobserved: {r.unobserved}
          </span>
        ) : (
          <span key={r.source} className="text-xs flex flex-col gap-0.5 pl-3 border-l border-line">
            <span>
              <span className="text-tx">{r.label}</span>
              {r.fetched_at && <> · read {utcStamp(r.fetched_at)}</>}
              {r.identities?.length ? (
                <>
                  {' '}as <span className="mono">{r.identities.join(', ')}</span>
                </>
              ) : null}
            </span>
            <span>
              Held: <Texts items={r.grants} none="none held" />
            </span>
            {r.not_read?.length ? (
              <span style={{ color: 'var(--fair)' }}>
                Not read: <span className="mono">{r.not_read.join(', ')}</span>
              </span>
            ) : null}
            {r.identities_unread?.length ? (
              <span style={{ color: 'var(--fair)' }}>
                Not read for <span className="mono">{r.identities_unread.join(', ')}</span>
              </span>
            ) : null}
            {Object.entries(r.identity_details ?? {}).map(([i, d]) => (
              <IdentityDetails key={i} identity={i} details={d} />
            ))}
            {r.granted_not_declared != null && (
              <span>
                Granted, not declared:{' '}
                {r.granted_not_declared.length ? (
                  <span className="mono" style={{ color: 'var(--poor)' }}>
                    {r.granted_not_declared.join(', ')}
                  </span>
                ) : (
                  <span className="text-tx-3">none</span>
                )}
              </span>
            )}
            {r.declared_not_granted != null && (
              <span>
                Declared, not granted:{' '}
                {r.declared_not_granted.length ? (
                  <span className="mono" style={{ color: 'var(--fair)' }}>
                    {r.declared_not_granted.join(', ')}
                  </span>
                ) : (
                  <span className="text-tx-3">{r.not_read?.length || r.identities_unread?.length ? 'none listed, since a part was not read' : 'none'}</span>
                )}
              </span>
            )}
          </span>
        ),
      )}
    </>
  )
}

// Declared and sighted agents, computed on read from kept Sightings (#5660).
function Agents({ agents, dropped, unread, grantsUnread }: { agents: Agent[]; dropped: number; unread?: string | null; grantsUnread?: string | null }) {
  return (
    <Group title="Agents" count={agents.length} empty={unread ? `${unread}.` : 'None declared or seen.'}>
      {unread && <li className="text-xs" style={{ color: 'var(--fair)' }}>{unread}; the declared agents show without a state.</li>}
      {grantsUnread && <li className="text-xs" style={{ color: 'var(--fair)' }}>{grantsUnread}; the declared agents show without their held grants.</li>}
      {agents.map((a) => (
        <Item
          key={a.file ? `${a.file}:${a.line}` : a.keys?.[0] ?? a.name}
          head={
            <>
              {a.state && (
                <span className="chip" style={{ color: AGENT_COLOR[a.state] ?? 'var(--tx2)' }}>
                  {a.state}
                </span>
              )}
              <span className={a.file ? 'text-tx font-medium' : 'mono text-tx'}>{a.name}</span>
            </>
          }
          at={a.file ? a : undefined}
        >
          {a.state && (
            <span className="text-xs">
              {AGENT_TEXT[a.state] ?? a.state}
              {a.first_seen && <> · first seen {utcStamp(a.first_seen)}</>}
              {a.last_seen && <> · last seen {utcStamp(a.last_seen)}</>}
            </span>
          )}
          {a.selectors?.length ? <Selectors selectors={a.selectors} /> : null}
          {a.file && a.keys?.length ? (
            <span className="text-xs text-tx-3">
              Seen as <span className="mono">{a.keys.join(', ')}</span>
            </span>
          ) : null}
          {a.file && (
            <span className="text-xs">
              Identities: {a.identities?.length ? <span className="mono text-tx-2">{a.identities.join(', ')}</span> : <span className="text-tx-3">none declared</span>}
              {' · '}MCP servers: {a.mcp_servers?.length ? <span className="mono text-tx-2">{a.mcp_servers.join(', ')}</span> : <span className="text-tx-3">none declared</span>}
            </span>
          )}
          {a.file &&
            Object.entries(a.shared_identities ?? {}).map(([i, others]) => (
              <span key={i} className="text-xs" style={{ color: 'var(--fair)' }}>
                <span className="mono">{i}</span> is also listed by <span className="text-tx">{others.join(', ')}</span>
              </span>
            ))}
          {a.file && <Grants a={a} />}
          <span>
            Owner: <Owners owners={a.owners} />
          </span>
          {(a.open_findings ?? 0) > 0 && (
            <span className="text-xs">
              {a.open_findings} open finding{a.open_findings === 1 ? '' : 's'}:{' '}
              <span className="mono text-tx-2">{a.finding_ids?.join(', ')}</span>
              {a.open_findings! > (a.finding_ids?.length ?? 0) && <span className="text-tx-3"> and {a.open_findings! - (a.finding_ids?.length ?? 0)} more</span>}
            </span>
          )}
        </Item>
      ))}
      {dropped > 0 && <li className="text-xs text-tx-3">{dropped} more undeclared agent{dropped === 1 ? '' : 's'} not listed.</li>}
    </Group>
  )
}

function DiscardDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const writeFailure = useWriteFailure()
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // refused for a missing permission: no retry, and the typed reason stays
  const [refused, setRefused] = useState(false)
  useEffect(() => {
    if (open) {
      setReason('')
      setError(null)
      setRefused(false)
    }
  }, [open])
  const submit = async () => {
    if (!reason.trim()) return
    setBusy(true)
    setError(null)
    try {
      await configApi.discardSiteProposal(reason.trim())
      onDone()
    } catch (e) {
      const failure = writeFailure(e, 'Your role can no longer discard the site proposal.', 'Could not discard the site proposal.')
      setError(failure.text)
      setRefused(failure.refused)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Popup open={open} onClose={onClose} title="Discard the site proposal" width={440}>
      <label className="field">
        <span className="field-label">Reason</span>
        <textarea
          className="field-input"
          rows={3}
          value={reason}
          required
          autoFocus
          onChange={(e) => setReason(e.target.value)}
        />
        {error ? <span className="field-hint err">{error}</span> : <span className="field-hint">Kept on the audit entry.</span>}
      </label>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button className="btn danger" onClick={submit} disabled={busy || refused || !reason.trim()}>
          {busy ? 'Working…' : 'Discard'}
        </button>
      </div>
    </Popup>
  )
}

export default function SiteContextCard({
  reloadKey = 0,
  notify,
  openChat,
}: {
  reloadKey?: number
  notify?: SectionProps['notify']
  openChat?: ConsoleScreenProps['openChat']
}) {
  const [site, setSite] = useState<Site | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [reread, setReread] = useState(0)
  const [discarding, setDiscarding] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [refreshNote, setRefreshNote] = useState<{ text: string; refused: boolean } | null>(null)
  const { can, refreshUser } = useAuth()
  const canDescribe = !!openChat && can('post /api/claude/chat/stream')
  const canRefresh = can('post /api/config/site/proposal/refresh')
  const canDiscard = can('post /api/config/site/proposal/discard')
  const canApply = can('post /api/config/site/proposal/apply')

  const refresh = async () => {
    setRefreshing(true)
    setRefreshNote(null)
    try {
      const res = await configApi.refreshSiteProposal()
      setRefreshNote({
        text: res.data.status === 'queued' ? 'Refresh queued. The site context agent saves its proposal here when it finishes.' : res.data.message,
        refused: false,
      })
    } catch (e) {
      // 409 refused and 500 not queued carry their text as `message`; shown as returned
      const message = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message
      if (refusalOf(e) === 'permission') {
        void refreshUser()
        setRefreshNote({ text: 'Your role can no longer refresh the site proposal.', refused: true })
        return
      }
      setRefreshNote({ text: typeof message === 'string' && message ? message : errorText(e, 'Could not start the refresh.'), refused: true })
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    let cancelled = false
    configApi
      .getSite()
      .then((res) => {
        if (cancelled) return
        setSite(res.data)
        setFailed(null)
        noteSiteZones((res.data.zones ?? []).length > 0)
      })
      .catch((e) => {
        if (cancelled) return
        setSite(null)
        setFailed(readFailure(e, 'The declared site is not shown: your role can’t read it.', 'Could not load the declared site.').text)
      })
    return () => {
      cancelled = true
    }
  }, [reloadKey, reread])

  const chip = (state: string) => (
    <span className="chip" style={{ color: STATE_COLOR[state] ?? 'var(--tx2)' }}>
      {state}
    </span>
  )
  const actions = site && (canDescribe || canRefresh) && (
    <>
      {canDescribe && (
        // the dock refuses a turn while the agent is off, and says so
        <button className="btn" onClick={() => openChat?.(undefined, { agent: SITE_AGENT })}>
          Describe this site with Vigil
        </button>
      )}
      {canRefresh && (
        <button className="btn" onClick={refresh} disabled={refreshing}>
          {refreshing ? 'Starting…' : 'Refresh proposal'}
        </button>
      )}
    </>
  )
  // One line on what access the hidden controls take, in words.
  const accessLine = needs([
    !canRefresh && 'asking Vigil for a new proposal or discarding one takes access to Vigil’s AI chat',
    !canApply && !site?.directory && 'applying a proposal takes access to change platform settings',
  ])
  const accessNote = site && accessLine && <AccessNote>{accessLine}</AccessNote>
  // The proposal and the site questions show whatever the applied site's state.
  const proposalAndQuestions = site && (
    <>
      {refreshNote && (
        <p className="text-sm mb-3 [overflow-wrap:anywhere]" style={{ color: refreshNote.refused ? 'var(--fair)' : 'var(--tx1)' }} role="status">
          {refreshNote.text}
        </p>
      )}
      {site.proposal && (
        <ProposalBlock
          proposal={site.proposal}
          canDiscard={canDiscard}
          canApply={canApply}
          directory={site.directory}
          revision={site.revision}
          openChat={openChat}
          onDiscard={() => setDiscarding(true)}
          onApplied={() => setReread((n) => n + 1)}
          notify={notify}
        />
      )}
      {accessNote}
      <SiteQuestions questions={site.site_questions ?? []} />
      <Agents agents={site.agents ?? []} dropped={site.agents_dropped ?? 0} unread={site.agents_unread} grantsUnread={site.grants_unread} />
      <DiscardDialog
        open={discarding}
        onClose={() => setDiscarding(false)}
        onDone={() => {
          setDiscarding(false)
          setReread((n) => n + 1)
        }}
      />
    </>
  )
  const line = (text: string, tone = 'text-tx-2', state?: string) => (
    <SettingsCard title="Declared site" wide actions={actions || undefined}>
      <p className={`text-sm ${tone} [overflow-wrap:anywhere] mb-3`}>
        {state && <>{chip(state)} </>}
        {text}
      </p>
      {proposalAndQuestions}
    </SettingsCard>
  )

  if (failed) return line(failed)
  if (!site) return line('Loading declared site…', 'text-tx-3')
  // No directory, or a directory with no site revision applied or refused yet.
  if (site.state === 'none') return line(site.reason)
  // A directory set but no revision applied or refused yet (e.g. unreadable on the first poll).
  if (!site.declared && !site.rejected) return line(site.reason, 'text-tx-2', site.state)

  const rejected = site.rejected as { revision?: string; file?: string; line?: number; reason?: string } | null
  const zones = site.zones ?? []
  const jewels = site.crown_jewels ?? []
  const owners = site.owners ?? []
  const blind = site.blind_spots ?? []
  const telemetry = site.telemetry ?? []
  const roles = site.roles ?? []
  const links = site.links ?? []
  const subjects = site.subjects ?? []
  const doNotShare = site.do_not_share ?? []
  // A shipped name carries its D3FEND class; any other name is the operator's own.
  const d3fend = new Map((site.role_names ?? []).map((r) => [r.name, r.d3fend]))
  const files = site.files ?? []

  return (
    <SettingsCard title="Declared site" wide actions={actions || undefined}>
      <div className="text-xs text-tx-3 mb-3 flex flex-col gap-1 [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {chip(site.state)}
          <span>
            {site.declared ? (
              <>
                Revision <span className="mono">{site.revision}</span>
                {site.applied_at && <> applied {utcText(site.applied_at)}</>}
              </>
            ) : (
              'No revision applied yet'
            )}{' '}
            {site.directory ? (
              <>
                from <span className="mono">{site.directory}</span>. Change it there, not here.
              </>
            ) : site.revision?.startsWith('example:') ? (
              <>
                from Vigil&apos;s example files (
                <span className="mono">data/site-examples/{site.revision.slice('example:'.length)}/</span>), with the
                sample alerts. Clearing the sample alerts clears it.
              </>
            ) : (
              'from the console, by applying the site proposal.'
            )}
          </span>
        </div>
        {site.reason !== rejected?.reason && <div>{site.reason}</div>}
      </div>
      {rejected && (
        <div
          className="mb-3 px-3 py-2 rounded text-sm [overflow-wrap:anywhere]"
          style={{ background: 'var(--poor-bg)', border: '1px solid var(--poor-ln)' }}
        >
          <div style={{ color: 'var(--poor)' }}>
            Revision <span className="mono">{rejected.revision ?? 'unknown'}</span> refused at{' '}
            <span className="mono">
              {rejected.file}:{rejected.line}
            </span>
          </div>
          <div className="text-tx-2">{rejected.reason}</div>
          <div className="text-xs text-tx-3 mt-1">
            {site.declared
              ? `Below is the last good revision, ${site.revision}, which still applies.`
              : 'No earlier revision applied, so nothing is declared.'}
          </div>
        </div>
      )}
      {proposalAndQuestions}
      {site.declared && (
        <>
          <Group title="Zones" count={zones.length}>
            {zones.map((z) => (
              <Item key={`${z.file}:${z.line}`} head={<span className="text-tx font-medium">{z.name}</span>} at={z}>
                {z.level && <span>Level {z.level}{z.level === '3.5' && ' (industrial DMZ)'}</span>}
                {z.description && <span>{z.description}</span>}
                <Selectors selectors={z.selectors} />
                <span>
                  Owner: <Owners owners={z.owners} />
                </span>
              </Item>
            ))}
          </Group>
          <Group title="Crown jewels" count={jewels.length}>
            {jewels.map((j) => (
              <Item key={`${j.file}:${j.line}`} head={<span className="text-tx font-medium">{j.name}</span>} at={j}>
                <span>
                  Mission: {j.mission}
                  {j.zone && <> · Zone: {j.zone}</>}
                </span>
                {j.why && <span>Why: {j.why}</span>}
                <Selectors selectors={j.selectors} />
                {!!j.depends_on?.length && (
                  <span>
                    Depends on: <Selectors selectors={j.depends_on} />
                  </span>
                )}
                {!!j.administered_by?.length && (
                  <span>
                    Administered by: <Selectors selectors={j.administered_by} />
                  </span>
                )}
                <span>
                  Owner: <Owners owners={j.owners} />
                </span>
              </Item>
            ))}
          </Group>
          <Group title="Roles" count={roles.length}>
            {roles.map((r) => (
              <Item
                key={`${r.file}:${r.line}`}
                head={
                  <>
                    <span className="text-tx font-medium">{r.name}</span>
                    {d3fend.has(r.name) && <span className="mono text-xs text-tx-3">{d3fend.get(r.name)}</span>}
                  </>
                }
                at={r}
              >
                {r.description && <span>{r.description}</span>}
                {!!r.also?.length && <span>Also known as: {r.also.join(', ')}</span>}
                <Selectors selectors={r.selectors} />
              </Item>
            ))}
          </Group>
          <Group title="Owners" count={owners.length}>
            {owners.map((o) => (
              <Item key={`${o.file}:${o.line}`} head={<Owners owners={[o]} />} at={o}>
                {!o.resolved && <span className="text-xs text-tx-3">Declared team: {o.team}</span>}
                <Selectors selectors={o.selectors} />
              </Item>
            ))}
          </Group>
          <Group title="Blind spots" count={blind.length}>
            {blind.map((b) => (
              <Item key={`${b.file}:${b.line}`} head={<span className="text-tx">{b.what}</span>} at={b}>
                <Selectors selectors={b.selectors} />
              </Item>
            ))}
          </Group>
          <Group title="Links" count={links.length}>
            {links.map((l) => (
              <Item
                key={`${l.file}:${l.line}`}
                head={
                  <span className="text-tx font-medium">
                    {l.from} → {l.to}
                  </span>
                }
                at={l}
              >
                <span>Service: {typeof l.service === 'number' ? `port ${l.service}` : l.service}</span>
                {l.expected === false && <span>Not expected: people say this link should not be there</span>}
              </Item>
            ))}
          </Group>
          <Group title="Subjects" count={subjects.length}>
            {subjects.map((x) => (
              <Item key={`${x.file}:${x.line}`} head={<span className="text-tx font-medium">{x.name}</span>} at={x}>
                {x.why && <span>{x.why}</span>}
                <span>One subject: <Selectors selectors={x.selectors} /></span>
                {!!x.not?.length && <span>Never linked to: <Selectors selectors={x.not} /></span>}
              </Item>
            ))}
          </Group>
          <Group title="Do not share" count={doNotShare.length} note={DO_NOT_SHARE_NOTE}>
            {doNotShare.map((d) => (
              <Item key={`${d.file}:${d.line}`} head={<span className="text-tx">{d.why}</span>} at={d}>
                <Selectors selectors={d.selectors} />
              </Item>
            ))}
          </Group>
          <Group title="Telemetry" count={telemetry.length}>
            {telemetry.map((t) => (
              <Item key={`${t.file}:${t.line}`} head={<span className="text-tx">{t.name}</span>} at={t}>
                <span>Covers: {t.covers}</span>
              </Item>
            ))}
          </Group>
          <Files files={files} />
        </>
      )}
    </SettingsCard>
  )
}
