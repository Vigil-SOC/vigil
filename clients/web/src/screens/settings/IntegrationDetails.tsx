import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Icon } from '../../shared/icons'
import { LevelBadge } from '../../shared/LevelBadge'
import { OverlayPortal } from '../../shared/ui'
import { STATUS_LABELS } from './integrationFilter'
import { attentionNote, factsPhrase, needsAttention, rowPhrase, tileState, type ServerRow } from './integrationHealth'

/** One integration's full text, read-only: what it does, its health, where its settings live, and its actions.
 *  Setup stays in IntegrationWizard; this only opens it. */
export default function IntegrationDetails({
  row,
  title,
  category,
  description,
  managedBy,
  loglm,
  linearTicketing,
  toggle,
  signIn,
  notice,
  actions,
  onClose,
}: {
  row: ServerRow
  title: string
  category: string
  description: string
  managedBy?: { file: string; pending: boolean }
  /** LogLM's per-part lines */
  loglm?: ReactNode
  /** the row's own switch */
  linearTicketing?: string
  toggle: ReactNode
  /** OAuth sign-in: status, Connect and Disconnect */
  signIn?: ReactNode
  /** why an action below is refused on this deployment, said before a click */
  notice?: string | null
  /** Fix / Configure, Fetch rules, Remove */
  actions: ReactNode
  onClose: () => void
}) {
  // captured on window, so Escape closes only this drawer and not Ask Vigil's dock under it
  const closeRef = useRef(onClose)
  closeRef.current = onClose
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      e.preventDefault()
      e.stopPropagation()
      closeRef.current()
    }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [])
  // focus goes back to what opened it (the row, or its ⋯ button), read before the close button takes focus
  const [opener] = useState(() => document.activeElement as HTMLElement | null)
  useEffect(
    () => () => {
      if (opener?.isConnected) opener.focus({ preventScroll: true })
    },
    [opener],
  )

  const phrase = rowPhrase(row)
  const note = attentionNote(row)
  const facts = row.judgement?.state === 'switched_off' ? '' : factsPhrase(row.judgement?.record?.facts)
  const fix = needsAttention(row)

  return (
    <OverlayPortal>
      <div className="vg-side-scrim" onMouseDown={onClose}>
        <aside className="vg-side-panel" role="dialog" aria-modal="true" aria-label={`${title} details`} onMouseDown={(e) => e.stopPropagation()}>
          <div className="int-drawer-head">
            <span className="flex flex-col gap-[3px] grow min-w-0">
              <span className="int-drawer-title">
                {title}
                <LevelBadge level={row.level} variant="pill" />
              </span>
              <span className="vg-side-hint">{category}</span>
            </span>
            <button type="button" className="vg-side-close" aria-label="Close" onClick={onClose} autoFocus>
              <Icon name="close" size={16} />
            </button>
          </div>

          <div className="int-sec">
            <span className="int-sec-h">What it does</span>
            <p className="int-detail-p">{description}</p>
          </div>

          <div className="int-sec">
            <span className="int-sec-h">Health and diagnostics</span>
            <dl className="int-detail-kv">
              {linearTicketing && <><dt>Case ticketing</dt><dd>{linearTicketing}</dd></>}
              <dt>{linearTicketing ? 'Agent tools' : 'Status'}</dt>
              <dd>{STATUS_LABELS[tileState(row)]}</dd>
              {/* a fault's wording is in the note already: once is enough */}
              {phrase && !note.includes(phrase) && (
                <>
                  <dt>{row.judgement?.state === 'healthy' ? 'Last verified' : 'Health'}</dt>
                  <dd>{phrase}</dd>
                </>
              )}
              {note && (
                <>
                  <dt>{fix ? 'Needs' : 'Note'}</dt>
                  <dd className={fix ? 'poor' : undefined}>{note}</dd>
                </>
              )}
              {facts && (
                <>
                  <dt>Read from it</dt>
                  <dd>{facts}</dd>
                </>
              )}
              <dt>{linearTicketing ? 'Agent switch' : 'Switch'}</dt>
              <dd>{toggle}</dd>
            </dl>
            {loglm && <div className="int-detail-lines">{loglm}</div>}
          </div>

          {signIn && (
            <div className="int-sec">
              <span className="int-sec-h">{linearTicketing ? 'Agent sign-in · OAuth' : 'Sign-in'}</span>
              {signIn}
            </div>
          )}

          {managedBy && (
            <div className="int-sec">
              <span className="int-sec-h">Settings</span>
              <p className="int-detail-p">
                Managed by <span className="mono">{managedBy.file}</span>
                {managedBy.pending && ' · a change waits'}
              </p>
            </div>
          )}

          {notice && (
            <div className="int-sec">
              <div className="settings-banner warn" role="status"><Icon name="alert" size={14} /><span>{notice}</span></div>
            </div>
          )}

          <div className="vg-side-foot int-detail-foot">{actions}</div>
        </aside>
      </div>
    </OverlayPortal>
  )
}
