import { useRef } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { CasesDetail } from '../screens/cases/CasesScreen'
import type { ChatSeed } from '../shared/types'
import { useOverlayFocus } from '../shared/ui'
import { withDrawer } from './drawerCase'

/** The case page under the header. Expand opens it full page at /cases?case=, noting where it came from. */
export default function CaseDrawer({
  caseId,
  parentLabel,
  onClose,
  pageKey,
  seed,
  onSeedConsumed,
}: {
  caseId: string
  parentLabel: string
  onClose: () => void
  /** SocConsole's current route key, stored on the pinned thread as page_context. */
  pageKey: string
  seed?: ChatSeed | null
  onSeedConsumed?: () => void
}) {
  const navigate = useNavigate()
  const location = useLocation()
  const drawerRef = useRef<HTMLElement>(null)
  const caseIdRef = useRef(caseId)
  caseIdRef.current = caseId

  useOverlayFocus({
    open: true,
    onClose,
    panelRef: drawerRef,
    restoreFocus: 'always',
    // Esc in a text field must not close the drawer and drop what was typed (same guard as the full page)
    allowEscape: (event) => !(event.target as HTMLElement | null)?.closest?.('input, textarea, select, [contenteditable="true"]'),
    fallbackFocus: () => document.querySelector<HTMLElement>(`[data-case-id="${CSS.escape(caseIdRef.current)}"]`),
    label: 'case-drawer',
  })

  return (
    <div className="vg-drawer-scrim" onMouseDown={onClose}>
      <aside
        ref={drawerRef}
        tabIndex={-1}
        className="vg-case-drawer"
        role="dialog"
        aria-label="Case"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <CasesDetail
          id={caseId}
          parent={<button type="button" className="vg-side-link" onClick={onClose}>{parentLabel}</button>}
          onBack={onClose}
          onExpand={() =>
            // remember the page the panel was open on, so the full page can hand the case back to it
            navigate(
              { pathname: '/cases', search: `?case=${encodeURIComponent(caseId)}` },
              { state: { origin: { pathname: location.pathname, search: withDrawer(location.search, null) } } },
            )
          }
          pageKey={pageKey}
          seed={seed}
          onSeedConsumed={onSeedConsumed}
        />
      </aside>
    </div>
  )
}
