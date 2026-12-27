import { useRef } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { CasesDetail } from '../screens/cases/CasesScreen'
import { useOverlayFocus } from '../shared/ui'
import type { ChatSeed } from '../shared/types'
import { withDrawer } from './drawerCase'

/** The case page under the header. Expand opens it full page at /cases?case=, noting where it came from. */
export default function CaseDrawer({
  caseId,
  onClose,
  pageKey,
  seed,
  onSeedConsumed,
}: {
  caseId: string
  onClose: () => void
  /** SocConsole's current route key, stored on the pinned thread as page_context. */
  pageKey: string
  seed?: ChatSeed | null
  onSeedConsumed?: () => void
}) {
  const navigate = useNavigate()
  const location = useLocation()

  const asideRef = useRef<HTMLElement>(null)
  // Focus goes into the drawer and back to the row (or whatever opened it) when it closes.
  useOverlayFocus(true, {
    late: true, // after the dock's and menus' document handlers
    onEscape: (event) => {
      // Esc in a text field must not close the drawer and drop what was typed (same guard as the full page)
      const target = event.target as HTMLElement | null
      if (target?.closest?.('input, textarea, select, [contenteditable="true"]')) return false
      onClose()
    },
    focusIn: () => asideRef.current,
    keepIn: () => asideRef.current,
  })

  return (
    <div className="vg-drawer-scrim" onMouseDown={onClose}>
      <aside
        ref={asideRef}
        tabIndex={-1}
        className="vg-case-drawer"
        role="dialog"
        aria-label="Case"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <CasesDetail
          id={caseId}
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
