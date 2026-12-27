/* Scoped under .soc-console (no portal, so the dark theme styles apply) and
   carrying the a11y affordances raw divs lack: Esc, focus return, outside
   click, role/aria. */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type InputHTMLAttributes,
  type TextareaHTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type RefObject,
} from 'react'
import { createPortal } from 'react-dom'
import { Icon, type IconName } from './icons'

/** Where fixed overlays mount: a node in `.soc-console` outside `.main`, which as a size
    container would otherwise become their containing block and clip them to the content area. */
export const OverlayHost = createContext<HTMLElement | null>(null)

/** Renders a fixed overlay (dialog, side drawer) into the console's overlay host; inline outside the console. */
export function OverlayPortal({ children }: { children: ReactNode }) {
  const host = useContext(OverlayHost)
  return host ? createPortal(children, host) : <>{children}</>
}

// Popup and portal-backed Select nest, so Escape is scoped to the most recently
// opened layer — one keypress must not dismiss both.
const escapeLayers: symbol[] = []

function addEscapeLayer(layer: symbol) {
  escapeLayers.push(layer)
}

function removeEscapeLayer(layer: symbol) {
  const index = escapeLayers.lastIndexOf(layer)
  if (index >= 0) escapeLayers.splice(index, 1)
}

function isTopEscapeLayer(layer: symbol) {
  return escapeLayers[escapeLayers.length - 1] === layer
}

export interface OverlayFocusOptions {
  open: boolean
  onClose: () => void
  /** Element to focus when the overlay opens (modal panel, drawer aside, chat input). */
  panelRef?: RefObject<HTMLElement | null>
  /** Explicit trigger element to return focus to on close; defaults to document.activeElement on open. */
  returnFocusRef?: RefObject<HTMLElement | null>
  /** Fallback lookup if the captured opener detached while open (e.g. a re-rendered list row). */
  fallbackFocus?: () => HTMLElement | null
  /** 'always' for modals/drawers (restore on any close); 'escape' for popovers/menus (restore only on Escape). */
  restoreFocus?: 'always' | 'escape'
  /** Guard before Escape dismisses the layer (e.g. ignore Escape inside a text input). */
  allowEscape?: (e: KeyboardEvent) => boolean
  /** Outside-click check for non-modal popovers: returns true if the target belongs to the trigger or popover. */
  containsTarget?: (target: Node) => boolean
  label?: string
}

/** Shared open/close focus management and escape-layer stack for modals, drawers, and custom popovers. */
export function useOverlayFocus({
  open,
  onClose,
  panelRef,
  returnFocusRef,
  fallbackFocus,
  restoreFocus = 'always',
  allowEscape,
  containsTarget,
  label = 'overlay',
}: OverlayFocusOptions) {
  const escapeLayerRef = useRef(Symbol(label))
  // Keep latest callbacks in refs so the effect only depends on `open` and never re-runs on render.
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const fallbackRef = useRef(fallbackFocus)
  fallbackRef.current = fallbackFocus
  const allowEscapeRef = useRef(allowEscape)
  allowEscapeRef.current = allowEscape
  const containsTargetRef = useRef(containsTarget)
  containsTargetRef.current = containsTarget
  const restoreFocusRef = useRef(restoreFocus)
  restoreFocusRef.current = restoreFocus

  useEffect(() => {
    if (!open) return
    const escapeLayer = escapeLayerRef.current
    addEscapeLayer(escapeLayer)
    const opener = document.activeElement as HTMLElement | null
    const trigger = returnFocusRef?.current
    let escaped = false
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || !isTopEscapeLayer(escapeLayer)) return
      if (allowEscapeRef.current && !allowEscapeRef.current(e)) return
      escaped = true
      e.preventDefault()
      e.stopImmediatePropagation()
      onCloseRef.current()
    }
    // Capture phase so popovers inside a drawer (whose aside stops mousedown propagation) still see outside clicks.
    const onDoc = containsTargetRef.current
      ? (e: MouseEvent) => {
          if (!containsTargetRef.current?.(e.target as Node)) onCloseRef.current()
        }
      : null
    document.addEventListener('keydown', onKey)
    if (onDoc) document.addEventListener('mousedown', onDoc, true)
    panelRef?.current?.focus()
    return () => {
      document.removeEventListener('keydown', onKey)
      if (onDoc) document.removeEventListener('mousedown', onDoc, true)
      removeEscapeLayer(escapeLayer)
      if (restoreFocusRef.current === 'always' || escaped) {
        const target =
          trigger && trigger.isConnected
            ? trigger
            : opener && opener !== document.body && opener.isConnected
              ? opener
              : fallbackRef.current?.()
        target?.focus?.(restoreFocusRef.current === 'escape' ? { preventScroll: true } : undefined)
      }
    }
  }, [open, panelRef, returnFocusRef])
}

/** Keyboard navigation for role="menu" popovers: ArrowUp/ArrowDown/Home/End move between items,
    and Tab closes the menu while letting native Tab advance from the trigger. */
export function useMenuKeys(
  open: boolean,
  menuRef: RefObject<HTMLElement | null>,
  triggerRef: RefObject<HTMLElement | null>,
  onClose: () => void,
  initialFocus: 'first' | 'last' = 'first',
) {
  useEffect(() => {
    if (!open) return
    const items = menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]:not([disabled])')
    if (!items?.length) return
    const target = initialFocus === 'last' ? items[items.length - 1] : items[0]
    target?.focus({ preventScroll: true })
  }, [open, initialFocus, menuRef])

  return useCallback(
    (e: ReactKeyboardEvent<HTMLElement>) => {
      if (e.key === 'Tab') {
        // Make inline menus inert before native Tab runs from triggerRef so forward Tab skips the unmounting items.
        if (menuRef.current) menuRef.current.inert = true
        onClose()
        triggerRef.current?.focus({ preventScroll: true })
        return
      }
      const items = [...(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]:not([disabled])') ?? [])]
      if (!items.length) return
      const at = items.indexOf(document.activeElement as HTMLElement)
      let next: number
      if (e.key === 'ArrowDown') next = at < 0 ? 0 : (at + 1) % items.length
      else if (e.key === 'ArrowUp') next = at < 0 ? items.length - 1 : (at - 1 + items.length) % items.length
      else if (e.key === 'Home') next = 0
      else if (e.key === 'End') next = items.length - 1
      else return
      e.preventDefault()
      e.stopPropagation()
      items[next]?.focus({ preventScroll: true })
    },
    [menuRef, triggerRef, onClose],
  )
}

/** keeps non-button elements given role="button"/"switch" keyboard-operable */
export function activateOnKey(fn: () => void) {
  return (e: ReactKeyboardEvent) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      fn()
    }
  }
}

export function EmptyState({
  icon = 'info',
  title,
  body,
  primary,
  secondary,
  compact = false,
  table = false,
  loading = false,
  error = false,
}: {
  icon?: IconName
  title: ReactNode
  body?: ReactNode
  primary?: { label: ReactNode; onClick: () => void; icon?: IconName }
  secondary?: { label: ReactNode; onClick: () => void; icon?: IconName }
  compact?: boolean
  table?: boolean
  /** live region, so screen readers hear the transition */
  loading?: boolean
  error?: boolean
}) {
  const content = (
    <div
      className={`empty-state${compact ? ' compact' : ''}`}
      role={loading ? 'status' : error ? 'alert' : undefined}
      aria-live={loading ? 'polite' : error ? 'assertive' : undefined}
    >
      <div className="empty-state-icon"><Icon name={icon} size={compact ? 18 : 24} /></div>
      <div className="empty-state-copy">
        <h3>{title}</h3>
        {body && <p>{body}</p>}
      </div>
      {(primary || secondary) && (
        <div className="empty-state-actions">
          {secondary && (
            <button className="btn ghost" onClick={secondary.onClick}>
              {secondary.icon && <Icon name={secondary.icon} />}
              {secondary.label}
            </button>
          )}
          {primary && (
            <button className="btn primary" onClick={primary.onClick}>
              {primary.icon && <Icon name={primary.icon} />}
              {primary.label}
            </button>
          )}
        </div>
      )}
    </div>
  )
  return table ? <div className={`empty-state-table${compact ? ' compact' : ''}`}>{content}</div> : content
}

export function Popup({
  open,
  onClose,
  title,
  children,
  width = 560,
  dismissible = true,
  centered = false,
}: {
  open: boolean
  onClose: () => void
  title: ReactNode
  children: ReactNode
  // A number is pixels; a string is any CSS width. .modal's max-width keeps it inside
  // the viewport either way.
  width?: number | string
  // false: only the dialog's own buttons close it (a step the person must finish)
  dismissible?: boolean
  // true: centered vertically too, rather than hanging from the top
  centered?: boolean
}) {
  const panelRef = useRef<HTMLDivElement>(null)
  const titleId = useId()

  useOverlayFocus({
    open,
    onClose,
    panelRef,
    restoreFocus: 'always',
    allowEscape: () => dismissible,
    label: 'popup',
  })

  if (!open) return null
  return (
    <OverlayPortal>
      <div className={`modal-overlay${centered ? ' modal-overlay-centered' : ''}`} onClick={dismissible ? onClose : undefined}>
        <div
          ref={panelRef}
          className="modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          tabIndex={-1}
          style={{ width }}
          onClick={(e) => e.stopPropagation()}
        >
          <div className="modal-head">
            <h3 id={titleId}>{title}</h3>
            {dismissible && <button className="modal-x" title="Close" aria-label="Close" onClick={onClose}><Icon name="close" size={16} /></button>}
          </div>
          <div className="modal-body">{children}</div>
        </div>
      </div>
    </OverlayPortal>
  )
}

interface DropOption {
  value: string
  label: string
  // toolbar Select only: a right-aligned count, a state dot (a CSS colour) and a hover note
  count?: number
  dot?: string
  title?: string
}

const MENU_GAP = 4 // between the trigger and its menu
const EDGE = 8 // the least room a menu leaves at the window's edge
const MIN_BELOW = 160 // below this, a menu that doesn't fit opens above when there's more room

export function FilterButton({
  activeCount,
  onClearAll,
  children,
}: {
  activeCount: number
  onClearAll?: () => void
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)

  useOverlayFocus({
    open,
    onClose: () => setOpen(false),
    returnFocusRef: triggerRef,
    restoreFocus: 'escape',
    // a Select inside the panel portals its menu out, so a pick there is not outside
    containsTarget: (t) => Boolean(ref.current?.contains(t) || (t as Element).closest?.('.field-menu')),
    label: 'filters',
  })

  return (
    <div
      className="drop"
      ref={ref}
      onBlur={(e) => {
        const next = e.relatedTarget as Element | null
        if (open && next && !ref.current?.contains(next) && !next.closest?.('.field-menu')) setOpen(false)
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className={`btn ghost${activeCount > 0 ? ' has-filters' : ''}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="filter" /> Filters
        {activeCount > 0 && <span className="filter-badge">{activeCount}</span>}
      </button>
      {open && (
        <div className="filter-pop" role="dialog" aria-label="Filters">
          <div className="filter-pop-head">
            <span className="filter-pop-title"><Icon name="filter" size={13} /> Filters</span>
            {activeCount > 0 && onClearAll && (
              <button className="filter-clear-all" onClick={onClearAll}>Clear all</button>
            )}
          </div>
          {children}
        </div>
      )}
    </div>
  )
}

export function FilterGroup({
  label,
  value,
  options,
  onSelect,
}: {
  label: string
  value: string
  options: DropOption[]
  onSelect: (value: string) => void
}) {
  return (
    <div className="filter-grp">
      <span className="filter-grp-label">{label}</span>
      <div className="filter-opts">
        {options.map((o) => (
          <button
            key={o.value}
            className={`filter-opt${o.value === value ? ' on' : ''}`}
            onClick={() => onSelect(o.value)}
          >
            {o.label}
          </button>
        ))}
      </div>
    </div>
  )
}

export function Select({
  value,
  options,
  onSelect,
  placeholder = 'Select…',
  searchable = false,
  disabled,
  name,
  label,
  menuNote,
}: {
  value: string
  options: DropOption[]
  onSelect: (value: string) => void
  placeholder?: string
  // an accessible name, for a Select with no wrapping <label>
  label?: string
  // adds a filter input to the open menu, for long option lists
  searchable?: boolean
  disabled?: boolean
  // the toolbar look: the button reads `name: value`, sizes to its text and takes
  // the accent while the value is not the first ("All") option
  name?: string
  // shown in the open menu only, under the options
  menuNote?: string
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const ref = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const escapeLayerRef = useRef(Symbol('select'))
  const listId = useId()
  // a fixed-position portal, to escape overflow clipping (cards, .table-wrap,
  // the scrolling settings pane); anchored to the trigger's rect
  const [anchor, setAnchor] = useState<DOMRect | null>(null)
  // where the measured menu goes; until then it renders hidden at the trigger
  const [geom, setGeom] = useState<{ left: number; top?: number; bottom?: number; maxHeight: number } | null>(null)
  // the side chosen when the menu opened, kept while a filter shrinks the list
  const sideRef = useRef<'below' | 'above' | null>(null)
  // set on open, so the first measured frame reveals the selected option
  const revealOnOpen = useRef(false)
  const toolbar = name !== undefined
  const current = options.find((o) => o.value === value)

  const needle = query.trim().toLowerCase()
  // stable across renders (hover re-renders), so the measuring effect doesn't re-run
  const shown = useMemo(
    () =>
      needle
        ? options.filter((o) => o.label.toLowerCase().includes(needle) || o.value.toLowerCase().includes(needle))
        : options,
    [needle, options],
  )
  const optionId = useCallback((i: number) => `${listId}-opt-${i}`, [listId])

  // keep the previous rect when the trigger hasn't moved, so nothing re-measures
  const place = useCallback(() => {
    const el = ref.current
    if (!el) return
    const r = el.getBoundingClientRect()
    setAnchor((p) => (p && p.x === r.x && p.y === r.y && p.width === r.width && p.height === r.height ? p : r))
  }, [])

  // scroll only the menu (never the settings pane or the page) to bring an option into view
  const revealOption = useCallback(
    (i: number) => {
      const menu = menuRef.current
      const opt = document.getElementById(optionId(i))
      if (!menu || !opt) return
      const top = menu.getBoundingClientRect().top + menu.clientTop
      const inset = parseFloat(getComputedStyle(menu).scrollPaddingTop) || 0 // under the sticky filter
      const b = opt.getBoundingClientRect()
      const before = b.top - (top + inset)
      const after = b.bottom - (top + menu.clientHeight)
      menu.scrollTop += before < 0 ? before : Math.max(0, after)
    },
    [optionId],
  )

  // Measure the open menu: under the trigger and left-aligned when it fits (today's
  // geometry), else aligned to the trigger's right edge; capped at the window's
  // height, scrolling inside, and above the trigger only when under it is cramped.
  useLayoutEffect(() => {
    const menu = menuRef.current
    if (!open || !anchor || !menu) return
    const prevMax = menu.style.maxHeight
    const prevLeft = menu.style.left
    // measuring at full height clamps scrollTop to 0; put it back after
    const scrollTop = menu.scrollTop
    menu.style.maxHeight = 'none'
    menu.style.left = '0px'
    const w = menu.offsetWidth
    const natural = Math.min(menu.scrollHeight + 2, toolbar ? 400 : 280)
    menu.style.maxHeight = prevMax
    menu.style.left = prevLeft
    menu.scrollTop = scrollTop
    const vw = document.documentElement.clientWidth
    const vh = window.innerHeight
    let left = anchor.left
    if (left + w > vw - EDGE) left = anchor.right - w
    left = Math.max(EDGE, Math.min(left, vw - EDGE - w))
    const below = vh - anchor.bottom - MENU_GAP - EDGE
    const above = anchor.top - MENU_GAP - EDGE
    // under the trigger unless that leaves too little room and above has more
    sideRef.current ??= below >= Math.min(natural, MIN_BELOW) || below >= above ? 'below' : 'above'
    // an above menu hangs from its bottom edge, so it shrinks toward the trigger
    const next =
      sideRef.current === 'below'
        ? { left, top: anchor.bottom + MENU_GAP, maxHeight: Math.min(natural, Math.max(below, 0)) }
        : { left, bottom: vh - anchor.top + MENU_GAP, maxHeight: Math.min(natural, Math.max(above, 0)) }
    setGeom((g) =>
      g && g.left === next.left && g.top === next.top && g.bottom === next.bottom && g.maxHeight === next.maxHeight ? g : next,
    )
  }, [open, anchor, shown, toolbar, menuNote])

  const openMenu = () => {
    setQuery('')
    setActive(Math.max(0, options.findIndex((o) => o.value === value)))
    setGeom(null)
    sideRef.current = null
    revealOnOpen.current = true
    place() // a fresh rect, so the first frame doesn't measure against a stale one
    setOpen(true)
  }
  // the filter input unmounts with the menu, so hand focus back to the trigger
  const closeMenu = () => {
    setOpen(false)
    if (searchable) triggerRef.current?.focus({ preventScroll: true })
  }
  const closeMenuRef = useRef(closeMenu)
  closeMenuRef.current = closeMenu
  const choose = (o: DropOption) => {
    onSelect(o.value)
    closeMenu()
  }

  // Latest-render key handler; the effect below reads it through the ref so the
  // document listener (and its Escape layer position) isn't re-registered per keystroke.
  const onMenuKey = useRef<(e: KeyboardEvent) => void>(() => undefined)
  onMenuKey.current = (e) => {
    const last = shown.length - 1
    let next: number
    if (e.key === 'ArrowDown') next = Math.min(active + 1, last)
    else if (e.key === 'ArrowUp') next = Math.max(active - 1, 0)
    // in the filter input, Home/End move the caret
    else if (e.key === 'Home' && !searchable) next = 0
    else if (e.key === 'End' && !searchable) next = last
    else if (e.key === 'Enter') {
      e.preventDefault()
      if (shown[active]) choose(shown[active])
      return
    } else return
    e.preventDefault()
    const i = Math.max(next, 0)
    setActive(i)
    revealOption(i)
  }

  useEffect(() => {
    if (!open) return
    const escapeLayer = escapeLayerRef.current
    addEscapeLayer(escapeLayer)
    place()
    const onDoc = (e: MouseEvent) => {
      const t = e.target as Node
      if (ref.current?.contains(t) || menuRef.current?.contains(t)) return
      setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (!isTopEscapeLayer(escapeLayer)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopImmediatePropagation()
        closeMenuRef.current()
      } else onMenuKey.current(e)
    }
    document.addEventListener('mousedown', onDoc)
    document.addEventListener('keydown', onKey)
    // capture: any scroll container, except the menu's own scroll, which doesn't move
    // the trigger and, re-measured, sent the list back to the top
    const onScroll = (e: Event) => {
      if (e.target instanceof Node && menuRef.current?.contains(e.target)) return
      place()
    }
    // the geometry depends on the viewport even when the trigger didn't move
    const onResize = () => {
      if (ref.current) setAnchor(ref.current.getBoundingClientRect())
    }
    window.addEventListener('resize', onResize)
    window.addEventListener('scroll', onScroll, true)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      document.removeEventListener('keydown', onKey)
      removeEscapeLayer(escapeLayer)
      window.removeEventListener('resize', onResize)
      window.removeEventListener('scroll', onScroll, true)
    }
  }, [open, place])
  // reveal the selected option once the menu is measured; hover never scrolls
  useLayoutEffect(() => {
    if (open && geom && revealOnOpen.current) {
      revealOnOpen.current = false
      revealOption(active)
    }
  }, [open, geom, active, revealOption])

  const root = ref.current?.closest('.soc-console') as HTMLElement | null
  const menu =
    open && anchor ? (
      <div
        ref={menuRef}
        className={`drop-menu field-menu${searchable ? ' searchable' : ''}${toolbar ? ' toolbar' : ''}`}
        // above the modal overlay (70), so a Select inside a Popup isn't hidden
        style={{
          position: 'fixed',
          left: geom?.left ?? anchor.left,
          top: geom ? (geom.top ?? 'auto') : anchor.bottom + MENU_GAP,
          bottom: geom?.bottom ?? 'auto',
          // a field's menu matches its trigger; a toolbar menu sizes to its options (CSS)
          ...(toolbar ? {} : { width: `min(${anchor.width}px, calc(100vw - ${2 * EDGE}px))`, minWidth: 0 }),
          maxHeight: geom?.maxHeight,
          // unmeasured, it is transparent rather than hidden, so the filter input can take autoFocus
          ...(geom ? {} : { opacity: 0, pointerEvents: 'none' as const }),
          right: 'auto',
          zIndex: 80,
        }}
      >
        {searchable && (
          <input
            autoFocus
            className="drop-search"
            type="text"
            role="combobox"
            aria-expanded
            aria-controls={listId}
            aria-activedescendant={shown[active] ? optionId(active) : undefined}
            aria-label="Filter options"
            placeholder="Filter…"
            autoComplete="off"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActive(0)
              if (menuRef.current) menuRef.current.scrollTop = 0
            }}
          />
        )}
        <div id={listId} role="listbox">
          {shown.map((o, i) => (
            <button
              key={`o-${o.value}`}
              id={optionId(i)}
              type="button"
              role="option"
              tabIndex={-1}
              aria-selected={o.value === value}
              title={o.title}
              className={`${o.value === value ? 'sel' : ''}${i === active ? ' active' : ''}${o.count === 0 ? ' zero' : ''}`}
              // keep focus on the trigger / filter input
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setActive(i)}
              onClick={() => choose(o)}
            >
              {toolbar ? (
                <>
                  {o.dot && <span className="drop-dot" style={{ background: o.dot }} aria-hidden="true" />}
                  <span className="drop-label">{o.label}</span>
                  {o.count !== undefined && <span className="drop-count">{o.count.toLocaleString()}</span>}
                </>
              ) : (
                o.label
              )}
            </button>
          ))}
          {shown.length === 0 && <div className="drop-empty">No matches</div>}
        </div>
        {menuNote && <div className="drop-menu-note">{menuNote}</div>}
      </div>
    ) : null

  return (
    <div className={`drop field-drop${toolbar ? ' toolbar' : ''}`} ref={ref}>
      <button
        ref={triggerRef}
        type="button"
        className={`field-select${toolbar ? ' toolbar' : ''}${toolbar && value !== options[0]?.value ? ' set' : ''}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={label}
        disabled={disabled}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && !searchable && shown[active] ? optionId(active) : undefined}
        onClick={() => (open ? setOpen(false) : openMenu())}
        onKeyDown={(e) => {
          if (!open && e.key === 'ArrowDown') {
            e.preventDefault()
            openMenu()
          }
        }}
      >
        {toolbar ? (
          <span>
            <span className="field-name">{name}:</span> {current?.label ?? placeholder}
          </span>
        ) : (
          <span className={current ? '' : 'text-tx-3'}>{current?.label ?? placeholder}</span>
        )}
        <span className="dd"><Icon name="chevD" size={13} /></span>
      </button>
      {menu && (root ? createPortal(menu, root) : menu)}
    </div>
  )
}

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label?: ReactNode
  hint?: ReactNode
  error?: string | null
  children: ReactNode
}) {
  return (
    <label className="field">
      {label && <span className="field-label">{label}</span>}
      {children}
      {error ? (
        <span className="field-hint err">{error}</span>
      ) : (
        hint && <span className="field-hint">{hint}</span>
      )}
    </label>
  )
}

export function TextInput({ className = '', ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={`field-input ${className}`.trim()} {...props} />
}

export function NumberInput({ className = '', ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input type="number" className={`field-input ${className}`.trim()} {...props} />
}

// Settings and setup secrets are not logins: without these hints, browser and extension
// managers treat them as passwords and offer saved credentials (#6087).
const NOT_A_LOGIN = {
  autoComplete: 'off',
  'data-1p-ignore': true,
  'data-lpignore': 'true',
  'data-bwignore': true,
  'data-form-type': 'other',
}

/** A masked secret. `login` marks a real sign-in field that password managers may fill. */
export function PasswordInput({ className = '', login = false, ...props }: InputHTMLAttributes<HTMLInputElement> & { login?: boolean }) {
  const [show, setShow] = useState(false)
  return (
    <span className="field-input-wrap">
      <input
        type={show ? 'text' : 'password'}
        className={`field-input has-affix ${className}`.trim()}
        {...(login ? null : NOT_A_LOGIN)}
        {...props}
      />
      <button
        type="button"
        className="field-affix"
        aria-label={show ? 'Hide value' : 'Reveal value'}
        onClick={() => setShow((s) => !s)}
      >
        <Icon name={show ? 'lock' : 'eye'} size={14} />
      </button>
    </span>
  )
}

/** A multi-line secret (a pasted key file): masked until revealed, like PasswordInput. */
export function SecretTextArea({ className = '', ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const [show, setShow] = useState(false)
  return (
    <span className="field-input-wrap">
      <textarea
        rows={6}
        autoComplete="off"
        spellCheck={false}
        className={`field-input field-textarea has-affix${show ? '' : ' masked'} ${className}`.trim()}
        {...props}
      />
      <button
        type="button"
        className="field-affix top"
        aria-label={show ? 'Hide value' : 'Reveal value'}
        onClick={() => setShow((s) => !s)}
      >
        <Icon name={show ? 'lock' : 'eye'} size={14} />
      </button>
    </span>
  )
}

export function Toggle({
  checked,
  onChange,
  disabled,
  label,
  title,
  mixed,
}: {
  checked: boolean
  onChange: (v: boolean) => void
  disabled?: boolean
  label?: string
  title?: string
  /** partially-on state: only changes aria-checked, no visual of its own */
  mixed?: boolean
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={mixed ? 'mixed' : checked}
      aria-label={label}
      title={title}
      disabled={disabled}
      className={`toggle${checked ? ' on' : ''}`}
      onClick={() => !disabled && onChange(!checked)}
    >
      <span className="toggle-knob" />
    </button>
  )
}

export function ToggleRow({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: ReactNode
  hint?: ReactNode
  checked: boolean
  onChange: (v: boolean) => void
  disabled?: boolean
}) {
  return (
    <div className="toggle-row">
      <div className="toggle-row-text">
        <span className="toggle-row-label">{label}</span>
        {hint && <span className="toggle-row-hint">{hint}</span>}
      </div>
      <Toggle checked={checked} onChange={onChange} disabled={disabled} label={typeof label === 'string' ? label : undefined} />
    </div>
  )
}

/** `wide` opts out of the default content max-width, for wide tables */
export function SettingsCard({
  title,
  desc,
  actions,
  wide,
  id,
  children,
}: {
  title: ReactNode
  desc?: ReactNode
  actions?: ReactNode
  wide?: boolean
  id?: string
  children: ReactNode
}) {
  return (
    <section id={id} className={`card card-sq settings-card${wide ? ' wide' : ''}`}>
      <div className="card-h">
        <div className="settings-card-head">
          <h3>{title}</h3>
          {desc && <p>{desc}</p>}
        </div>
        {actions && (
          <>
            <span className="grow" />
            <div className="settings-card-actions">{actions}</div>
          </>
        )}
      </div>
      <div className="card-b">{children}</div>
    </section>
  )
}

export function ConfirmDialog({
  open,
  title,
  body,
  confirmLabel = 'Confirm',
  danger = true,
  busy = false,
  confirmDisabled = false,
  width = 440,
  onConfirm,
  onClose,
}: {
  open: boolean
  title: ReactNode
  body: ReactNode
  confirmLabel?: string
  danger?: boolean
  busy?: boolean
  confirmDisabled?: boolean
  /** Wider for a body that carries a list or table. */
  width?: number
  onConfirm: () => void
  onClose: () => void
}) {
  return (
    <Popup open={open} onClose={onClose} title={title} width={width}>
      <div className="text-sm text-tx-2 leading-relaxed">{body}</div>
      <div className="flex justify-end gap-2.5 mt-5">
        <button className="btn ghost" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button
          className={`btn ${danger ? 'danger' : 'primary'}`}
          onClick={onConfirm}
          disabled={busy || confirmDisabled}
        >
          {busy ? 'Working…' : confirmLabel}
        </button>
      </div>
    </Popup>
  )
}
