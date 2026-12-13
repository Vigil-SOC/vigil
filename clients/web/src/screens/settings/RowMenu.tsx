import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Icon, type IconName } from '../../shared/icons'
import { OverlayPortal } from '../../shared/ui'

export type RowItem = { label: string; icon: IconName; onSelect: () => void }

/** A row's ⋯ menu. Fixed and portaled, as UserMenu's, so the table's scroll box can't clip it.
    Arrows, Tab, Home and End move between items; Escape closes and returns focus to ⋯. */
export default function RowMenu({ label, items }: { label: string; items: RowItem[] }) {
  const [pos, setPos] = useState<{ right: number; maxHeight: number; top?: number; bottom?: number } | null>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!pos) return
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus({ preventScroll: true })
    const onDoc = (e: MouseEvent) => {
      const t = e.target as Node
      if (!btn.current?.contains(t) && !menu.current?.contains(t)) setPos(null)
    }
    // fixed to where ⋯ was: once the page or the table scrolls, it would float off its row (not, say, Ask Vigil's thread)
    const onScroll = (e: Event) => {
      const t = e.target as Node
      if (t === document || t.contains(btn.current)) setPos(null)
    }
    const shut = () => setPos(null)
    document.addEventListener('mousedown', onDoc)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', shut)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', shut)
    }
  }, [pos])

  const toggle = () => {
    if (pos) return setPos(null)
    const r = btn.current!.getBoundingClientRect()
    const right = Math.max(8, window.innerWidth - r.right)
    const below = window.innerHeight - r.bottom - 12
    const above = r.top - 12
    // opens upward when the list doesn't fit below and there is more room above; scrolls when neither fits
    setPos(
      below < items.length * 36 + 24 && above > below
        ? { right, bottom: window.innerHeight - r.top + 4, maxHeight: above }
        : { right, top: r.bottom + 4, maxHeight: below },
    )
  }

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const all = [...(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])]
    const at = all.indexOf(document.activeElement as HTMLElement)
    const go = (i: number) => all[(i + all.length) % all.length]?.focus()
    if (e.key === 'Escape') {
      setPos(null)
      btn.current?.focus()
    } else if (e.key === 'ArrowDown' || (e.key === 'Tab' && !e.shiftKey)) go(at + 1)
    else if (e.key === 'ArrowUp' || (e.key === 'Tab' && e.shiftKey)) go(at - 1)
    else if (e.key === 'Home') go(0)
    else if (e.key === 'End') go(all.length - 1)
    else return
    e.preventDefault()
    e.stopPropagation()
  }

  return (
    <>
      <button
        ref={btn}
        className="btn ghost icon"
        title="More actions"
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={!!pos}
        onClick={toggle}
      >
        <Icon name="more" size={15} />
      </button>
      {pos && (
        <OverlayPortal>
          <div
            ref={menu}
            className="user-pop"
            role="menu"
            aria-label={label}
            onKeyDown={onKey}
            style={{ position: 'fixed', ...pos, zIndex: 80, width: 'auto', minWidth: 190 }}
          >
            {items.map((it) => (
              <button
                key={it.label}
                role="menuitem"
                onClick={() => {
                  setPos(null)
                  btn.current?.focus() // the dialog it opens returns focus here
                  it.onSelect()
                }}
              >
                <Icon name={it.icon} size={14} /> {it.label}
              </button>
            ))}
          </div>
        </OverlayPortal>
      )}
    </>
  )
}
