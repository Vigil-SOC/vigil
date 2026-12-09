import { useEffect, useRef } from 'react'
import './kit.css'

/**
 * Where copyText answered 'manual': the browser allowed no copy, so the text
 * sits selected in a readonly box for the person to copy with the keyboard.
 */
export function ManualCopy({
  text,
  label,
  rows = 6,
  onClose,
}: {
  text: string
  /** what is copied, for the box's accessible name ("rows", "case id") */
  label: string
  rows?: number
  onClose?: () => void
}) {
  const ref = useRef<HTMLTextAreaElement>(null)
  useEffect(() => {
    ref.current?.focus()
    ref.current?.select()
  }, [text])
  return (
    <div className="manual-copy" onClick={(event) => event.stopPropagation()}>
      <p className="manual-copy-hint" role="status">
        This browser blocked the copy. The text is selected below: press <kbd>Ctrl</kbd>+<kbd>C</kbd> (<kbd>⌘</kbd>+<kbd>C</kbd> on a Mac), then paste.
      </p>
      <textarea
        ref={ref}
        className="manual-copy-box"
        readOnly
        wrap="off"
        spellCheck={false}
        rows={rows}
        value={text}
        aria-label={`${label} to copy`}
        onFocus={(event) => event.currentTarget.select()}
      />
      {onClose && (
        <div className="manual-copy-actions">
          <button type="button" className="btn ghost" onClick={onClose}>Done</button>
        </div>
      )}
    </div>
  )
}
