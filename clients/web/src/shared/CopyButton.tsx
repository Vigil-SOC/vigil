import { useEffect, useState } from 'react'
import { Icon } from './icons'
import { ManualCopy } from './ManualCopy'
import { copyText } from '../utils/copyText'

/** A small copy icon beside a value. Copies `text` and shows a check for a moment; `label` names what is copied ("case id").
 *  Where the browser blocks every copy, the value opens selected beside the button for Ctrl+C. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  const [manual, setManual] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = setTimeout(() => setCopied(false), 1500)
    return () => clearTimeout(timer)
  }, [copied])
  const name = copied ? `Copied ${label}` : `Copy ${label}`
  return (
    <span className="copy-btn-wrap">
      <button
        type="button"
        className="btn ghost icon"
        aria-label={name}
        title={name}
        aria-live="polite"
        onClick={(event) => {
          // Inside a clickable row or header the copy is the only thing the click does.
          event.stopPropagation()
          void copyText(text).then((result) => {
            if (result === 'copied') {
              setManual(false)
              setCopied(true)
            } else {
              setManual(true)
            }
          })
        }}
      >
        <Icon name={copied ? 'check' : 'copy'} size={13} />
      </button>
      {manual && (
        <span className="copy-btn-manual">
          <ManualCopy text={text} label={label} rows={2} onClose={() => setManual(false)} />
        </span>
      )}
    </span>
  )
}
