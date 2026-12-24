import { useEffect, useState } from 'react'
import { configApi } from '../../services/api'
import { DEMO_MODE_CHANGED } from '../settings/useSettings'
import { inputCls } from './CaseSections'

/** Refused at the field when a reopen is sent with no reason. */
export const REOPEN_REASON_NEEDED = 'Say why you are reopening the case.'

/** Whether demo data is on; re-read when Settings changes it. */
function useDemoOn() {
  const [on, setOn] = useState(false)
  useEffect(() => {
    let live = true
    const read = () =>
      configApi
        .getDemoMode()
        .then((res) => { if (live) setOn(Boolean(res.data?.enabled)) })
        .catch(() => {})
    read()
    window.addEventListener(DEMO_MODE_CHANGED, read)
    return () => {
      live = false
      window.removeEventListener(DEMO_MODE_CHANGED, read)
    }
  }, [])
  return on
}

/** Under the field: a refusal, and in demo mode that the reason isn't kept. */
export function ReopenReasonNotes({ error, className }: { error?: string; className?: string }) {
  const demo = useDemoOn()
  if (!demo && !error) return null
  return (
    <span className={`flex flex-col gap-1 text-xs font-normal normal-case tracking-normal text-tx-3 ${className ?? ''}`}>
      {demo && <span>Demo data: this reason isn't kept.</span>}
      {error && <span role="alert" className="text-[13px]" style={{ color: 'var(--crit)' }}>{error}</span>}
    </span>
  )
}

/** Why a case is reopened: required, and kept with the reopen on the case's Record.
 *  `label` false keeps the field's name for screen readers only, for a row of controls. */
export function ReopenReason({ value, onChange, error, disabled, label = true, className }: {
  value: string
  onChange: (value: string) => void
  error?: string
  disabled?: boolean
  label?: boolean
  className?: string
}) {
  const demo = useDemoOn()
  const kept = demo ? '' : label ? "Kept on the case's Record" : 'Kept on the Record'
  const input = (
    <input
      className={inputCls}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      disabled={disabled}
      aria-label={label ? undefined : 'Why reopen'}
      aria-invalid={error ? true : undefined}
      placeholder={label ? kept : ['Why reopen?', kept].filter(Boolean).join(' ')}
    />
  )
  if (!label) return <span className={className}>{input}</span>
  return (
    <label className={`flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3 ${className ?? ''}`}>
      <span>Why reopen</span>
      {input}
      <ReopenReasonNotes error={error} />
    </label>
  )
}
