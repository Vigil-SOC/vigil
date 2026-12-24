import { useId } from 'react'
import { useDemoMode } from './demoMode'

/** Why a closed case is reopened (#7003): kept on its Record, required, and not kept in demo mode. */
export function ReopenReasonField({ value, onChange, error, autoFocus, className }: {
  value: string
  onChange: (value: string) => void
  /** The refusal, shown under the field. */
  error?: string
  autoFocus?: boolean
  className?: string
}) {
  const demo = useDemoMode()
  const id = useId()
  return (
    <div className={className ?? 'flex flex-col gap-1.5 text-xs font-semibold uppercase tracking-wide text-tx-3'}>
      <label htmlFor={id}>Why reopen</label>
      <textarea
        id={id}
        aria-describedby={`${id}-note`}
        className="feedback-box normal-case tracking-normal font-normal"
        rows={2}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="What changed, or what the close got wrong"
        aria-invalid={Boolean(error)}
        autoFocus={autoFocus}
        style={{ minHeight: 0 }}
      />
      {error && <span role="alert" className="text-[13px] normal-case tracking-normal font-normal" style={{ color: 'var(--crit)' }}>{error}</span>}
      <span id={`${id}-note`} className="text-[12px] normal-case tracking-normal font-normal text-tx-3">
        {demo ? 'Demo mode: this reason is not kept.' : 'Kept on the case’s Record.'}
      </span>
    </div>
  )
}
