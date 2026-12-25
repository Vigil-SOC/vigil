import { useEffect, useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { consoleApi } from '../../services/api'
import { Icon } from '../../shared/icons'
import { VigilLogo } from '../../shared/VigilLogo'
import { feedbackHref, userInitials } from '../../shell/UserMenu'

interface RailStep {
  /** the step's place among all of setup's steps; the rail numbers only the ones shown */
  index: number
  title: string
  sub: string
}

export function TopBar() {
  const { user } = useAuth()
  const [version, setVersion] = useState('')

  useEffect(() => {
    let live = true
    consoleApi
      .getHealth()
      .then((res) => {
        const value = (res.data as { version?: string } | undefined)?.version
        if (live && value) setVersion(value)
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [])

  return (
    <header className="su-top">
      <div className="su-brand">
        <VigilLogo className="vg-logo" />
        <span className="su-brand-sep" />
        <span className="su-brand-name">Setup</span>
      </div>
      <div className="su-top-end">
        <a
          className="su-feedback"
          href={feedbackHref('setup', version)}
          target="_blank"
          rel="noreferrer"
        >
          <Icon name="feedback" size={15} />
          Feedback
        </a>
        {user && <span className="vg-avatar" aria-label="Signed in as you">{userInitials(user)}</span>}
      </div>
    </header>
  )
}

/** a step's rail mark: its number, a tick, or "!" when its checks say Needs you */
export type RailMark = 'number' | 'tick' | 'warning'

interface RailProps {
  steps: readonly RailStep[]
  /** a step's index; -1 when no step is active (the done page) */
  active: number
  /** by the step's own number, index + 1 */
  mark: (n: number) => RailMark
  onPick: (index: number) => void
  /** absent for someone who may not turn demo data on */
  onDemo: (() => void) | null
  demoBusy: boolean
}

export function Rail({ steps, active, mark, onPick, onDemo, demoBusy }: RailProps) {
  return (
    <aside className="su-rail" aria-label="Setup steps">
      <span className="su-rail-head">Set up Vigil</span>
      {steps.map((s, i) => {
        const m = mark(s.index + 1)
        return (
          <button
            key={s.title}
            type="button"
            className={`su-rail-item${s.index === active ? ' on' : ''}${m === 'tick' ? ' passed' : ''}${m === 'warning' ? ' warning' : ''}`}
            aria-current={s.index === active ? 'step' : undefined}
            onClick={() => onPick(s.index)}
          >
            <span className="su-rail-n">
              {m === 'tick' ? (
                <Icon name="check" size={13} />
              ) : m === 'warning' ? (
                <span role="img" aria-label="Needs you" title="Needs you">
                  !
                </span>
              ) : (
                i + 1
              )}
            </span>
            <span>
              <span className="su-rail-t">{s.title}</span>
              <span className="su-rail-s">{s.sub}</span>
            </span>
          </button>
        )
      })}
      <span className="su-rail-gap" />
      <div className="su-guide">
        <span className="su-guide-t">
          <Icon name="info" size={15} />
          Guidance continues after setup
        </span>
        <p>
          Setup in the top bar shows what is left, Home keeps a checklist, and empty screens tell you
          what to connect.
        </p>
      </div>
      {onDemo && (
        <button type="button" className="su-demo" disabled={demoBusy} onClick={onDemo}>
          Look around: skip setup and use demo data
        </button>
      )}
    </aside>
  )
}
