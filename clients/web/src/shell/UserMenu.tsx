import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { configApi } from '../services/api'
import { refusalOf } from '../shared/decisionOffer'
import { Icon } from '../shared/icons'
import { useOverlayFocus } from '../shared/ui'
import { HOME_SETUP_HREF } from '../screens/home/setupHidden'
import { ENTITIES_CLEAR } from './landing'
import { useColorScheme } from '../contexts/ColorSchemeContext'
import { useToast } from './toast'
import TwoStepDialog from './TwoStepDialog'
import ChangePasswordDialog from './ChangePasswordDialog'
import ChangeEmailDialog from './ChangeEmailDialog'
import SignInsDialog from './SignInsDialog'

const FEEDBACK_BASE =
  import.meta.env.VITE_FEEDBACK_URL ||
  'https://github.com/Vigil-SOC/vigil/issues/new?labels=console-feedback'

export function feedbackHref(screen: string, version: string): string {
  const url = new URL(FEEDBACK_BASE)
  url.searchParams.set('title', `Console feedback: ${screen}`)
  url.searchParams.set('body', `Screen: ${screen}\nVersion: ${version || 'unknown'}\n\n`)
  return url.toString()
}

/** two-letter avatar text; /auth/me can send null/omitted full_name even though the TS type is string */
export function userInitials(user: { full_name?: string | null; username?: string }): string {
  return (user.full_name?.trim() || user.username || '')
    .split(/\s+/)
    .filter(Boolean)
    .map((n) => n[0])
    .join('')
    .toUpperCase()
    .slice(0, 2)
}

export default function UserMenu({
  onShowTour,
  setupLeft,
  authBypassed,
  version,
}: {
  onShowTour: () => void
  /** Home's open setup steps, as the shell's chip counts them; null or 0 hides the item */
  setupLeft: number | null
  /** no real account behind the mocked user, so no password to change */
  authBypassed: boolean
  /** the backend's version from /api/health; '' until it answers */
  version: string
}) {
  const { user, logout, hasPermission, can, refreshUser } = useAuth()
  const { notify } = useToast()
  const navigate = useNavigate()
  const { screen } = useParams<{ screen?: string }>()
  const [searchParams, setSearchParams] = useSearchParams()
  const { scheme, setScheme } = useColorScheme()
  const [open, setOpen] = useState(false)
  // ConfirmItHost reopens setup on the way back from the provider, on every page that asks.
  const [twoStepOpen, setTwoStepOpen] = useState(false)
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [emailOpen, setEmailOpen] = useState(false)
  const [signInsOpen, setSignInsOpen] = useState(false)
  const avatarRef = useRef<HTMLButtonElement>(null)
  const ref = useRef<HTMLDivElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState<{ top: number; right: number } | null>(null)

  const place = useCallback(() => {
    const el = ref.current
    if (!el) return
    const r = el.getBoundingClientRect()
    setPos({ top: r.bottom + 6, right: Math.max(8, window.innerWidth - r.right) })
  }, [])

  useEffect(() => {
    if (!open) return
    place()
    const onDoc = (e: MouseEvent) => {
      const t = e.target as Node
      if (ref.current?.contains(t) || menuRef.current?.contains(t)) return
      setOpen(false)
    }
    document.addEventListener('mousedown', onDoc)
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      window.removeEventListener('resize', place)
      window.removeEventListener('scroll', place, true)
    }
  }, [open, place])

  const items = () => [...(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])]
  // the menu opens on its first item; Escape, or an item that closes it, returns to the avatar
  useOverlayFocus(open, {
    onEscape: () => setOpen(false),
    focusIn: () => items()[0],
    returnTo: () => avatarRef.current,
  })

  // the menu-button keys: arrows, Home and End move between items; Tab out closes it
  const onMenuKey = (e: KeyboardEvent) => {
    if (e.key === 'Tab') {
      avatarRef.current?.focus() // Tab carries on from the avatar, not from the end of the page
      setOpen(false)
      return
    }
    const all = items()
    const at = all.indexOf(document.activeElement as HTMLElement)
    const next =
      e.key === 'ArrowDown' ? (at + 1) % all.length
      : e.key === 'ArrowUp' ? (at - 1 + all.length) % all.length
      : e.key === 'Home' ? 0
      : e.key === 'End' ? all.length - 1
      : -1
    if (next < 0) return
    e.preventDefault()
    all[next]?.focus()
  }

  if (!user) return null

  // /auth/me can send null/omitted full_name even though the TS type is string
  const displayName = user.full_name?.trim() || user.username || ''
  const initials = userInitials(user)
  const role = user.role_id.replace(/^role-/, '').replace(/-/g, ' ')
  const current = screen || 'console'

  const toggleScheme = () => {
    const next = scheme === 'dark' ? 'light' : 'dark'
    setScheme(next)
    // the switch is the person's own; only someone who can set the default saves it too
    if (!can('post /api/config/theme')) return
    configApi.setTheme(next).catch((e) => {
      // a role tightened since sign-in: re-read it, so the next switch stays the person's own
      if (refusalOf(e) === 'permission') void refreshUser()
      else notify('err', "Couldn't save the default theme.")
    })
  }

  const handleLogout = async () => {
    setOpen(false)
    await logout()
    navigate('/login')
  }

  const openPasswordDialog = () => {
    setOpen(false)
    // the menu item unmounts with the menu; the dialog returns focus to the avatar
    avatarRef.current?.focus()
    setPasswordOpen(true)
  }

  const openEmailDialog = () => {
    setOpen(false)
    avatarRef.current?.focus()
    setEmailOpen(true)
  }

  // The bell's password-expiry warning links here with ?change_password=1.
  useEffect(() => {
    if (!searchParams.get('change_password') || authBypassed) return
    setPasswordOpen(true)
    const next = new URLSearchParams(searchParams)
    next.delete('change_password')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams, authBypassed])

  // The bell's sign-in-limit notice links here with ?sign_ins=1.
  useEffect(() => {
    if (!searchParams.get('sign_ins')) return
    setSignInsOpen(true)
    const next = new URLSearchParams(searchParams)
    next.delete('sign_ins')
    setSearchParams(next, { replace: true })
  }, [searchParams, setSearchParams])

  const openSignIns = () => {
    setOpen(false)
    avatarRef.current?.focus()
    setSignInsOpen(true)
  }

  const handleSignedOutHere = async () => {
    setPasswordOpen(false)
    setEmailOpen(false)
    setSignInsOpen(false)
    await logout()
    navigate('/login')
  }

  const root = ref.current?.closest('.soc-console') as HTMLElement | null
  const menu =
    open && pos ? (
      <div
        ref={menuRef}
        className="user-pop"
        role="menu"
        aria-label="Account"
        onKeyDown={onMenuKey}
        style={{ position: 'fixed', top: pos.top, right: pos.right, zIndex: 80 }}
      >
        <div className="user-pop-head">
          <span className="user-pop-initials" aria-hidden="true">{initials}</span>
          <span className="user-pop-who">
            <span className="user-pop-name">{displayName}</span>
            <span className="user-pop-sub">
              <span className="user-pop-role">{role}</span>
              {user.mfa_enabled ? ' · MFA enabled' : ''}
            </span>
          </span>
        </div>
        <div className="user-pop-sep" />
        {/* the wizard reads what a hidden-identity role is refused */}
        {hasPermission(ENTITIES_CLEAR) && (
          <button role="menuitem" onClick={() => { setOpen(false); navigate('/setup') }}>
            <Icon name="flow" size={15} /> Setup guide
          </button>
        )}
        {/* the count is Home's steps, not the wizard's, so it opens them like the chip does */}
        {setupLeft ? (
          <button role="menuitem" onClick={() => { setOpen(false); navigate(HOME_SETUP_HREF) }}>
            <Icon name="check" size={15} />
            Finish setup
            <span className="user-pop-note">{setupLeft} left</span>
          </button>
        ) : null}
        <button role="menuitem" onClick={() => { setOpen(false); onShowTour() }}>
          <Icon name="play" size={15} /> Take the tour
        </button>
        <a role="menuitem" href={feedbackHref(current, version)} target="_blank" rel="noreferrer">
          <Icon name="note" size={15} />
          Share feedback
          <span className="user-pop-note">About Vigil{version ? ` · ${version}` : ''}</span>
        </a>
        <button role="menuitem" onClick={toggleScheme}>
          <Icon name={scheme === 'dark' ? 'sun' : 'moon'} size={15} />
          {scheme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        </button>
        <button role="menuitem" onClick={() => { setOpen(false); setTwoStepOpen(true) }}>
          <Icon name="shield" size={15} />
          Two-step sign-in
          <span className="user-pop-note">{user.mfa_enabled ? 'On' : 'Off'}</span>
        </button>
        <button role="menuitem" onClick={() => { setOpen(false); navigate('/settings') }}>
          <Icon name="gear" size={15} /> Settings
        </button>
        {!authBypassed && (
          <button role="menuitem" onClick={openPasswordDialog}>
            <Icon name="lock" size={15} /> Change password
          </button>
        )}
        {!authBypassed && (
          <button role="menuitem" onClick={openEmailDialog}>
            <Icon name="user" size={15} /> Change email
          </button>
        )}
        {!authBypassed && (
          <button role="menuitem" onClick={openSignIns}>
            <Icon name="clock" size={15} /> Your sign-ins
          </button>
        )}
        <button role="menuitem" className="signout" onClick={handleLogout}>
          <Icon name="logout" size={15} /> Sign out
        </button>
      </div>
    ) : null

  const twoStep = <TwoStepDialog open={twoStepOpen} onClose={() => setTwoStepOpen(false)} />
  const dialog = (
    <ChangePasswordDialog
      open={passwordOpen}
      onClose={() => setPasswordOpen(false)}
      onSignedOut={handleSignedOutHere}
    />
  )

  const emailDialog = (
    <ChangeEmailDialog
      open={emailOpen}
      onClose={() => setEmailOpen(false)}
      onSignedOut={handleSignedOutHere}
    />
  )

  const signIns = (
    <SignInsDialog
      open={signInsOpen}
      onClose={() => setSignInsOpen(false)}
      mfa={!!user.mfa_enabled}
      onSignedOut={handleSignedOutHere}
    />
  )

  return (
    <div className="user-menu" ref={ref}>
      <button
        ref={avatarRef}
        className={`vg-avatar${open ? ' active' : ''}`}
        onClick={() => {
          // placed now, so the menu and its first item are there when focus moves in
          if (!open) place()
          setOpen((o) => !o)
        }}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Account menu"
      >
        <span>{initials}</span>
      </button>
      {menu && (root ? createPortal(menu, root) : menu)}
      {root ? createPortal(twoStep, root) : twoStep}
      {passwordOpen && (root ? createPortal(dialog, root) : dialog)}
      {emailOpen && (root ? createPortal(emailDialog, root) : emailDialog)}
      {signInsOpen && (root ? createPortal(signIns, root) : signIns)}
    </div>
  )
}
