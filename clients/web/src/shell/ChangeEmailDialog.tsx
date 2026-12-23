import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { requestErrorMessage } from '../screens/login/requestErrorMessage'
import { authApi } from '../services/api'
import { Icon } from '../shared/icons'
import { Field, PasswordInput, Popup, TextInput } from '../shared/ui'

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

/**
 * New address, current password, and a code when MFA is on. A successful
 * change signs the user out everywhere, so the dialog then says so and its
 * only way out is `onSignedOut`.
 */
export default function ChangeEmailDialog({
  open,
  onClose,
  onSignedOut,
}: {
  open: boolean
  onClose: () => void
  onSignedOut: () => void
}) {
  const { user } = useAuth()
  const mfa = !!user?.mfa_enabled
  const currentEmail = user?.email ?? ''
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const formRef = useRef<HTMLFormElement>(null)
  const doneRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    setEmail('')
    setPassword('')
    setCode('')
    setBusy(false)
    setError(null)
    setDone(false)
    setNotice(null)
  }, [open])

  useEffect(() => {
    if (!open) return
    const id = setTimeout(() => (done ? doneRef.current : formRef.current?.querySelector('input'))?.focus(), 0)
    return () => clearTimeout(id)
  }, [open, done])

  const trimmed = email.trim()
  const valid =
    !!trimmed &&
    EMAIL_RE.test(trimmed) &&
    trimmed.toLowerCase() !== currentEmail.toLowerCase() &&
    !!password &&
    (!mfa || !!code.trim())

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!valid || busy) return
    setBusy(true)
    setError(null)
    try {
      const { data } = await authApi.updateMe({
        email: trimmed,
        current_password: password,
        ...(mfa ? { code: code.trim() } : {}),
      })
      setPassword('')
      setCode('')
      setNotice(typeof data?.message === 'string' && data.message ? data.message : null)
      setDone(true)
    } catch (err) {
      setError(requestErrorMessage(err, "Couldn't change your email. Try again."))
    } finally {
      setBusy(false)
    }
  }

  if (done) {
    return (
      <Popup open={open} onClose={onSignedOut} title="Email changed" width={440}>
        <div className="flex flex-col gap-3.5">
          <div className="settings-banner ok" role="status">
            <Icon name="check2" size={14} /> Your email address has been changed.
          </div>
          {notice && (
            <div className="settings-banner info" role="status">
              <Icon name="alert" size={14} /> {notice}
            </div>
          )}
          <p className="text-sm text-tx-2 leading-relaxed" style={{ margin: 0 }}>
            You have been signed out on every device. Sign in again with your new address.
          </p>
          <div className="flex justify-end gap-2.5 mt-1">
            <button ref={doneRef} type="button" className="btn primary" onClick={onSignedOut}>
              Sign in again
            </button>
          </div>
        </div>
      </Popup>
    )
  }

  return (
    <Popup open={open} onClose={() => !busy && onClose()} title="Change email" width={440}>
      <form ref={formRef} className="flex flex-col gap-3.5" onSubmit={submit} noValidate>
        <p className="text-sm text-tx-2 leading-relaxed" style={{ margin: 0 }}>
          When your email changes you will be signed out on every device, and you will
          sign in again with the new address.
        </p>
        {error && (
          <div className="settings-banner err" role="alert">
            <Icon name="alert" size={14} /> {error}
          </div>
        )}
        <Field label="Current email">
          <TextInput type="email" value={currentEmail} disabled />
        </Field>
        <Field label="New email">
          <TextInput
            type="email"
            name="email"
            autoComplete="email"
            value={email}
            disabled={busy}
            onChange={(e) => {
              setEmail(e.target.value)
              setError(null)
            }}
          />
        </Field>
        <Field label="Current password">
          <PasswordInput
            login
            name="current-password"
            autoComplete="current-password"
            value={password}
            disabled={busy}
            onChange={(e) => {
              setPassword(e.target.value)
              setError(null)
            }}
          />
        </Field>
        {mfa && (
          <Field label="Authenticator or recovery code">
            <TextInput
              autoComplete="one-time-code"
              value={code}
              disabled={busy}
              onChange={(e) => {
                setCode(e.target.value)
                setError(null)
              }}
            />
          </Field>
        )}
        <div className="flex justify-end gap-2.5 mt-1">
          <button type="button" className="btn ghost" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn primary" disabled={!valid || busy}>
            {busy ? 'Changing…' : 'Change email'}
          </button>
        </div>
      </form>
    </Popup>
  )
}
