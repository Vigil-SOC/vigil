import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { basePath } from '../config/basePath'
import { useAuth } from '../contexts/AuthContext'
import { requestErrorMessage } from '../screens/login/requestErrorMessage'
import api, { confirmApi, mfaApi } from '../services/api'
import { reportSignInEnded } from '../services/signInEnd'
import { cancelPrompt, confirmWithKey, KeyProblem, keysSupported, NoKeyUsed } from '../services/webauthn'
import { CONFIRMATION_REQUIRED, registerStepUp, STEP_UP_MFA_SETUP, type StepUpDetail } from '../services/stepUp'
import { Icon } from '../shared/icons'
import { Field, PasswordInput, Popup } from '../shared/ui'
import TwoStepDialog from './TwoStepDialog'
import { returningFromProvider } from './providerProof'
import { useToast } from './toast'
import { KEY_AFTER_CONTINUE, KeyWaiting } from './SecurityKeyParts'

const SSO_CHANNEL = 'vigil.sso-confirm'

type Pending = { detail: StepUpDetail; resolve: () => void; reject: (reason?: unknown) => void }

// The one place a refused privileged change asks "Confirm it's you" (api.ts hands the refusal
// here and retries the request once this resolves). Mounted once per page:
// the console, the setup wizard and the OAuth consent screen.
export default function ConfirmItHost() {
  const { user } = useAuth()
  const [pending, setPending] = useState<Pending | null>(null)
  const current = useRef<{ promise: Promise<void>; pending: Pending } | null>(null)
  const mfaOn = useRef(false)
  mfaOn.current = !!user?.mfa_enabled

  useEffect(
    () =>
      registerStepUp((detail) => {
        // Requests refused together share one dialog.
        if (current.current) return current.current.promise
        let pendingEntry!: Pending
        const promise = new Promise<void>((resolve, reject) => {
          pendingEntry = { detail, resolve, reject }
        })
        current.current = { promise, pending: pendingEntry }
        setPending(pendingEntry)
        return promise
      }),
    [],
  )

  const finish = (ok: boolean) => {
    const entry = current.current?.pending
    current.current = null
    setPending(null)
    if (ok) entry?.resolve()
    else entry?.reject(new Error('cancelled'))
  }

  // Back from confirming at the provider: say how it went, and drop the marker from the address.
  const location = useLocation()
  const navigate = useNavigate()
  const { notify } = useToast()
  const params = new URLSearchParams(location.search)
  const ssoOutcome = params.get(SSO_OUTCOME)
  // once per arrival, though a dev render runs the effect twice
  const told = useRef<string | null>(null)
  // the provider confirmed who, but not a second factor: set up Vigil's own (#4757)
  const [factorFirst, setFactorFirst] = useState(false)
  // Method-change return: setup reopens on whichever of the three pages it left (#6831).
  const [setupBack, setSetupBack] = useState(returningFromProvider)
  useEffect(() => {
    if (!ssoOutcome || told.current === location.key) return
    told.current = location.key
    if (ssoOutcome === STEP_UP_MFA_SETUP) setFactorFirst(true)
    else if (ssoOutcome === 'locked') notify('err', params.get(SSO_MESSAGE) || 'Account locked.')
    else if (ssoOutcome === 'ok') notify('ok', "Confirmed. Make your change again; Vigil won't ask for a while.")
    else notify('err', "Vigil couldn't confirm it's you at your SSO provider. Try again, signing in as yourself.")
    params.delete(SSO_OUTCOME)
    params.delete(SSO_MESSAGE)
    const rest = params.toString()
    navigate({ pathname: location.pathname, search: rest ? `?${rest}` : '', hash: location.hash }, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ssoOutcome])

  if (factorFirst || setupBack)
    return (
      <TwoStepDialog
        open
        loseTypedText={factorFirst}
        note={
          factorFirst
            ? "Set up two-step sign-in before changes like this. Your SSO provider didn't confirm a second factor, and privileged actions usually need a Vigil one."
            : undefined
        }
        onClose={() => {
          setFactorFirst(false)
          setSetupBack(false)
        }}
      />
    )
  if (!pending) return null
  if (pending.detail.variant === 'sso')
    return (
      <ConfirmAtProvider
        detail={pending.detail}
        onCancel={() => finish(false)}
        onConfirmed={() => finish(true)}
        onMfaFirst={() => {
          finish(false)
          setFactorFirst(true)
        }}
        onEnded={() => {
          reportSignInEnded('too_many_confirmations')
          finish(false)
        }}
      />
    )
  return pending.detail.code === CONFIRMATION_REQUIRED ? (
    <ConfirmIt detail={pending.detail} onDone={finish} />
  ) : (
    // No two-step sign-in yet: set it up (that starts the window), then the change goes through.
    <TwoStepDialog
      open
      loseTypedText
      note={`Two-step sign-in is needed to ${pending.detail.action}.`}
      onClose={() => finish(mfaOn.current)}
    />
  )
}

// The callback's query mark on the way back from the provider.
const SSO_OUTCOME = 'sso_confirm'
// with "locked": the lock's message, as the server words it
const SSO_MESSAGE = 'sso_message'

const newAttempt = () =>
  (crypto.randomUUID?.() || `${Date.now()}-${Math.random()}`).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80)

const startUrl = (attempt: string | null) => {
  const back = window.location.pathname + window.location.search
  const q = new URLSearchParams({ confirm: back })
  if (attempt) {
    q.set('tab', '1')
    q.set('attempt', attempt)
  }
  return `${basePath}/api/auth/sso/start?${q}`
}

/** Keep the access cookie alive: start needs it, and setup/consent do not poll (#6831). */
const renewAccess = () => api.post('/auth/refresh').catch(() => {})

type TabNote = { attempt: string; outcome: string; message: string }

/** No password and no Vigil MFA: confirm at the provider in a new tab; this page stays (#6831). */
function ConfirmAtProvider({
  detail,
  onCancel,
  onConfirmed,
  onMfaFirst,
  onEnded,
}: {
  detail: StepUpDetail
  onCancel: () => void
  onConfirmed: () => void
  onMfaFirst: () => void
  onEnded: () => void
}) {
  const [waiting, setWaiting] = useState(false)
  const [blocked, setBlocked] = useState(false)
  const [sameTabWarn, setSameTabWarn] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const attempt = useRef<string | null>(null)
  const done = useRef({ onConfirmed, onMfaFirst, onEnded })
  done.current = { onConfirmed, onMfaFirst, onEnded }
  const provider = detail.provider || 'your SSO provider'

  useEffect(() => {
    void renewAccess()
    const tick = setInterval(() => void renewAccess(), 60_000)
    return () => clearInterval(tick)
  }, [])

  const take = async (msg: TabNote) => {
    if (!attempt.current || msg.attempt !== attempt.current) return
    if (msg.outcome === 'ok') {
      try {
        const { data } = await api.get('/auth/me')
        if (data?.sign_in?.confirmation_open) return done.current.onConfirmed()
      } catch {
        // the retry below is the server's check; a closed window leaves the dialog
      }
      setNote("Vigil couldn't confirm it's you. Try again.")
      setWaiting(false)
      return
    }
    if (msg.outcome === 'mfa' || msg.outcome === STEP_UP_MFA_SETUP) return done.current.onMfaFirst()
    if (msg.outcome === 'ended') return done.current.onEnded()
    setNote(msg.message || "Vigil couldn't confirm it's you. Try again.")
    setWaiting(false)
  }

  useEffect(() => {
    const onMsg = (msg: TabNote) => {
      if (msg && typeof msg.attempt === 'string') void take(msg)
    }
    let close = () => {}
    if (typeof BroadcastChannel !== 'undefined') {
      const ch = new BroadcastChannel(SSO_CHANNEL)
      ch.onmessage = (e) => onMsg(e.data)
      close = () => ch.close()
    }
    const onStorage = (e: StorageEvent) => {
      if (e.key !== SSO_CHANNEL || !e.newValue) return
      try {
        onMsg(JSON.parse(e.newValue) as TabNote)
      } catch {
        /* ignore a torn write */
      }
    }
    window.addEventListener('storage', onStorage)
    return () => {
      close()
      window.removeEventListener('storage', onStorage)
    }
    // take closes over the latest callbacks
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const openTab = () => {
    const id = newAttempt()
    attempt.current = id
    setNote(null)
    setBlocked(false)
    setSameTabWarn(false)
    // Vigil's own origin, so the desktop app keeps the window.
    const tab = window.open(startUrl(id), 'vigil-sso-confirm')
    if (!tab) {
      attempt.current = null
      setBlocked(true)
      setWaiting(false)
      return
    }
    setWaiting(true)
  }

  const sameTab = () => {
    window.location.assign(startUrl(null))
  }

  return (
    <Popup open onClose={onCancel} title={`Confirm it's you to ${detail.action}`} width={480}>
      <div className="flex flex-col gap-3.5">
        <p className="m-0 text-sm text-tx-2 leading-relaxed">
          You haven't confirmed in the last {detail.window_minutes ?? 10} minutes. You sign in through SSO, so
          you confirm by signing in there again. {provider} opens in a new tab; this page stays as it is, and
          the change goes through once you're confirmed.
        </p>
        {waiting && (
          <p className="m-0 text-sm text-tx-2 leading-relaxed" role="status">
            Waiting for you to confirm at {provider}. You can cancel or try again at any time.
          </p>
        )}
        {blocked && (
          <p className="m-0 text-sm text-tx-2 leading-relaxed" role="alert">
            Vigil couldn't open a new tab. Try again, or confirm in this tab. Confirming in this tab loses
            what you typed on this page.
          </p>
        )}
        {sameTabWarn && (
          <p className="m-0 text-sm text-tx-2 leading-relaxed" role="alert">
            Confirming in this tab leaves this page. What you typed here will be lost, and you'll need to make
            the change again when you come back.
          </p>
        )}
        {note && (
          <span className="field-hint err flex items-start gap-1.5" role="alert" style={{ fontSize: 12 }}>
            <Icon name="alert" size={12} className="flex-none mt-0.5" /> {note}
          </span>
        )}
        <div className="flex flex-wrap justify-end gap-2.5 mt-1">
          <button type="button" className="btn ghost" onClick={onCancel}>
            Cancel
          </button>
          {blocked && !sameTabWarn && (
            <button type="button" className="btn ghost" onClick={() => setSameTabWarn(true)}>
              Confirm in this tab
            </button>
          )}
          {sameTabWarn ? (
            <button type="button" className="btn primary" autoFocus onClick={sameTab}>
              Continue in this tab
            </button>
          ) : (
            <button type="button" className="btn primary" autoFocus onClick={openTab}>
              {waiting || blocked ? 'Try again' : `Confirm at ${provider}`}
            </button>
          )}
        </div>
      </div>
    </Popup>
  )
}

/** "Confirm it's you to …": a current code or a key touch, or the password when the refusal says so; strong adds the password. */
function ConfirmIt({ detail, onDone }: { detail: StepUpDetail; onDone: (ok: boolean) => void }) {
  const strong = detail.variant === 'strong'
  // The refusal says what the server will accept now, not the methods loaded with the page.
  const { user } = useAuth()
  const mfa = detail.accepts === 'code' || (detail.accepts == null && !!user?.mfa_enabled)
  const needPassword = strong || detail.accepts === 'password' || (detail.accepts == null && !mfa)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState<{ field: 'password' | 'code'; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  // Keys: only where this install offers them and the person has one. A person with an app
  // and a key chooses; one with only keys has no code to type.
  const keysOn = mfa && !!user?.security_keys?.available && keysSupported()
  const [held, setHeld] = useState<{ keys: boolean; app: boolean }>({ keys: false, app: true })
  useEffect(() => {
    if (!keysOn) return
    void mfaApi
      .methods()
      .then((res) =>
        setHeld({
          keys: res.data.some((m) => m.type === 'security_key'),
          app: res.data.some((m) => m.type === 'authenticator_app'),
        }),
      )
      .catch(() => {})
  }, [keysOn])
  const [viaKey, setViaKey] = useState(false)
  const keyNow = keysOn && held.keys && (!held.app || viaKey)
  // a one-factor key touch waits in the dialog; a strong one happens after Continue
  const [waiting, setWaiting] = useState(false)
  const attempt = useRef(0)

  // The wrong answer, or the third in a row (401), which ends the sign-in: the console shows it signed out.
  const fail = (err: any, field: 'password' | 'code') => {
    if (err?.response?.status === 401) return onDone(false)
    setError({ field, text: requestErrorMessage(err, "That didn't work. Try again.") })
    setBusy(false)
  }

  const touch = async () => {
    const id = ++attempt.current
    setWaiting(true)
    setError(null)
    try {
      const { assertion, challenge } = await confirmWithKey()
      if (id !== attempt.current) return
      await confirmApi.confirm({ strong: false, assertion, challenge })
      onDone(true)
    } catch (err: any) {
      if (id !== attempt.current) return
      // a cancelled prompt is no key used: nothing was sent
      if (err instanceof KeyProblem && !(err instanceof NoKeyUsed)) setError({ field: 'code', text: err.message })
      else if (!(err instanceof NoKeyUsed)) fail(err, 'code')
      setWaiting(false)
    }
  }
  // closing the dialog ends a prompt still waiting
  useEffect(
    () => () => {
      attempt.current++
      cancelPrompt()
    },
    [],
  )
  // one-factor with a key: the prompt starts as the dialog (or the choice) opens
  useEffect(() => {
    if (!strong && keyNow) void touch()
    else {
      attempt.current++
      cancelPrompt()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [strong, keyNow])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    if (needPassword && !password) return setError({ field: 'password', text: 'Enter your password.' })
    if (mfa && !keyNow && !code) return setError({ field: 'code', text: "That code didn't work. Check the app and try again; codes change every 30 seconds." })
    setBusy(true)
    setError(null)
    try {
      const factor = !mfa ? {} : keyNow ? await confirmWithKey() : { code }
      await confirmApi.confirm({ strong, ...(needPassword ? { password } : {}), ...factor })
      onDone(true)
    } catch (err: any) {
      if (err instanceof KeyProblem) {
        setError({ field: 'code', text: err.message })
        return setBusy(false)
      }
      fail(err, mfa ? 'code' : 'password')
    }
  }

  const err = (field: 'password' | 'code') =>
    error?.field === field && (
      <span className="field-hint err flex items-start gap-1.5" role="alert" style={{ fontSize: 12 }}>
        <Icon name="alert" size={12} className="flex-none mt-0.5" /> {error.text}
      </span>
    )
  const bad = (field: 'password' | 'code') => (error?.field === field ? { borderColor: 'var(--crit)' } : undefined)

  return (
    <Popup open onClose={() => !busy && onDone(false)} title={`Confirm it's you to ${detail.action}`} width={480}>
      <form className="flex flex-col gap-3.5" onSubmit={submit} noValidate>
        <p className="m-0 text-sm text-tx-2 leading-relaxed">
          {strong
            ? 'Changes to your sign-in methods always ask for your password and a second step.'
            : `You haven't confirmed in the last ${detail.window_minutes ?? 10} minutes. Vigil asks again before changes like this.`}
        </p>
        {!strong && keyNow ? (
          <KeyWaiting waiting={waiting}>
            {!waiting && (
              <button type="button" className="data-link" onClick={() => void touch()}>
                Try again
              </button>
            )}
            {held.app && (
              <button type="button" className="data-link" onClick={() => setViaKey(false)}>
                Use an authenticator code instead
              </button>
            )}
          </KeyWaiting>
        ) : null}
        {needPassword && (
          <Field label="Password">
            <PasswordInput
              login
              autoFocus
              autoComplete="current-password"
              aria-invalid={error?.field === 'password'}
              style={bad('password')}
              value={password}
              disabled={busy}
              onChange={(e) => setPassword(e.target.value)}
            />
            {err('password')}
          </Field>
        )}
        {mfa && keyNow && strong && <p className="m-0 text-sm text-tx-2 leading-relaxed">{KEY_AFTER_CONTINUE}</p>}
        {mfa && keyNow && strong && held.app && (
          <button type="button" className="data-link self-start" style={{ padding: 0 }} onClick={() => setViaKey(false)}>
            Use an authenticator code instead
          </button>
        )}
        {mfa && !keyNow && (
          <Field label="Authenticator or recovery code">
            <input
              className="field-input"
              autoFocus={!needPassword}
              autoComplete="one-time-code"
              inputMode="text"
              maxLength={16}
              placeholder="000000"
              aria-invalid={error?.field === 'code'}
              style={{ height: 36, fontFamily: 'var(--mono, ui-monospace, monospace)', letterSpacing: 4, ...bad('code') }}
              value={code}
              disabled={busy}
              // a 6-digit code, or a recovery code
              onChange={(e) => setCode(e.target.value.replace(/[^a-z0-9]/gi, ''))}
            />
            {err('code')}
          </Field>
        )}
        {mfa && !keyNow && keysOn && held.keys && (
          <button type="button" className="data-link self-start" style={{ padding: 0 }} onClick={() => setViaKey(true)}>
            Use a security key or passkey instead
          </button>
        )}
        {keyNow && err('code')}
        <div className="flex justify-end gap-2.5 mt-1">
          <button type="button" className="btn ghost" disabled={busy} onClick={() => onDone(false)}>
            Cancel
          </button>
          {(strong || !keyNow) && (
            <button type="submit" className="btn primary" disabled={busy}>
              {busy ? 'Checking…' : 'Continue'}
            </button>
          )}
        </div>
      </form>
    </Popup>
  )
}
