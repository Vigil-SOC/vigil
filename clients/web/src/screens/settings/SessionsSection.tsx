import { useCallback, useEffect, useState } from 'react'
import { sessionPolicyApi, type SessionPolicy, type SessionPolicyBody } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { utcDayClock } from '../../shared/utc'
import { ConfirmDialog, NumberInput, Select, SettingsCard, Toggle } from '../../shared/ui'
import BreachedListCard from './BreachedListCard'
import type { SectionProps } from './types'

type Rules = SessionPolicyBody['password_character_rules']
type Mfa = SessionPolicyBody['require_mfa']
type Keys = SessionPolicyBody['require_phishing_resistant']
type NumKey =
  | 'idle_standard_minutes' | 'idle_privileged_minutes' | 'absolute_minutes' | 'sign_in_limit'
  | 'password_min_length' | 'password_min_score' | 'password_history' | 'password_max_age_days' | 'password_min_age_days' | 'lockout_threshold' | 'lockout_minutes' | 'dormancy_days'
  | 'personal_token_max_days' | 'service_token_max_days' | 'token_unused_days'
// What the form holds: every field of the body. Sign-in length is one minutes
// value, edited as hours and minutes.
type Form = Record<NumKey, string> & {
  password_character_rules: Rules
  require_mfa: Mfa
  require_phishing_resistant: Keys
  lockout_timed: boolean
  lengthHours: string
  lengthMinutes: string
}

interface FieldDef {
  key: NumKey
  title: string
  hint: string
  unit: string
  /** empty is allowed and reads as `none` */
  optional?: boolean
  none?: string
  /** 0 reads as `none` too */
  zeroIsOff?: boolean
}

const FIELDS: FieldDef[] = [
  {
    key: 'idle_standard_minutes', title: 'Idle limit', unit: 'min', none: 'No idle limit', zeroIsOff: true,
    hint: 'A sign-in with no action from the person for this long ends. Only clicks, keystrokes and page changes count; polling and live streams do not. 0: no idle limit. One exception, stated: a role an admin marks as a wall display (Team & access → Roles) has no idle limit and up to 24 hours, because a wall can\'t re-authenticate when idle; it holds read permissions only.',
  },
  {
    key: 'idle_privileged_minutes', title: 'Idle limit, privileged roles', unit: 'min', none: 'No idle limit', zeroIsOff: true,
    hint: 'Applies to a role that holds any of these permissions: users, roles, audit, integrations, AI autonomy, AI decision approval, sessions. Also how long a Confirm-it\'s-you lasts, up to 12 hours; at 0, 10 minutes. 0: no idle limit.',
  },
  {
    key: 'absolute_minutes', title: 'Sign-in length', unit: 'minutes',
    hint: 'How many minutes a sign-in lasts, however active it was, shown here in hours and minutes. Through single sign-on, when the provider\'s MFA counted, it is counted from that sign-in. Service accounts have this limit only. Raising it does not lengthen a sign-in already open. A wall display role is the exception: up to 24 hours (see Idle limit).',
  },
  {
    key: 'sign_in_limit', title: 'Open sign-ins per account', unit: 'sign-ins', optional: true, none: 'No limit',
    hint: 'The most sign-ins one account holds at once. At the limit, a new sign-in ends the oldest. Empty: no limit.',
  },
  {
    key: 'lockout_threshold', title: 'Failed sign-ins before a lock', unit: 'failures',
    hint: 'Failures in a row that lock an account. Anyone who knows a username can lock that person out. Without mail, only Unlock or the host reset script ends a lock that does not time out. The first lock notifies the person and their managers.',
  },
  {
    key: 'lockout_minutes', title: 'Timed lock length', unit: 'min',
    hint: 'How long a timed lock lasts, and a break-glass account’s lock, which is always timed. A person who keeps failing after it ends is locked again, notified at most once a day, and a long run of failures locks until unlocked.',
  },
  {
    key: 'dormancy_days', title: 'Dormancy period', unit: 'days', optional: true, none: 'Off',
    hint: 'Days without a sign-in or a personal MCP token’s use before an account is deactivated. Empty: off. An account no one uses stays open to anyone who learns its password. Longer periods, or off, leave such accounts open longer. A shorter period warns sooner — one day ahead at 2 days — and the next hourly sweep warns accounts already idle past the new warning point.',
  },
  {
    key: 'password_min_length', title: 'Password length', unit: 'characters',
    hint: 'The fewest characters a new password has. One that is "Vigil", the username or the email is still refused, and a higher strength score can need more characters than this. At sign-in a password is rechecked when the sign-in has no second factor (a person with no MFA, or any sign-in while Require MFA is off) and it is shorter than the lower of 15 and this minimum, when it is on the breached list, or when it is past the maximum age. Raising this minimum sends a person who signs in without a second factor, with a password under that length, to a forced change.',
  },
  {
    key: 'password_min_score', title: 'Password strength', unit: 'of 4',
    hint: 'The score a new password must reach, from 0 to 4. 0 requires no score. 1 is very guessable, 2 somewhat guessable, 3 safely unguessable and 4 very unguessable. A higher score can need more characters than the minimum length. Only a person can lower it.',
  },
  {
    key: 'password_history', title: 'Password history', unit: 'passwords',
    hint: 'How many previous passwords are kept. A new password cannot match any of them. 0 keeps none. The current password is still refused.',
  },
  {
    key: 'password_max_age_days', title: 'Password maximum age', unit: 'days', optional: true, none: 'Off',
    hint: 'A person must change a password older than this at their next sign-in, and is warned in the bell 7 days before. Service accounts are never blocked; managers are warned instead. Empty: passwords do not expire. Only a person can change it.',
  },
  {
    key: 'password_min_age_days', title: 'Password minimum age', unit: 'days', none: 'Off', zeroIsOff: true,
    hint: 'How long after a change before the person may change it again. A forced change, a reset of a locked account, an administrator’s reset and a reported leak are exempt. 0: off.',
  },
  {
    key: 'personal_token_max_days', title: 'Personal token maximum lifetime', unit: 'days',
    hint: 'The longest a person’s API token may last. A person’s token still defaults to 90 days, or this if it is lower. Lowering it also shortens every existing personal token to end no later than this many days from the change, and its holder is told. Raising it never lengthens one. Only a person can raise it.',
  },
  {
    key: 'service_token_max_days', title: 'Service-account token maximum lifetime', unit: 'days',
    hint: 'How long a service account’s API token lasts: its holder has no choice at mint. Lowering it also shortens every existing service-account token, directory sync’s and Medic’s included, so they need renewing sooner. Raising it never lengthens one. Only a person can raise it.',
  },
  {
    key: 'token_unused_days', title: 'Unused-token period', unit: 'days', optional: true, none: 'Off',
    hint: 'Days an API token may go unused before it is revoked. Its holder is reminded 7 days before, and the token is revoked no sooner than 7 days after the reminder. Using it keeps it. Directory sync’s token is exempt while directory sync is on. Empty: off. Longer periods, or off, leave forgotten tokens working longer. Only a person can loosen it.',
  },
]

const RULES: { value: Rules; label: string; text: string }[] = [
  { value: 'none', label: 'Length only', text: 'length only' },
  { value: 'letters_digits', label: 'Letters and digits', text: 'letters and digits' },
  { value: 'four_classes', label: 'Four character classes', text: 'four character classes' },
]
const MFA: { value: Mfa; label: string; text: string }[] = [
  { value: 'off', label: 'Off', text: 'off' },
  { value: 'privileged', label: 'Privileged roles', text: 'privileged roles' },
  { value: 'everyone', label: 'Everyone', text: 'everyone' },
]
const MFA_TITLE = 'Require MFA'
const MFA_HINT = 'Whose sign-in needs two-step verification. Off asks nobody at sign-in except a break-glass account, even people who have set it up; their factor still confirms privileged changes. Someone it covers who has none set up is held at setup until they do. Service accounts are never covered. A single sign-on sign-in meets this and phishing-resistant MFA through the provider.'
const mfaText = (v: string | null | undefined) => MFA.find((m) => m.value === v)?.text ?? String(v)
const KEYS: { value: Keys; label: string; text: string }[] = [
  { value: 'nobody', label: 'Nobody', text: 'nobody' },
  { value: 'privileged', label: 'Privileged roles', text: 'privileged roles' },
  { value: 'everyone', label: 'Everyone', text: 'everyone' },
]
const KEYS_TITLE = 'Require phishing-resistant MFA'
const KEYS_HINT = 'Whose sign-in needs a security key: for them the authenticator app no longer counts, and anyone covered with no key is held at setup until they add one. Never above Require MFA. Only a person with a key can raise it, and only while keys are available; while they are unavailable, covered people sign in with the app, marked as a step-down.'
const keysText = (v: string | null | undefined) => KEYS.find((m) => m.value === v)?.text ?? String(v)
const noKeyText = (n: number) => `${n} ${n === 1 ? 'person has' : 'people have'} no security key; they can't finish signing in until they add one`
const TIMED_TITLE = 'Timed locks'
const TIMED_HINT = 'On: a lock ends after the length set below. Off: a lock holds until an administrator unlocks the account or the person uses a reset link.'
const timedText = (v: boolean) => (v ? 'on' : 'off')

// Display order; the ones that are not plain numbers have their own rows, and 'api_tokens' is a group heading.
const ORDER: (NumKey | 'require_mfa' | 'require_phishing_resistant' | 'lockout_timed' | 'password_character_rules' | 'api_tokens')[] = [
  'idle_standard_minutes', 'idle_privileged_minutes', 'absolute_minutes', 'sign_in_limit',
  'require_mfa', 'require_phishing_resistant', 'lockout_threshold', 'lockout_timed', 'lockout_minutes', 'dormancy_days',
  'password_min_length', 'password_min_score', 'password_history', 'password_character_rules',
  'password_max_age_days', 'password_min_age_days',
  'api_tokens', 'personal_token_max_days', 'service_token_max_days', 'token_unused_days',
]

const RULES_TITLE = 'Password character rules'
const RULES_HINT = 'What a new password must contain besides its length.'
const rulesText = (v: string | null | undefined) => RULES.find((r) => r.value === v)?.text ?? String(v)

const toForm = (p: SessionPolicy): Form => ({
  idle_standard_minutes: String(p.idle_standard_minutes),
  idle_privileged_minutes: String(p.idle_privileged_minutes),
  absolute_minutes: String(p.absolute_minutes),
  lengthHours: String(Math.floor(p.absolute_minutes / 60)),
  lengthMinutes: String(p.absolute_minutes % 60),
  sign_in_limit: p.sign_in_limit == null ? '' : String(p.sign_in_limit),
  password_min_length: String(p.password_min_length),
  password_min_score: String(p.password_min_score),
  password_character_rules: p.password_character_rules,
  password_history: String(p.password_history),
  password_max_age_days: p.password_max_age_days == null ? '' : String(p.password_max_age_days),
  password_min_age_days: String(p.password_min_age_days),
  lockout_threshold: String(p.lockout_threshold),
  lockout_timed: p.lockout_timed,
  lockout_minutes: String(p.lockout_minutes),
  dormancy_days: p.dormancy_days == null ? '' : String(p.dormancy_days),
  personal_token_max_days: String(p.personal_token_max_days),
  service_token_max_days: String(p.service_token_max_days),
  token_unused_days: p.token_unused_days == null ? '' : String(p.token_unused_days),
  require_mfa: p.require_mfa,
  require_phishing_resistant: p.require_phishing_resistant,
})

const lengthText = (minutes: number | null | undefined) => {
  if (minutes == null) return 'None'
  const h = Math.floor(minutes / 60)
  const m = minutes % 60
  return `${h} h ${m} min (${minutes} minutes)`
}

const shown = (f: FieldDef, v: number | null | undefined) =>
  f.key === 'absolute_minutes'
    ? lengthText(v)
    : v == null || (f.zeroIsOff && v === 0) ? (f.none ?? 'None') : `${v} ${f.unit}`

const dayWord = (n: number) => `${n} ${n === 1 ? 'day' : 'days'}`

/** Why a minimum age at or above the maximum cannot be saved, or the standing rule. */
function minAgeNote(min: number | null | undefined, max: number | null | undefined): { text: string; blocked: boolean } {
  if (typeof min === 'number' && typeof max === 'number' && min >= max) {
    return {
      text: `The minimum age (${dayWord(min)}) must be less than the maximum age (${dayWord(max)}).`,
      blocked: true,
    }
  }
  return { text: 'It must be less than the maximum age.', blocked: false }
}

// Validation messages arrive as a list; the server's own wording is what is shown.
function failure(e: unknown, fallback: string) {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (Array.isArray(detail)) {
    const msgs = detail.map((d) => String((d as { msg?: unknown })?.msg ?? '').replace(/^Value error, /, '')).filter(Boolean)
    if (msgs.length) return msgs.join(' ')
  }
  return errorText(e, fallback)
}

// The unused-token pass reminds and revokes unused tokens; it is late after 3 hours.
const passText = (p: SessionPolicy) => {
  const at = utcDayClock(p.token_pass_at)
  if (!at) return p.token_pass_late ? 'The unused-token pass has not run since the API service started over 3 hours ago, so unused tokens are not being reminded or revoked.' : 'The unused-token pass has not run yet.'
  return p.token_pass_late ? `The unused-token pass last completed ${at} UTC, over 3 hours ago, so unused tokens are not being reminded or revoked.` : `The unused-token pass last completed ${at} UTC.`
}

const who = (p: SessionPolicy) => {
  const when = utcDayClock(p.updated_at)
  return p.version === 0 ? 'Never saved: these are the defaults.' : `Version ${p.version}, changed by ${p.updated_by_name ?? 'a removed account'}${when ? ` on ${when} UTC` : ''}.`
}

/** Settings › Sessions: the session policy (GET/PUT /api/session-policy). A save sends the version
 * it was read at in If-Match; a 412 shows what is saved now and who changed it, and saves nothing.
 * Whether a change loosens the policy is the server's answer (a dry run), never worked out here. */
export default function SessionsSection({ notify }: SectionProps) {
  const [saved, setSaved] = useState<SessionPolicy | null>(null)
  const [form, setForm] = useState<Form | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [stale, setStale] = useState<SessionPolicy | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirm, setConfirm] = useState<{ body: SessionPolicyBody; without_mfa: number | null; without_key: number | null; shortened: string | null; loosening: boolean } | null>(null)

  const load = useCallback(() => {
    setFailed(null)
    sessionPolicyApi.get()
      .then((res) => { setSaved(res.data); setForm(toForm(res.data)); setStale(null); setProblem(null) })
      .catch((e) => setFailed(failure(e, 'Could not load the session policy.')))
  }, [])
  useEffect(load, [load])

  if (failed) {
    return (
      <div className="py-16 text-center flex flex-col items-center gap-2.5">
        <span className="text-sm text-tx-3">{failed}</span>
        <button className="btn ghost" onClick={load}>Retry</button>
      </div>
    )
  }
  if (!saved || !form) return <div className="text-sm text-tx-3 py-16 text-center">Loading session policy…</div>

  const parsed: Partial<Record<NumKey, number | null>> = {}
  let valid = true
  for (const f of FIELDS) {
    if (f.key === 'absolute_minutes') continue
    const raw = form[f.key].trim()
    if (raw === '' && f.optional) parsed[f.key] = null
    else if (f.key === 'lockout_minutes' && !form.lockout_timed) parsed[f.key] = saved.lockout_minutes
    else if (/^\d+$/.test(raw)) parsed[f.key] = Number(raw)
    else valid = false
  }
  const minAge = minAgeNote(parsed.password_min_age_days, parsed.password_max_age_days)
  if (minAge.blocked) valid = false
  const lengthRange = saved.ranges.absolute_minutes
  const hoursOk = /^\d+$/.test(form.lengthHours.trim())
  const minsOk = /^\d+$/.test(form.lengthMinutes.trim())
  const lengthHours = hoursOk ? Number(form.lengthHours) : NaN
  const lengthMinutes = minsOk ? Number(form.lengthMinutes) : NaN
  const lengthTotal = hoursOk && minsOk && lengthMinutes < 60 ? lengthHours * 60 + lengthMinutes : NaN
  if (!Number.isInteger(lengthTotal) || lengthTotal < lengthRange.min || lengthTotal > lengthRange.max) valid = false
  const body = {
    ...parsed,
    absolute_minutes: Number.isInteger(lengthTotal) ? lengthTotal : lengthRange.min,
    absolute_hours: Number.isInteger(lengthTotal) && lengthTotal % 60 === 0 ? lengthTotal / 60 : null,
    password_character_rules: form.password_character_rules,
    lockout_timed: form.lockout_timed,
    require_mfa: form.require_mfa,
    require_phishing_resistant: form.require_phishing_resistant,
  } as SessionPolicyBody
  const was = toForm(saved)
  const dirty = (Object.keys(form) as (keyof Form)[]).some((k) => form[k] !== was[k])

  const save = async (next: SessionPolicyBody) => {
    setBusy(true)
    setProblem(null)
    try {
      const res = await sessionPolicyApi.put(next, saved.version)
      setSaved(res.data)
      setForm(toForm(res.data))
      setStale(null)
      notify('ok', `Session policy saved. It applies at each open sign-in’s next request. A longer sign-in length does not extend one already open.${res.data.notice ? ` ${res.data.notice}.` : ''}`)
    } catch (e) {
      refused(e)
    } finally {
      setBusy(false)
      setConfirm(null)
    }
  }

  // A 412 carries what is saved now; anything else is the server's own message.
  const refused = (e: unknown) => {
    const data = (e as { response?: { status?: number; data?: { current?: SessionPolicy } } })?.response
    if (data?.status === 412 && data.data?.current) setStale(data.data.current)
    else setProblem(failure(e, 'The session policy was not saved.'))
  }

  const submit = async () => {
    setBusy(true)
    setProblem(null)
    try {
      const { data } = await sessionPolicyApi.loosens(body, saved.version)
      // A raise of the key requirement is shown with its count before it is saved, as a loosening is.
      const loosening = 'loosening' in data && data.loosening
      const without_key = 'without_key' in data ? data.without_key ?? null : null
      // Lowering a token maximum shortens tokens already issued: its count is shown before the save, too.
      const shortened = ('shortened' in data && data.shortened?.text) || null
      if (loosening || without_key != null || shortened) setConfirm({ body, without_mfa: ('without_mfa' in data && data.without_mfa) || null, without_key, shortened, loosening })
      else await save(body)
    } catch (e) {
      refused(e)
    } finally {
      setBusy(false)
    }
  }

  const next = confirm?.body
  const changes = next ? FIELDS.filter((f) => next[f.key] !== saved[f.key]) : []
  const rulesChanged = !!next && next.password_character_rules !== saved.password_character_rules
  const mfaChanged = !!next && next.require_mfa !== saved.require_mfa
  const keysChanged = !!next && next.require_phishing_resistant !== saved.require_phishing_resistant
  const timedChanged = !!next && next.lockout_timed !== saved.lockout_timed
  const range = (f: FieldDef) => saved.ranges[f.key]
  const dormancyLonger = !!next && saved.dormancy_days != null && (next.dormancy_days == null || next.dormancy_days > saved.dormancy_days)
  const unusedLonger = !!next && saved.token_unused_days != null && (next.token_unused_days == null || next.token_unused_days > saved.token_unused_days)
  const set = (patch: Partial<Form>) => setForm({ ...form, ...patch })
  const lengthField = FIELDS.find((f) => f.key === 'absolute_minutes')!
  const hourMax = Math.floor(lengthRange.max / 60)

  const lengthRow = (
    <div className="lim-row lim-length" key="absolute_minutes">
      <label className="lim-row-title" htmlFor="sp-length-hours">
        {lengthField.title}
        <span>{lengthField.hint}</span>
      </label>
      <span className="lim-row-tag lim-length-tag">
        Saved: {lengthText(saved.absolute_minutes)} · allowed {lengthRange.min}–{lengthRange.max} minutes
      </span>
      <span className="lim-row-ctl lim-length-ctl">
        <NumberInput
          id="sp-length-hours"
          aria-label="Sign-in length hours"
          min={0}
          max={hourMax}
          step={1}
          value={form.lengthHours}
          disabled={busy}
          onChange={(e) => set({ lengthHours: e.target.value })}
        />
        <span className="text-xs text-tx-3">h</span>
        <NumberInput
          id="sp-length-minutes"
          aria-label="Sign-in length minutes"
          min={0}
          max={59}
          step={1}
          value={form.lengthMinutes}
          disabled={busy}
          onChange={(e) => set({ lengthMinutes: e.target.value })}
        />
        <span className="text-xs text-tx-3">min</span>
      </span>
    </div>
  )

  const numberRow = (f: FieldDef) => (
    <div className="lim-row" key={f.key}>
      <label className="lim-row-title" htmlFor={`sp-${f.key}`}>
        {f.title}
        <span>
          {f.hint}
          {f.key === 'password_min_age_days' && (
            <> <span style={minAge.blocked ? { color: 'var(--poor)' } : undefined}>{minAge.text}</span></>
          )}
        </span>
      </label>
      <span className="lim-row-tag">Saved: {shown(f, saved[f.key])} · <span className="lim-row-range">allowed {range(f).min}–{range(f).max}</span></span>
      <span className="lim-row-ctl flex items-center gap-2">
        <NumberInput
          id={`sp-${f.key}`}
          style={{ width: 96 }}
          min={range(f).min}
          max={range(f).max}
          step={1}
          placeholder={f.optional ? 'None' : undefined}
          value={form[f.key]}
          disabled={busy}
          onChange={(e) => set({ [f.key]: e.target.value })}
        />
        <span className="text-xs text-tx-3">{f.unit}</span>
      </span>
    </div>
  )
  const mfaRow = (
    <div className="lim-row" key="require_mfa">
      <label className="lim-row-title" id="sp-mfa-label">
        {MFA_TITLE}
        <span>{MFA_HINT}</span>
      </label>
      <span className="lim-row-tag">Saved: {mfaText(saved.require_mfa)}</span>
      <span className="lim-row-ctl flex items-center gap-2">
        <Select
          value={form.require_mfa}
          options={MFA.map(({ value, label }) => ({ value, label }))}
          disabled={busy}
          onSelect={(v) => set({ require_mfa: v as Mfa })}
        />
      </span>
    </div>
  )
  const keysRow = (
    <div className="lim-row" key="require_phishing_resistant">
      <label className="lim-row-title" id="sp-keys-label">
        {KEYS_TITLE}
        <span>{KEYS_HINT}</span>
      </label>
      <span className="lim-row-tag">Saved: {keysText(saved.require_phishing_resistant)}</span>
      <span className="lim-row-ctl flex items-center gap-2">
        <Select
          value={form.require_phishing_resistant}
          options={KEYS.map(({ value, label }) => ({ value, label }))}
          disabled={busy}
          onSelect={(v) => set({ require_phishing_resistant: v as Keys })}
        />
      </span>
    </div>
  )
  const timedRow = (
    <div className="lim-row" key="lockout_timed">
      <span className="lim-row-title" id="sp-timed-label">
        {TIMED_TITLE}
        <span>{TIMED_HINT}</span>
      </span>
      <span className="lim-row-tag">Saved: {timedText(saved.lockout_timed)}</span>
      <span className="lim-row-ctl flex items-center gap-2">
        <Toggle checked={form.lockout_timed} label={TIMED_TITLE} disabled={busy} onChange={(v) => set({ lockout_timed: v })} />
      </span>
    </div>
  )
  const rulesRow = (
    <div className="lim-row" key="password_character_rules">
      <label className="lim-row-title" id="sp-rules-label">
        {RULES_TITLE}
        <span>{RULES_HINT}</span>
      </label>
      <span className="lim-row-tag">Saved: {rulesText(saved.password_character_rules)}</span>
      <span className="lim-row-ctl flex items-center gap-2">
        <Select
          value={form.password_character_rules}
          options={RULES.map(({ value, label }) => ({ value, label }))}
          disabled={busy}
          onSelect={(v) => set({ password_character_rules: v as Rules })}
        />
      </span>
    </div>
  )
  return (
    <>
    <SettingsCard
      title="Sign-in limits, MFA, lockout and password rules"
      desc="How long a sign-in lasts, whose sign-in needs MFA, when failed sign-ins lock an account, when an unused one is deactivated, and what a new password must be. A saved change applies at every open sign-in's next request. Raising the sign-in length does not lengthen one already open."
    >
      {stale && (
        <div className="settings-banner err mb-3" role="alert" style={{ alignItems: 'flex-start' }}>
          <Icon name="alert" size={14} />
          <div className="flex flex-col gap-1.5">
            <span>
              The policy changed after you opened it, so nothing was saved. {who(stale)}
            </span>
            <span>
              Now: {[
                ...FIELDS.map((f) => `${f.title.toLowerCase()} ${shown(f, stale[f.key])}`),
                `require MFA ${mfaText(stale.require_mfa)}`,
                `${KEYS_TITLE.toLowerCase()} ${keysText(stale.require_phishing_resistant)}`,
                `${TIMED_TITLE.toLowerCase()} ${timedText(stale.lockout_timed)}`,
                `${RULES_TITLE.toLowerCase()} ${rulesText(stale.password_character_rules)}`,
              ].join(' · ')}.
            </span>
            <span>
              <button className="btn ghost" onClick={() => { setSaved(stale); setForm(toForm(stale)); setStale(null) }}>
                Load the current values
              </button>
            </span>
          </div>
        </div>
      )}
      {saved.unreadable && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>The stored policy could not be read, so these are the defaults. No API token can be minted or rotated until it is saved again; saving overwrites it.</span>
        </div>
      )}
      {problem && (
        <div className="settings-banner err mb-3" role="alert">
          <Icon name="alert" size={14} />
          <span>{problem}</span>
        </div>
      )}
      {ORDER.map((key) => {
        if (key === 'require_mfa') return mfaRow
        if (key === 'require_phishing_resistant') return keysRow
        if (key === 'lockout_timed') return timedRow
        if (key === 'password_character_rules') return rulesRow
        if (key === 'api_tokens') return (
          <div key={key} className="mt-5 mb-1">
            <h4 className="text-[11px] font-semibold tracking-[0.06em] uppercase text-tx-3">API tokens</h4>
            <p className={`text-xs mt-1 ${saved.token_pass_late ? 'text-high' : 'text-tx-3'}`}>{passText(saved)}</p>
          </div>
        )
        // The length applies only to timed locks.
        if (key === 'lockout_minutes' && !form.lockout_timed) return null
        if (key === 'absolute_minutes') return lengthRow
        return numberRow(FIELDS.find((f) => f.key === key)!)
      })}
      <div className="flex flex-wrap items-center gap-2.5 mt-3.5">
        <button className="btn primary" disabled={busy || !(dirty || saved.unreadable) || !valid} onClick={submit}>
          {busy ? 'Saving…' : 'Save'}
        </button>
        <button className="btn ghost" disabled={busy || !dirty} onClick={() => { setForm(toForm(saved)); setProblem(null) }}>
          Discard changes
        </button>
        <span className="text-xs text-tx-3">{who(saved)}</span>
      </div>
      <ConfirmDialog
        open={!!confirm}
        danger={false}
        title={confirm?.loosening ? 'Loosen the policy?' : confirm?.without_key != null ? 'Require security keys?' : 'Shorten existing tokens?'}
        confirmLabel="Save change"
        busy={busy}
        onConfirm={() => confirm && save(confirm.body)}
        onClose={() => setConfirm(null)}
        body={
          <>
            <p>{confirm?.loosening
              ? 'This change loosens the policy: a sign-in can last longer, an account hold more sign-ins, a password be shorter, weaker, simpler, reused sooner, older or changed sooner, someone sign in without MFA or without a security key, a guesser have more tries or a shorter lock, an unused account stay open longer, a new token last longer, or an unused token stay valid longer:'
              : confirm?.without_key != null
                ? 'This change requires security keys of more people:'
                : 'This change lowers how long an API token may last:'}</p>
            <ul className="my-2 pl-5 list-disc">
              {changes.map((f) => (
                <li key={f.key}>{f.title}: {shown(f, saved[f.key])} → {shown(f, next?.[f.key])}</li>
              ))}
              {mfaChanged && <li>{MFA_TITLE}: {mfaText(saved.require_mfa)} → {mfaText(next?.require_mfa)}</li>}
              {keysChanged && <li>{KEYS_TITLE}: {keysText(saved.require_phishing_resistant)} → {keysText(next?.require_phishing_resistant)}</li>}
              {timedChanged && <li>{TIMED_TITLE}: {timedText(saved.lockout_timed)} → {timedText(next!.lockout_timed)}</li>}
              {rulesChanged && (
                <li>{RULES_TITLE}: {rulesText(saved.password_character_rules)} → {rulesText(next?.password_character_rules)}</li>
              )}
            </ul>
            {confirm?.without_mfa != null && (
              <p>{confirm.without_mfa} {confirm.without_mfa === 1 ? 'person has' : 'people have'} no MFA set up and will be able to sign in without it.</p>
            )}
            {next?.require_mfa === 'off' && saved.require_mfa !== 'off' && (
              <>
                <p>Nobody will be asked for a second factor at sign-in, except a break-glass account, including people who have set one up. Their password alone will sign them in, so whoever can reset a person’s password, including an administrator who issues a copied reset link, can sign in as them.</p>
                <p>People without MFA will confirm privileged changes and create tokens with their password.</p>
              </>
            )}
            {confirm?.without_key != null && <p>{noKeyText(confirm.without_key)}.</p>}
            {saved.unreadable && <p>The stored policy could not be read, so this save replaces whatever it held with the values above and the defaults for every other setting.</p>}
            {confirm?.shortened && <p>{confirm.shortened} will end sooner, no later than the new maximum counted from now, and their holders are told. No token is ever lengthened.</p>}
            {dormancyLonger && <p>Longer periods, or off, leave unused accounts open longer.</p>}
            {unusedLonger && <p>A longer unused-token period, or off, leaves forgotten API tokens working longer.</p>}
            <p>It is recorded in the audit trail with your name and the old and new values.</p>
          </>
        }
      />
    </SettingsCard>
    <BreachedListCard notify={notify} />
    </>
  )
}
