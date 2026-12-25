import { useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { TITLES } from '../../data/data'
import { authApi } from '../../services/api'
import { SettingsCard } from '../../shared/ui'
import { SCREEN_PERMS, landingOf, screenAllowed } from '../../shell/consoleNav'
import { ENTITIES_CLEAR, LANDING_CHOICES, type LandingChoice } from '../../shell/landing'
import TokensCard from './TokensCard'
import type { SectionProps } from './types'

/** The screen `/` sends this person to (#7209): Default, or one they may open. */
function LandingCard({ notify }: SectionProps) {
  const { user, hasPermission, can, refreshUser } = useAuth()
  const [saving, setSaving] = useState(false)
  const stored = user?.landing_screen ?? null
  const choices = LANDING_CHOICES.filter((key) => screenAllowed(key, SCREEN_PERMS[key], hasPermission, can))
  const rule = landingOf(hasPermission, can, user && { ...user, landing_screen: null })
  const ruleLabel = rule === 'settings' ? 'your account' : TITLES[rule][0]
  // a stored screen this person can no longer open is not offered, so Default shows as chosen
  const current = stored && choices.includes(stored) ? stored : null

  const save = async (screen: LandingChoice | null) => {
    if (screen === stored || saving) return
    setSaving(true)
    try {
      await authApi.setLandingScreen({ screen, user_id: user?.user_id })
      // the next `/` reads the stored user, so read it back before saying it is saved
      await refreshUser()
      notify('ok', `You’ll land on ${screen ? TITLES[screen][0] : ruleLabel} when you open Vigil.`)
    } catch {
      notify('err', 'Your landing screen was not saved. Try again.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <SettingsCard
      title="Landing screen"
      desc={`Where Vigil opens for you. Default is ${ruleLabel} for you now: the Site map at a site whose zones declare Purdue levels, otherwise Home or Overview by role.`}
    >
      <div className="lim-seg" role="group" aria-label="Landing screen" style={{ flexWrap: 'wrap' }}>
        {[null, ...choices].map((key) => (
          <button key={key ?? 'default'} type="button" aria-pressed={current === key} disabled={saving} onClick={() => save(key)}>
            {key ? TITLES[key][0] : 'Default'}
          </button>
        ))}
      </div>
    </SettingsCard>
  )
}

/** A person's own account. For a hidden-identity person it is the one page open to them (#6993). */
export default function AccountSection({ notify }: SectionProps) {
  const hidden = !useAuth().hasPermission(ENTITIES_CLEAR)
  return (
    <>
      {hidden && (
        <p className="text-sm text-tx-2 mb-4 max-w-[72ch]">
          Your role hides identities: it doesn’t hold entities.clear, so Vigil refuses each page that would show real
          users, hosts or addresses until that page hides them. Your own account stays open. Your password, two-step
          sign-in and sign-ins are in the account menu at the top right, and your API tokens are below.
        </p>
      )}
      <LandingCard notify={notify} />
      {hidden && <TokensCard notify={notify} canManage={false} />}
    </>
  )
}
