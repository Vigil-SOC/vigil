/** Home's gate; people without it land on Overview instead. */
export const HOME_PERM = 'ai_decisions.approve'

/** Also opens Home, for its Assigned to you card (#6998). */
export const HOME_CASES_PERM = 'cases.read'

/** Real entity values. A role without it is a hidden-identity role (#6993). */
export const ENTITIES_CLEAR = 'entities.clear'

/** A hidden-identity person's page: their own account, the one place open to them. */
export const ACCOUNT_HREF = '/settings?section=account'

/** The screens a person may choose to land on (#7209). */
export const LANDING_CHOICES = ['sitemap', 'home', 'overview'] as const
export type LandingChoice = (typeof LANDING_CHOICES)[number]

/** Where `/` sends a person: their stored choice when `allowed` (screenAllowed) lets them
 *  open it; else the Site map at a site that declares Purdue levels; else Home or Overview
 *  by role. A hidden-identity person goes to the first of Home, Overview and their
 *  account they may open (#6998). */
export const landingScreen = (
  hasPermission: (perm: string) => boolean,
  allowed: (screen: LandingChoice) => boolean,
  choice?: string | null,
  siteHasLevels?: boolean,
): LandingChoice | 'settings' => {
  const stored = LANDING_CHOICES.find((key) => key === choice)
  if (stored && allowed(stored)) return stored
  if (siteHasLevels && allowed('sitemap')) return 'sitemap'
  if (hasPermission(ENTITIES_CLEAR)) return hasPermission(HOME_PERM) ? 'home' : 'overview'
  return allowed('home') ? 'home' : allowed('overview') ? 'overview' : 'settings'
}
