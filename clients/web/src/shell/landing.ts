/** Home's gate; people without it land on Overview instead. */
export const HOME_PERM = 'ai_decisions.approve'

/** Also opens Home, for its Assigned to you card (#6998). */
export const HOME_CASES_PERM = 'cases.read'

/** Real entity values. A role without it is a hidden-identity role (#6993). */
export const ENTITIES_CLEAR = 'entities.clear'

/** A hidden-identity person's page: their own account, the one place open to them. */
export const ACCOUNT_HREF = '/settings?section=account'

/** Where `/` sends a person. A hidden-identity person goes to the first of Home,
 *  Overview and their account that `allowed` (screenAllowed) lets them open (#6998). */
export const landingScreen = (
  hasPermission: (perm: string) => boolean,
  allowed: (screen: 'home' | 'overview') => boolean,
): 'home' | 'overview' | 'settings' => {
  if (hasPermission(ENTITIES_CLEAR)) return hasPermission(HOME_PERM) ? 'home' : 'overview'
  return allowed('home') ? 'home' : allowed('overview') ? 'overview' : 'settings'
}
