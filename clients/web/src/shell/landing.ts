/** Home's gate; people without it land on Overview instead. */
export const HOME_PERM = 'ai_decisions.approve'

/** Real entity values. A role without it is a hidden-identity role (#6993). */
export const ENTITIES_CLEAR = 'entities.clear'

/** A hidden-identity person's page: their own account, the one place open to them. */
export const ACCOUNT_HREF = '/settings?section=account'

export const landingScreen = (hasPermission: (perm: string) => boolean): 'home' | 'overview' | 'settings' =>
  !hasPermission(ENTITIES_CLEAR) ? 'settings' : hasPermission(HOME_PERM) ? 'home' : 'overview'
