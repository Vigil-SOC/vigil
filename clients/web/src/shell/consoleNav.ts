import { useMemo } from 'react'
import { useAuth, type RouteKey } from '../contexts/AuthContext'
import { NAV, TITLES, type ConsoleScreenKey, type NavGate } from '../data/data'
import { useExtensions } from '../extensions/ExtensionProvider'
import type { IconName } from '../shared/icons'
import { useSiteHasZones } from './siteZones'
import { ENTITIES_CLEAR, HOME_CASES_PERM, HOME_PERM, landingScreen } from './landing'

/** The only permission check in the app; ProtectedRoute handles auth alone.
 *  Screens absent here are ungated, and DEV_MODE grants everything. */
export const SCREEN_PERMS: Partial<Record<ConsoleScreenKey, string>> = {
  cases: 'cases.read',
  detections: 'detections.read',
  home: HOME_PERM,
  medic: 'medic.read',
  report: 'platform.read',
  sitemap: 'platform.read',
  review: 'cases.read',
  supervisory: 'ai_autonomy.read',
}

/** For a hidden-identity person, a second permission that also opens the screen: Home's
 *  Assigned to you card reads cases (#6998). Anyone holding entities.clear keeps the one gate. */
const SCREEN_EITHER: Partial<Record<ConsoleScreenKey, string>> = { home: HOME_CASES_PERM }

/** What each gated screen needs, in words for the Access denied page: a kind of access, never a permission key or a role. */
export const SCREEN_ACCESS: Partial<Record<ConsoleScreenKey, string>> = {
  cases: 'read cases',
  detections: 'read detection rules',
  home: 'approve the AI’s decisions',
  medic: 'read Medic',
  report: 'read platform settings',
  sitemap: 'read platform settings',
  review: 'read cases',
  supervisory: 'read AI autonomy settings',
}

/** Each screen's first read, asked of can() for a hidden-identity person: a
 *  screen whose read the server refuses them is not offered (#6993). Settings is
 *  absent: it holds their own account. An extension screen reads its session token. */
export const SCREEN_ROUTES: Partial<Record<ConsoleScreenKey, RouteKey>> = {
  cases: 'get /api/cases',
  dashboard: 'get /api/findings',
  detections: 'get /api/detection-rules/rules',
  health: 'get /api/processes',
  // a hidden-identity person's Home is its Assigned to you card; Needs you and Triage are covered too, each offered by its own can()
  home: 'get /api/cases',
  medic: 'get /api/medic/status',
  metrics: 'get /api/analytics',
  overview: 'get /api/overview',
  report: 'get /api/day1-report',
  review: 'get /api/recheck-review',
  sitemap: 'get /api/config/site/map',
  supervisory: 'get /api/supervisory',
  triage: 'get /api/triage',
  workflows: 'get /api/workflows',
}
const EXTENSION_ROUTE: RouteKey = 'get /api/integrations/{integration_id}/session-token'

/** Whether this person may open the screen: its permission, and for a
 *  hidden-identity person its first read. Anyone else sees what they saw before. */
export function screenAllowed(
  key: string,
  perm: string | undefined,
  hasPermission: (perm: string) => boolean,
  can: (route: RouteKey) => boolean,
): boolean {
  const either = SCREEN_EITHER[key as ConsoleScreenKey]
  const hidden = !hasPermission(ENTITIES_CLEAR)
  if (perm && !hasPermission(perm) && !(hidden && either && hasPermission(either))) return false
  const route = key in SCREEN_ROUTES ? SCREEN_ROUTES[key as ConsoleScreenKey] : key === 'settings' ? undefined : EXTENSION_ROUTE
  return !route || !hidden || can(route)
}

/** Where `/` sends this person, each candidate as screenAllowed lets them open it. */
export const landingOf = (
  hasPermission: (perm: string) => boolean,
  can: (route: RouteKey) => boolean,
  user: { landing_screen?: string | null; site_has_levels?: boolean } | null,
) =>
  landingScreen(
    hasPermission,
    (screen) => screenAllowed(screen, SCREEN_PERMS[screen], hasPermission, can),
    user?.landing_screen,
    user?.site_has_levels,
  )

/** Whether a console href's screen (`/triage?…`) opens for this person, so a link to it is offered only then. */
export function useOpensScreen(): (href: string) => boolean {
  const { hasPermission, can } = useAuth()
  return (href) => {
    const key = href.split(/[/?#]/)[1] ?? ''
    return screenAllowed(key, SCREEN_PERMS[key as ConsoleScreenKey], hasPermission, can)
  }
}

/** key is a plain string, so extension screens can join the nav row */
export type NavItem = [IconName, string, string, NavGate?]

/** Every screen with its title and permission, extension mounts included, and
 *  the nav items this operator may open. The bar and Settings › System › Appearance
 *  both read this, so neither filters on its own. Must sit under ExtensionProvider. */
export function useConsoleNav() {
  const { hasPermission, can } = useAuth()
  const { mountPoints, enabledIntegrations } = useExtensions()

  // built-ins win, so an extension can't shadow a core screen
  const { navItems, titles, screenPerms } = useMemo(() => {
    const titles: Record<string, [string, string]> = { ...TITLES }
    const screenPerms: Record<string, string | undefined> = { ...SCREEN_PERMS }
    const navItems: NavItem[] = [...(NAV as NavItem[])]
    const extNav: NavItem[] = []
    for (const { mount } of mountPoints) {
      if (mount.key in titles) continue
      titles[mount.key] = [mount.title, mount.subtitle ?? '']
      if (mount.permission) screenPerms[mount.key] = mount.permission
      extNav.push([
        (mount.icon || 'brain') as IconName,
        mount.navLabel,
        mount.key,
        mount.gate?.integration ? { integration: mount.gate.integration } : undefined,
      ])
    }
    // extension tabs slot above Settings
    const settingsIdx = navItems.findIndex(([, , key]) => key === 'settings')
    navItems.splice(settingsIdx === -1 ? navItems.length : settingsIdx, 0, ...extNav)
    return { navItems, titles, screenPerms }
  }, [mountPoints])

  const hasZones = useSiteHasZones(screenAllowed('sitemap', SCREEN_PERMS.sitemap, hasPermission, can))
  const visibleNav = navItems.filter(([, , key, gate]) => {
    if (!screenAllowed(key, screenPerms[key], hasPermission, can)) return false
    if (gate?.zones && !hasZones) return false
    return !gate?.integration || enabledIntegrations.includes(gate.integration)
  })
  return { navItems, titles, screenPerms, visibleNav }
}

/** Splits the visible items into the bar, in `shown` order with Home first,
 *  and the rest in nav order. Stored keys that are gone or not permitted drop out. */
export function splitNav(visibleNav: NavItem[], shown: string[]): { bar: NavItem[]; rest: NavItem[] } {
  const byKey = new Map(visibleNav.map((item) => [item[2], item]))
  const keys = ['home', ...shown.filter((key) => key !== 'home')]
  const bar = [...new Set(keys)].map((key) => byKey.get(key)).filter((item): item is NavItem => Boolean(item))
  const onBar = new Set(bar.map((item) => item[2]))
  return { bar, rest: visibleNav.filter((item) => !onBar.has(item[2])) }
}
