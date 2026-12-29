import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type JSX } from 'react'
import { createPortal } from 'react-dom'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import '../../../../docs/design/console/tokens/tokens.css'
import '../styles.css'
import './shell.css'
import { useAuth } from '../contexts/AuthContext'
import { approvalsApi, authApi, autonomyApi, configApi, consoleApi, integrationHealthApi, mcpApi } from '../services/api'
import { Icon } from '../shared/icons'
import { InfoTip } from '../shared/InfoTip'
import { anyActs } from '../shared/autonomy'
import { PageHead } from '../shared/PageHead'
import { OverlayHost, useMenuKeys, useOverlayFocus } from '../shared/ui'
import { pollWhileVisible } from '../shared/pollWhileVisible'
import { useIntegrations } from '../shared/useIntegrations'
import type { ConsoleScreenKey } from '../data/data'
import { ExtensionProvider, useExtensions } from '../extensions/ExtensionProvider'
import ExtensionHost from '../extensions/ExtensionHost'
import { useColorScheme } from '../contexts/ColorSchemeContext'
import CaseDrawer from './CaseDrawer'
import { caseLabel } from '../shared/caseLabel'
import { drawerCaseOf, drawerDepth, withDepth, withDrawer } from './drawerCase'
import Chat from './Chat'
import { DOCK_MIN, DOCK_WIDTH, useDockWidth } from './useDockWidth'
import CommandBar from './CommandBar'
import DevModeWarning from './DevModeWarning'
import UserMenu from './UserMenu'
import ConfirmItHost from './ConfirmItDialog'
import RuleHealthBell from './RuleHealthBell'
import { HOME_PERM } from './landing'
import ConsoleTour, { type TourStopId } from './ConsoleTour'
import { SETUP_GUIDE_SEEN_KEY, markConsoleTourSeen, readConsoleTourSeen } from './consoleTourSeen'
import { SETUP_GUIDE } from '../shared/setupGuide'
import ErrorBoundary from './ErrorBoundary'
import { ToastProvider } from './toast'
import { ExampleBanner } from './ExampleBanner'
import SignInWatch from './SignInWatch'
import { useDesktopNotifications } from './useDesktopNotifications'
import { useNavPrefs, writeNavPrefs } from './navPrefs'
import { SCREEN_ACCESS, landingOf, screenAllowed, splitNav, useConsoleNav, type NavItem } from './consoleNav'
import type { ChatAgent, ChatSeed, ConsoleScreenGoOptions, ConsoleScreenProps, SeedDocument, SettingsSectionKey } from '../shared/types'
import type { Schema } from '../services/apiTypes'
import DashboardScreen from '../screens/dashboard/DashboardScreen'
import DetectionsScreen from '../screens/detections/DetectionsScreen'
import CasesScreen from '../screens/cases/CasesScreen'
import MetricsScreen from '../screens/metrics/MetricsScreen'
import WorkflowsScreen from '../screens/workflows/WorkflowsScreen'
import MedicScreen from '../screens/medic/MedicScreen'
import SupervisoryScreen from '../screens/supervisory/SupervisoryScreen'
import HealthScreen from '../screens/health/HealthScreen'
import HomeScreen from '../screens/home/HomeScreen'
import ReportScreen from '../screens/report/ReportScreen'
import SiteMapScreen from '../screens/sitemap/SiteMapScreen'
import ReviewScreen from '../screens/review/ReviewScreen'
import {
  HOME_SETUP_HREF,
  SETUP_HIDDEN_CHANGED,
  SETUP_NOT_NEEDED_CHANGED,
  openSetupSteps,
  readSetupHidden,
} from '../screens/home/setupHidden'
import SettingsScreen from '../screens/settings/SettingsScreen'
import { AUTONOMY_CHANGED, DEMO_MODE_CHANGED } from '../screens/settings/useSettings'
import { ROUTABILITY_CHANGED } from '../screens/settings/routabilityChanged'
import { ROUTE_OUT_CHANGED, useNoRouteOut } from '../shared/routeOut'
import { openCasesText, refreshOpenCases, resetOpenCases, useOpenCases } from '../shared/openCases'
import NotFoundScreen from '../screens/notfound/NotFoundScreen'
import OverviewScreen from '../screens/overview/OverviewScreen'
import TriageScreen from '../screens/triage/TriageScreen'
import { VigilLogo } from '../shared/VigilLogo'
import {
  authBypassed,
  foldStatus,
  type HealthRead,
  type IntegrationHealthFold,
  type McpRead,
  type RoutabilityRead,
  type StatusFold,
} from './statusLine'

// what a collapsed vertical tile shows under its icon, where the full label would not fit
const TILE_LABELS: Record<string, string> = { triage: 'Triage', metrics: 'Metrics', workflows: 'Agents', supervisory: 'Calibrate' }
// what a bar button shows (top bar, or the expanded side bar) where the full label would be cut off;
// the tooltip, page title and More keep the full one
const BAR_LABELS: Record<string, string> = { supervisory: 'Calibrate' }

const AUTONOMY_ACT = 'Act · reversible changes on its own'
const AUTONOMY_ASSIST = 'Assist · asks before changes'
const AUTONOMY_IRREVERSIBLE = 'Actions that cannot be undone also run on their own.'

const SCREENS: Record<ConsoleScreenKey, (props: ConsoleScreenProps) => JSX.Element> = {
  overview: OverviewScreen,
  triage: TriageScreen,
  dashboard: DashboardScreen,
  detections: DetectionsScreen,
  home: HomeScreen,
  cases: CasesScreen,
  metrics: MetricsScreen,
  workflows: WorkflowsScreen,
  health: HealthScreen,
  medic: MedicScreen,
  supervisory: SupervisoryScreen,
  report: ReportScreen,
  sitemap: SiteMapScreen,
  review: ReviewScreen,
  settings: SettingsScreen,
}

// The first question the setup guide answers when it opens by itself, so it speaks first.
const GUIDE_OPENER = 'What is set up so far, and what should I do next?'

/** What a widened dock leaves of the page beside it. */
const PAGE_MIN = 320
/** The vertical bar's widths; keep in step with .vg-nav.vertical in shell.css. */
const NAV_W = 200
const NAV_W_COLLAPSED = 64
/** Below this the vertical bar renders collapsed; at or under TOP_MAX the top bar is used. */
const NAV_COLLAPSE_BELOW = 1280
const NAV_TOP_MAX = 600

const setupTip = (left: number) =>
  `Finish setting up Vigil: ${left === 1 ? '1 step is' : `${left} steps are`} left. Opens the setup steps on Home.`

const NO_ROUTE_TIP = 'No route out: an admin stated this site has no route to the internet'

export default function SocConsole() {
  return (
    <ExtensionProvider>
      <SocConsoleInner />
    </ExtensionProvider>
  )
}

function SocConsoleInner() {
  const navigate = useNavigate()
  const { hasPermission, can, user } = useAuth()
  const { screen } = useParams<{ screen?: string }>()
  const location = useLocation()
  const { mountPoints, loading: extLoading } = useExtensions()
  const { titles, screenPerms, visibleNav } = useConsoleNav()
  // the served integration definitions, loaded once: chips and labels read them on every screen
  useIntegrations()

  // built-ins win, so an extension can't shadow a core screen
  const screens = useMemo(() => {
    const screens: Record<string, (p: ConsoleScreenProps) => JSX.Element> = { ...SCREENS }
    for (const { ext, mount } of mountPoints) {
      if (screens[mount.key]) continue
      screens[mount.key] = (p: ConsoleScreenProps) => (
        <ExtensionHost {...p} ext={ext} mount={mount} />
      )
    }
    return screens
  }, [mountPoints])

  // while manifests load, a deep-linked extension tab shows loading rather than
  // flashing 404
  const valid = screen !== undefined && screen in screens
  const landing = landingOf(hasPermission, can, user)
  const landingLabel = landing === 'settings' ? 'your account' : titles[landing][0]
  const current: string = valid ? (screen as string) : landing
  const resolvingExtension = !valid && screen !== undefined && extLoading
  const currentPerm = valid ? screenPerms[current] : undefined
  const allowed = !valid || screenAllowed(current, currentPerm, hasPermission, can)
  // every chat entry point follows this: the dock, the command bar's ask, each page's ask buttons, the tour stop
  const canChat = can('post /api/claude/chat/stream')

  const { scheme } = useColorScheme()
  const [chatWanted, setChatOpen] = useState(false)
  const chatOpen = chatWanted && canChat
  // access taken away mid-session must not bring the dock back when it is given again
  useEffect(() => { if (!canChat) setChatOpen(false) }, [canChat])
  const dock = useDockWidth()
  const [dockFull, setDockFull] = useState(false)
  const [moreOpen, setMoreOpen] = useState(false)
  const [moreInitialFocus, setMoreInitialFocus] = useState<'first' | 'last'>('first')
  const [assist, setAssist] = useState<boolean | null>(null)
  // the fleet's act_irreversible, shown in the chip's title while Act is shown
  const [irreversible, setIrreversible] = useState(false)
  const [status, setStatus] = useState<StatusFold | null>(null)
  const [health, setHealth] = useState<HealthRead | null>(null)
  const bypassed = authBypassed(health)
  // Home's setup steps; null when unread or failed, so no chip and no menu count
  const [setupSteps, setSetupSteps] = useState<Schema<'SetupStep'>[] | null>(null)
  const [setupHidden, setSetupHidden] = useState<string[]>(() => readSetupHidden())
  const moreRef = useRef<HTMLDivElement>(null)
  const moreBtnRef = useRef<HTMLButtonElement>(null)
  const moreMenuRef = useRef<HTMLDivElement>(null)
  const navRef = useRef<HTMLElement>(null)
  const [folded, setFolded] = useState(0)
  const [viewportWidth, setViewportWidth] = useState(() =>
    typeof window === 'undefined' ? 1440 : window.innerWidth,
  )
  const userId = user?.user_id
  const navPrefs = useNavPrefs(userId)
  const [chatSeed, setChatSeed] = useState<ChatSeed | null>(null)
  const [caseSeed, setCaseSeed] = useState<ChatSeed | null>(null)
  const drawerCase = drawerCaseOf(location.search)
  // read when called, not at render: /replay and /hunt open a case after an await
  const latestLocation = useRef(location)
  latestLocation.current = location
  const setDrawerCase = useCallback(
    (id: string | null) => {
      const { pathname, search, hash, state } = latestLocation.current
      const shown = drawerCaseOf(search)
      if (id === shown) return
      // a count left on an entry whose drawer a later write dropped is stale
      const depth = shown ? drawerDepth(state) : 0
      if (id) {
        // each case opened is its own entry, so Back and Forward step through them
        navigate({ pathname, search: withDrawer(search, id), hash }, { state: withDepth(state, depth + 1) })
      } else if (depth > 0) {
        // back to the address the drawer opened over, leaving no entry behind
        navigate(-depth)
      } else {
        navigate({ pathname, search: withDrawer(search, null), hash }, { replace: true, state: withDepth(state, 0) })
      }
    },
    [navigate],
  )
  const [fill, setFill] = useState<{ text: string; seq: number } | null>(null)
  const fillCommand = useCallback((text: string) => setFill((prev) => ({ text, seq: (prev?.seq ?? 0) + 1 })), [])
  // One bar. Its DOM holder moves between the header and Home; the component does not remount.
  const [commandHolder] = useState(() => {
    const el = document.createElement('div')
    el.className = 'vg-command-holder'
    return el
  })
  const [commandHost, setCommandHost] = useState<HTMLElement | null>(null)
  const [headerSlot, setHeaderSlot] = useState<HTMLDivElement | null>(null)
  const onCommandHost = useCallback((node: HTMLElement | null) => setCommandHost(node), [])
  const onHeaderSlot = useCallback((node: HTMLDivElement | null) => setHeaderSlot(node), [])
  const [viewFull, setViewFull] = useState(false)
  // Dialogs and side drawers portal here, outside .main (a size container). Created up front and attached
  // by the root's ref, so an overlay open on the first render already has its host before its effects run.
  const [overlayHost] = useState(() => {
    const el = document.createElement('div')
    el.className = 'vg-overlay-host'
    return el
  })
  const attachOverlayHost = useCallback((root: HTMLDivElement | null) => {
    if (root && overlayHost.parentNode !== root) root.appendChild(overlayHost)
  }, [overlayHost])
  const [wallMode, setWallMode] = useState(false)
  // the attention stop is Home's Needs your attention, shown when its read is allowed
  const canTourHome = hasPermission(HOME_PERM) && can('get /api/approvals/needs-you')
  const tourStops = useMemo<readonly TourStopId[]>(
    () => [...(canTourHome ? ['nav', 'attention'] : ['nav']), ...(canChat ? ['ask'] : [])] as TourStopId[],
    [canTourHome, canChat],
  )
  // Seen on this account (any browser) or in this browser for this account:
  // logout or session revocation clears site storage, so the account flag is
  // what keeps the tour from replaying on the next sign-in.
  const accountTourSeen = user?.console_tour_seen === true
  const [tourOn, setTourOn] = useState(
    () => !accountTourSeen && !readConsoleTourSeen(userId),
  )
  const [tourIndex, setTourIndex] = useState(0)
  // Reset the tour during render when the displayed account changes in-place so
  // account A's open tour and navigation effect cannot run against account B.
  const [tourUserId, setTourUserId] = useState(userId)
  if (tourUserId !== userId) {
    setTourUserId(userId)
    setTourOn(!accountTourSeen && !readConsoleTourSeen(userId))
    setTourIndex(0)
  }
  const [demoOn, setDemoOn] = useState(false)
  // re-read on each screen change and after Settings changes it; a refused read shows nothing
  const noRoute = useNoRouteOut(current)
  // the stored choice yields to a narrow window and to the open dock, without being rewritten
  const vertical = navPrefs.layout === 'vertical' && viewportWidth > NAV_TOP_MAX && !wallMode
  const navCollapseForced = chatOpen || viewportWidth < NAV_COLLAPSE_BELOW
  const navCollapsed = vertical && (navPrefs.collapsed || navCollapseForced)

  useDesktopNotifications()
  const [needsYou, setNeedsYou] = useState(0)
  const openCases = useOpenCases()

  // the dock's conversation is the setup guide's: closing it marks the guide seen
  const guideShown = useRef(false)
  const openChat = useCallback((prompt?: string, options?: { document?: SeedDocument; agent?: ChatAgent; conversationId?: string }) => {
    setChatOpen(true)
    const { document, agent, conversationId } = options ?? {}
    if (prompt || document || agent || conversationId) {
      // kept once shown, so an ask in the dock afterwards still lets closing mark it seen
      if (agent?.id === SETUP_GUIDE.id) guideShown.current = true
      setChatSeed({ text: prompt ?? '', document, agent, conversationId })
    }
  }, [])
  const closeChat = useCallback(() => {
    setChatOpen(false)
    setDockFull(false)
    if (guideShown.current) {
      guideShown.current = false
      markConsoleTourSeen(userId, SETUP_GUIDE_SEEN_KEY)
      void authApi.markSetupGuideSeen(userId).catch(() => {})
    }
  }, [userId])
  // the open case: the drawer wins over the full page's ?case= param
  const pageCase = current === 'cases' && allowed ? new URLSearchParams(location.search).get('case') : null
  const openCaseId = drawerCase ?? pageCase
  // with a case open the text goes to its own composer, not the dock
  const askVigil = useCallback((text?: string, document?: SeedDocument) => {
    if (openCaseId && text) setCaseSeed({ text, document })
    else openChat(text, { document })
  }, [openCaseId, openChat])
  const clearCaseSeed = useCallback(() => setCaseSeed(null), [])
  // a run the command bar started: the dock opens on its case
  const followRun = useCallback((caseId: string, text: string) => {
    setChatOpen(true)
    setChatSeed({ text, caseId })
  }, [])

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  const go = useCallback(
    (next: string, options?: ConsoleScreenGoOptions) => {
      const search = options?.search || ''
      // Compare the query too, not just the screen, so a move that only changes
      // the query is not swallowed.
      if (valid && next === current && search === location.search) return
      navigate({ pathname: `/${next}`, search }, { replace: options?.replace })
    },
    [valid, current, navigate, location.search],
  )
  const goSettings = useCallback(
    (section: SettingsSectionKey) => {
      navigate({ pathname: '/settings', search: `?section=${section}` })
    },
    [navigate],
  )

  // The nav and the header's Ask Vigil button are unmounted in wall mode.
  // Mount the target before that stop, and close the dock so it does not sit
  // under the Ask stop's card.
  const prepareStop = useCallback((index: number) => {
    const stop = tourStops[Math.min(index, Math.max(tourStops.length - 1, 0))]
    if (stop === 'attention') go('home')
    if (stop === 'nav' || stop === 'ask') setWallMode(false)
    if (stop === 'ask') closeChat()
  }, [tourStops, go, closeChat])

  const showStop = useCallback((index: number) => {
    if (index < 0 || index >= tourStops.length) return
    prepareStop(index)
    setTourIndex(index)
  }, [prepareStop, tourStops])

  const startTour = useCallback(() => {
    closeChat()
    setViewFull(false)
    setWallMode(false)
    setTourIndex(0)
    setTourOn(true)
  }, [closeChat])

  const dismissTour = useCallback(() => {
    markConsoleTourSeen(userId)
    setTourOn(false)
    // Send the tour owner's user id so a stale tab cannot record a dismissal
    // against another account signed in on a second tab.
    void authApi.markConsoleTourSeen(userId).catch(() => {})
  }, [userId])

  useEffect(() => {
    if (!tourOn) return
    prepareStop(tourIndex)
  }, [tourOn, tourIndex, prepareStop, wallMode, chatOpen, viewFull])

  // The setup guide opens by itself once: for a platform.write holder whose wizard
  // is finished and who has not closed it, after the tour when the tour is due.
  const guideDue =
    canChat && hasPermission('platform.write') && user?.setup_guide_seen !== true && !readConsoleTourSeen(userId, SETUP_GUIDE_SEEN_KEY)
  const guideTried = useRef<string | undefined>(undefined)
  useEffect(() => {
    if (!guideDue || tourOn || !userId || guideTried.current === userId) return
    guideTried.current = userId
    configApi
      .getSetupState()
      .then(({ data }) => {
        if (data.finished && guideTried.current === userId) openChat(GUIDE_OPENER, { agent: SETUP_GUIDE })
      })
      .catch(() => {})
  }, [guideDue, tourOn, userId, openChat])

  // a change of screen clears full-bleed and wall mode during render, before the new screen mounts,
  // so the screen's own effect re-asserting them always lands after the reset (#2559)
  const [shownScreen, setShownScreen] = useState(current)
  if (shownScreen !== current) {
    setShownScreen(current)
    setViewFull(false)
    setWallMode(false)
  }

  useEffect(() => {
    let live = true
    const pollNeedsYou = () => {
      if (document.visibilityState === 'hidden') return
      approvalsApi
        .needsYou()
        .then((res) => {
          if (live) setNeedsYou(res.data.count)
        })
        .catch(() => {
          /* keep the previous count */
        })
      // the Cases badge counts the open cases in the list Cases opens on for this person
      refreshOpenCases()
    }
    pollNeedsYou()
    const stop = pollWhileVisible(pollNeedsYou, 20_000)
    return () => {
      live = false
      stop()
      resetOpenCases()
    }
  }, [])

  // Demo mode switches at runtime: re-read on each screen change and when Settings turns it off
  useEffect(() => {
    let live = true
    const reread = () =>
      configApi
        .getDemoMode()
        .then((res) => {
          if (live) setDemoOn(Boolean(res.data?.enabled))
        })
        .catch(() => {})
    reread()
    window.addEventListener(DEMO_MODE_CHANGED, reread)
    return () => {
      live = false
      window.removeEventListener(DEMO_MODE_CHANGED, reread)
    }
  }, [current])

  // re-read on each screen change so finishing a step shows without a reload, and when an
  // admin marks a step Not needed on Home
  useEffect(() => {
    let live = true
    const read = () =>
      configApi
        .getSetupSteps()
        .then((res) => {
          if (live) setSetupSteps(res.data.steps)
        })
        .catch(() => {
          if (live) setSetupSteps(null)
        })
    setSetupHidden(readSetupHidden())
    void read()
    window.addEventListener(SETUP_NOT_NEEDED_CHANGED, read)
    // no route out leaves the notify step out
    window.addEventListener(ROUTE_OUT_CHANGED, read)
    return () => {
      live = false
      window.removeEventListener(SETUP_NOT_NEEDED_CHANGED, read)
      window.removeEventListener(ROUTE_OUT_CHANGED, read)
    }
  }, [current])

  // Not now and Not needed on Home change the count without leaving the screen. Not needed is the
  // server's, so the steps are read again too.
  useEffect(() => {
    let live = true
    const reread = () => {
      setSetupHidden(readSetupHidden())
      configApi
        .getSetupSteps()
        .then((res) => {
          if (live) setSetupSteps(res.data.steps)
        })
        .catch(() => {})
    }
    window.addEventListener(SETUP_HIDDEN_CHANGED, reread)
    return () => {
      live = false
      window.removeEventListener(SETUP_HIDDEN_CHANGED, reread)
    }
  }, [])

  // counts what Home shows, so none for people who can't open Home
  const setupLeft = setupSteps && canTourHome ? openSetupSteps(setupSteps, setupHidden).length : null

  useEffect(() => {
    let live = true
    const read = () =>
      autonomyApi
        .get()
        .then(({ data }) => {
          // Act when the fleet or any workflow may act, and nothing is stopped or env-locked
          if (!live) return
          const acts = anyActs(data)
          setAssist(!acts)
          setIrreversible(acts && data.act_irreversible)
        })
        .catch(() => {})
    read()
    // Settings saves, stops and resumes the ceiling; re-read so the badge follows without a reload
    window.addEventListener(AUTONOMY_CHANGED, read)
    return () => {
      live = false
      window.removeEventListener(AUTONOMY_CHANGED, read)
    }
  }, [])

  useEffect(() => {
    let live = true
    let inFlight = false
    let queued = false
    const settled = <T,>(p: Promise<T>): Promise<T | null> => p.then((v) => v).catch(() => null)
    // the last fold stays up while a round runs; a failed read folds as null
    const pollStatus = () => {
      if (inFlight) {
        queued = true
        return
      }
      inFlight = true
      Promise.all([
        settled(consoleApi.getHealth().then((res) => res.data as HealthRead)),
        integrationHealthApi.get().then((res): IntegrationHealthFold => {
          const sources = res.data?.sources
          return Array.isArray(sources) ? { sources } : { failed: true }
        }).catch((err: { response?: { status?: number } }): IntegrationHealthFold | null => {
          const status = err.response?.status
          // forbidden is left out of the fold; a 503 or a dropped connection is a failed read
          if (status === 401 || status === 403) return null
          return { failed: true }
        }),
        settled(mcpApi.getStatuses().then((res) => res.data as McpRead)),
        settled(consoleApi.getRoutability().then((res) => res.data as RoutabilityRead)),
        settled(consoleApi.getProcesses().then((res) => res.data)),
        settled(configApi.getOrchestrator().then((res) => res.data as { enabled?: boolean })),
      ]).then(([health, integrationHealth, mcp, routability, processes, autoOps]) => {
        inFlight = false
        if (!live) return
        setStatus(foldStatus({ health, integrationHealth, mcp, routability, processes, autoOps }))
        if (health) setHealth(health)
        if (queued) {
          queued = false
          pollStatus()
        }
      })
    }
    pollStatus()
    const stop = pollWhileVisible(pollStatus, 30_000)
    // a key write should clear "No routable provider." without waiting out the interval
    window.addEventListener(ROUTABILITY_CHANGED, pollStatus)
    return () => {
      live = false
      stop()
      window.removeEventListener(ROUTABILITY_CHANGED, pollStatus)
    }
  }, [])

  const closeMore = useCallback(() => setMoreOpen(false), [])
  useOverlayFocus({
    open: moreOpen,
    onClose: closeMore,
    returnFocusRef: moreBtnRef,
    restoreFocus: 'escape',
    containsTarget: (t) => Boolean(moreRef.current?.contains(t)),
    label: 'more-menu',
  })
  const onMoreKeyDown = useMenuKeys(moreOpen, moreMenuRef, moreBtnRef, closeMore, moreInitialFocus)

  const [title, sub] = valid ? titles[current] : ['Page not found', 'This page doesn’t exist']
  const Screen = screens[current]

  const { iconsOnly } = navPrefs
  const { bar, rest } = splitNav(visibleNav, navPrefs.shown)
  // When the top bar runs out of width, screens fold into More from its right
  // end, so what stays is always its first few screens in order, whichever is
  // open. Home never folds; the vertical bar scrolls instead.
  const foldable = bar.map((item) => item[2]).filter((key) => key !== 'home').reverse()
  // On the top bar the status chip yields first, to its dot, never a cut-off sentence
  const statusStep = (status || noRoute) && !vertical ? 1 : 0
  const statusDot = statusStep === 1 && folded > 0
  const foldedKeys = new Set(vertical ? [] : foldable.slice(0, Math.max(0, folded - statusStep)))
  const barShown = bar.filter((item) => !foldedKeys.has(item[2]))
  const more = [...bar.filter((item) => foldedKeys.has(item[2])), ...rest]
  const moreCurrent = more.some((item) => valid && item[2] === current)

  // Fold one more screen into More each pass until the bar fits its width.
  // Opening a screen never refolds: a folded screen stays in More, which
  // shows as active, rather than swapping places with one on the bar. No deps:
  // any render can change what the bar holds (a status or setup chip appears).
  // The open menu is left out: it would count toward the width.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const nav = navRef.current
    if (!vertical && !moreOpen && nav && nav.scrollWidth > nav.clientWidth && folded < foldable.length + statusStep) setFolded(folded + 1)
  })
  // The open menu shifts as far as it needs to stay inside the window: left on
  // the top bar, down beside the vertical one, where it rises from More.
  useLayoutEffect(() => {
    const more = moreRef.current
    const menu = more?.querySelector<HTMLElement>('.vg-more-menu')
    const nav = navRef.current
    if (!menu || !more || !nav) return
    menu.style.left = ''
    menu.style.bottom = ''
    if (vertical) {
      // The header paints above the sidebar. In short windows it can scroll away.
      const place = () => {
        const top = Math.max(0, nav.getBoundingClientRect().top) + 8
        const anchor = more.getBoundingClientRect().bottom
        const bottom = Math.min(window.innerHeight - 8, Math.max(anchor, top + menu.offsetHeight))
        menu.style.bottom = `${anchor - bottom}px`
      }
      place()
      const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(place)
      observer?.observe(nav)
      observer?.observe(menu)
      const list = nav.querySelector('.vg-nav-list')
      if (list) observer?.observe(list)
      const shell = nav.parentElement
      shell?.addEventListener('scroll', place)
      window.addEventListener('resize', place)
      return () => {
        observer?.disconnect()
        shell?.removeEventListener('scroll', place)
        window.removeEventListener('resize', place)
      }
    }
    const box = menu.getBoundingClientRect()
    const over = box.right - (window.innerWidth - 12)
    if (over > 0) menu.style.left = `${-over}px`
  }, [moreOpen, vertical, folded])
  const barKey = `${bar.map((item) => item[2]).join()}|${iconsOnly}|${status?.sentence ?? ''}|${noRoute}`
  // A width change can make room again: start over and refold. The window
  // can also change width while the wall hides the bar, so refold on return,
  // and a change to what the bar holds or the status says refolds too.
  useEffect(() => {
    const nav = navRef.current
    setFolded(0)
    if (!nav || vertical) return
    let width = nav.clientWidth
    const onResize = () => {
      if (nav.clientWidth !== width) {
        width = nav.clientWidth
        setFolded(0)
      } else if (!nav.querySelector('.vg-more-menu') && nav.scrollWidth > nav.clientWidth) {
        // the chips grew with no render (a web font swapping in): fold one more;
        // past the last step it changes nothing
        setFolded((f) => f + 1)
      }
    }
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', onResize)
      return () => window.removeEventListener('resize', onResize)
    }
    const observer = new ResizeObserver(onResize)
    observer.observe(nav)
    const end = nav.querySelector('.vg-nav-end')
    if (end) observer.observe(end)
    return () => observer.disconnect()
  }, [wallMode, vertical, barKey])

  // inMenu: a More row, which carries its page's description and never goes icons-only
  const navButton = (item: NavItem, inMenu = false) => {
    const [icon, label, key] = item
    // Cases: the badge stops at 99+ and stays blank for zero or unread; the words say which, and what it covers
    const count = key === 'home' ? needsYou : key === 'cases' ? openCases.count ?? 0 : 0
    const casesText = key === 'cases' ? openCasesText(openCases) : ''
    const active = valid && key === current
    const bare = iconsOnly && !inMenu
    const desc = inMenu ? [titles[key]?.[1], casesText].filter(Boolean).join(' · ') : ''
    return (
      // a router link, so the screen can open in a new tab and the base path is kept
      <Link
        key={key}
        to={`/${key}`}
        role={inMenu ? 'menuitem' : undefined}
        className={`vg-nav-btn${active ? ' active' : ''}${desc ? ' has-desc' : ''}`}
        aria-current={active ? 'page' : undefined}
        title={inMenu ? undefined : casesText ? `${label}: ${casesText}` : label}
        aria-label={casesText ? `${label} (${casesText})` : count ? `${label} (${count} waiting)` : label}
        onClick={() => setMoreOpen(false)}
      >
        {/* icons-only: Home's count becomes a dot on the icon, Cases' is dropped */}
        <span className="vg-nav-ico">
          <Icon name={icon} size={vertical ? 16 : 14} />
          {bare && key === 'home' && count > 0 && <span className="vg-nav-dot" aria-hidden="true" />}
        </span>
        {!bare && (desc ? (
          <span className="vg-nav-text">
            <span className="vg-nav-label">{label}</span>
            <span className="vg-nav-desc">{desc}</span>
          </span>
        ) : (
          <span className="vg-nav-label">{inMenu ? label : navCollapsed ? TILE_LABELS[key] ?? label : BAR_LABELS[key] ?? label}</span>
        ))}
        {!bare && count > 0 && (
          <span className={`vg-nav-count${key === 'home' ? '' : ' quiet'}`}>{count > 99 ? '99+' : count}</span>
        )}
      </Link>
    )
  }

  const wrapperClass = [
    'soc-console',
    scheme === 'light' ? 'vg-light' : 'vg-dark',
    chatOpen ? 'chat-active' : '',
    dock.dragging ? 'chat-resizing' : '',
    vertical ? 'vg-vertical' : '',
  ].filter(Boolean).join(' ')

  // these draw their own heading; Home's headline is its heading
  const ownsHeading = ['home', 'overview', 'triage', 'cases', 'workflows', 'settings'].includes(current)
  const showHeading = valid && allowed && !ownsHeading && !wallMode && !viewFull
  // full screen covers the page rather than squeezing it to nothing
  const mainClass = ['main', chatOpen && !dockFull ? 'chat-open' : ''].filter(Boolean).join(' ')
  const navWidth = vertical ? (navCollapsed ? NAV_W_COLLAPSED : NAV_W) : 0
  const dockMax = Math.max(DOCK_MIN, viewportWidth - navWidth - PAGE_MIN)
  const dockResizable = viewportWidth > 600 && !dockFull
  const effectiveChatWidth = dockResizable
    ? Math.min(dockMax, Math.max(DOCK_MIN, dock.width ?? DOCK_WIDTH))
    : viewportWidth
  const consoleStyle = { '--chat-w': `${effectiveChatWidth}px` } as CSSProperties
  const commandBoards = [...barShown, ...more].map((item) => {
    const key = item[2]
    return { key, label: item[1], icon: item[0], desc: titles[key]?.[1] ?? '' }
  })
  const commandOnHome = valid && allowed && current === 'home' && !wallMode && commandHost !== null
  const commandParent = commandOnHome ? commandHost : headerSlot
  useLayoutEffect(() => {
    if (commandParent && commandHolder.parentElement !== commandParent) commandParent.appendChild(commandHolder)
  }, [commandParent, commandHolder])
  const commandBar = (
    <CommandBar
      placement={commandOnHome ? 'hero' : 'header'}
      boards={commandBoards}
      onOpenChat={askVigil}
      openCaseId={openCaseId}
      onOpenCase={setDrawerCase}
      onRunStarted={followRun}
      // the new address has no ?drawer=, so a jump closes the drawer
      onGo={go}
      fill={fill}
    />
  )

  return (
    <div
      ref={attachOverlayHost}
      className={wrapperClass}
      data-theme={scheme}
      style={consoleStyle}
    >
      <OverlayHost.Provider value={overlayHost}>
      <ToastProvider>
      <div className="shell vg-shell">
        {!wallMode && <header className="vg-header">
          <div className="vg-brand">
            <VigilLogo className="vg-logo" />
            {bypassed && <DevModeWarning />}
          </div>
          <div ref={onHeaderSlot} className="vg-header-center" />
          {createPortal(commandBar, commandHolder)}
          <div className="vg-header-end">
            {assist !== null && (
              <div className="vg-autonomy">
                <button
                  type="button"
                  className="vg-autonomy-link"
                  aria-label={`Autonomy · ${assist ? AUTONOMY_ASSIST : AUTONOMY_ACT}`}
                  title={!assist && irreversible ? AUTONOMY_IRREVERSIBLE : undefined}
                  onClick={() => goSettings('autoinvestigate')}
                >
                  <span className="vg-autonomy-label">Autonomy</span>
                  {/* a phone keeps only the mode; the full sentence stays in aria-label */}
                  <span>
                    {assist ? 'Assist' : 'Act'}
                    <span className="vg-autonomy-detail">{(assist ? AUTONOMY_ASSIST : AUTONOMY_ACT).replace(/^\S+/, '')}</span>
                  </span>
                </button>
                <InfoTip
                  label="How autonomy is derived"
                  source="The autonomy ceiling: whether tools that change something may act on their own."
                  calculation="Act when changes, reversible or not, may run on their own for the whole fleet or for any one investigation workflow; Assist when every one asks first, while autonomy is stopped, or while the environment locks Act off."
                  limit="Set in Settings › Limits & autonomy."
                />
              </div>
            )}
            <RuleHealthBell go={go} />
            <UserMenu
              onShowTour={startTour}
              setupLeft={setupLeft}
              authBypassed={bypassed}
              version={health?.version ?? ''}
            />
          </div>
        </header>}
        {!wallMode && <nav
          ref={navRef}
          className={['vg-nav', vertical ? 'vertical' : '', navCollapsed ? 'collapsed' : '', iconsOnly ? 'icons-only' : '']
            .filter(Boolean)
            .join(' ')}
          aria-label="Primary"
        >
          {/* scrolls in the vertical bar; a plain run of buttons on the top bar */}
          <div className="vg-nav-list">
            {barShown.map((item) => navButton(item))}
          </div>
          {/* always drawn: it holds the way to customize the bar */}
          {barShown.length > 0 && <span className="vg-nav-sep" aria-hidden="true" />}
          <div
            className="vg-more"
            ref={moreRef}
            onBlur={(e) => {
              const next = e.relatedTarget as Node | null
              if (moreOpen && next && !moreRef.current?.contains(next)) setMoreOpen(false)
            }}
          >
            <button
              ref={moreBtnRef}
              type="button"
              className={`vg-nav-btn${moreOpen || moreCurrent ? ' active' : ''}`}
              aria-haspopup="menu"
              aria-expanded={moreOpen}
              aria-label="More"
              title="More"
              onClick={() => { setMoreInitialFocus('first'); setMoreOpen((open) => !open) }}
              onKeyDown={(e) => {
                if (!moreOpen && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
                  e.preventDefault()
                  setMoreInitialFocus(e.key === 'ArrowUp' ? 'last' : 'first')
                  setMoreOpen(true)
                }
              }}
            >
              <span className="vg-nav-ico">
                <Icon name="more" size={vertical ? 16 : 14} />
              </span>
              {!iconsOnly && <span className="vg-nav-label">More</span>}
            </button>
            {moreOpen && (
              <div ref={moreMenuRef} className="vg-more-menu" role="menu" aria-label="More screens" onKeyDown={onMoreKeyDown}>
                {more.map((item) => navButton(item, true))}
                {more.length === 0 && <p className="vg-more-note">Every page is on the bar.</p>}
                <Link
                  to="/settings?section=appearance"
                  role="menuitem"
                  className="vg-nav-btn vg-more-customize"
                  onClick={() => setMoreOpen(false)}
                >
                  <span className="vg-nav-ico">
                    <Icon name="edit" size={vertical ? 16 : 14} />
                  </span>
                  <span className="vg-nav-label">Customize navigation bar</span>
                </Link>
              </div>
            )}
          </div>
          <div className="vg-nav-end">
            {status && (
              <div
                className={`vg-status-chip${status.level === 'poor' ? ' is-poor' : ''}${statusDot ? ' is-dot' : ''}`}
                role="status"
                aria-label={`System status: ${status.sentence}`}
                data-level={status.level}
                title={status.sentence}
              >
                <span className="vg-status-dot" aria-hidden="true" />
                <span className="vg-status-text">{status.sentence}</span>
              </div>
            )}
            {/* a stated fact beside the status, not a fault inside it */}
            {noRoute && (
              <div
                className={`vg-status-chip vg-route-chip${statusDot ? ' is-dot' : ''}`}
                aria-label={NO_ROUTE_TIP}
                title={NO_ROUTE_TIP}
              >
                <Icon name="globe" size={13} />
                <span className="vg-status-text">No route out</span>
              </div>
            )}
            {setupLeft !== null && setupLeft > 0 && (
              <Link
                to={HOME_SETUP_HREF}
                className="vg-setup-chip"
                title={setupTip(setupLeft)}
                aria-label={setupTip(setupLeft)}
              >
                <Icon name="check" size={13} />
                <span className="vg-setup-text">Finish setup</span>
                <span className="vg-setup-count">{setupLeft}<span className="vg-setup-left">{'\u00a0'}left</span></span>
              </Link>
            )}
            {/* hidden while the dock or a narrow window holds the bar collapsed: it could not expand */}
            {vertical && !navCollapseForced && (
              <button
                type="button"
                className="vg-nav-toggle"
                aria-label={navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
                title={navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
                onClick={() => writeNavPrefs(userId, { collapsed: !navCollapsed })}
              >
                <Icon name={navCollapsed ? 'chevR' : 'chevL'} size={16} />
                {!navCollapsed && <span>Collapse</span>}
              </button>
            )}
          </div>
        </nav>}

        {/* main */}
        <div className={mainClass}>
          {demoOn && (
            <div className="demo-banner" role="status">
              The data on screen is demo data. Vigil does not learn from it.
            </div>
          )}
          {/* the server answers 409 while demo mode is on, so the two never show together */}
          {!demoOn && <ExampleBanner screen={current} />}
          <main className="view" style={{ overflowY: viewFull ? 'hidden' : 'auto' }}>
            <div className="screen" style={viewFull ? { height: '100%' } : undefined}>
              {showHeading && (
                <div className="vg-page-head">
                  <PageHead title={title} description={sub} level="h1" />
                </div>
              )}
              <ErrorBoundary resetKey={valid ? current : 'notfound'}>
                {!valid ? (
                  resolvingExtension ? (
                    <div className="extension-host-status">
                      <Icon name="refresh" size={22} />
                      <p>Loading…</p>
                    </div>
                  ) : (
                    <NotFoundScreen path={screen} homeLabel={landingLabel} onHome={() => go(landing)} />
                  )
                ) : !allowed ? (
                  <div className="access-denied">
                    <Icon name="lock" size={26} />
                    <h2>Access denied</h2>
                    {!currentPerm || hasPermission(currentPerm) ? (
                      <p>Your role hides identities, and this page doesn’t hide them yet.</p>
                    ) : (
                      <p>You don’t have permission to view this page. It needs access to {SCREEN_ACCESS[current as ConsoleScreenKey] ?? 'something your account does not have'}. An administrator can grant it.</p>
                    )}
                    <button className="btn primary" onClick={() => go(landing)}>Back to {landingLabel}</button>
                  </div>
                ) : (
                  <Screen openChat={canChat ? openChat : undefined} go={go} goSettings={goSettings} openCase={setDrawerCase} setViewFull={setViewFull} viewFull={viewFull} setWallMode={setWallMode} caseSeed={drawerCase ? null : caseSeed} onCaseSeedConsumed={clearCaseSeed} startTour={startTour} fillCommand={wallMode ? undefined : fillCommand} onCommandHost={onCommandHost} chatOpen={chatOpen} />
                )}
              </ErrorBoundary>
            </div>
          </main>
        </div>

        {/* Vigil chat dock */}
        {canChat && <Chat
          open={chatOpen}
          onClose={closeChat}
          seed={chatSeed}
          pageKey={current}
          pageTitle={title}
          onSeedConsumed={() => setChatSeed(null)}
          // at 600px and under the dock already fills the screen: nothing to widen or expand
          size={viewportWidth > 600 ? {
            width: effectiveChatWidth,
            min: DOCK_MIN,
            max: dockMax,
            resizable: dockResizable,
            full: dockFull,
            onFull: setDockFull,
            preview: dock.preview,
            commit: dock.commit,
          } : undefined}
        />}
        {drawerCase && (
          <CaseDrawer
            caseId={drawerCase}
            parentLabel={pageCase ? caseLabel(pageCase) : title}
            onClose={() => setDrawerCase(null)}
            pageKey={current}
            seed={caseSeed}
            onSeedConsumed={clearCaseSeed}
          />
        )}
      </div>

      {tourOn && (
        <ConsoleTour
          stops={tourStops}
          index={tourIndex}
          onIndex={showStop}
          onDismiss={dismissTour}
        />
      )}
      <SignInWatch />
      <ConfirmItHost />
      </ToastProvider>
      </OverlayHost.Provider>
    </div>
  )
}
