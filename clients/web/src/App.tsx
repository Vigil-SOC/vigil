import { Suspense } from 'react'
import { Routes, Route, Outlet } from 'react-router-dom'
import { AuthProvider } from './contexts/AuthContext'
import ProtectedRoute from './routing/ProtectedRoute'
import SetupGate from './routing/SetupGate'
import LandingRedirect from './routing/LandingRedirect'
import { lazyScreen } from './routing/lazyScreen'
import ErrorBoundary from './shell/ErrorBoundary'
// eager, so it can be the Suspense fallback for the lazy chunks below
import Loader from './routing/Loader'

// lazy, so a refresh on any route only pulls that screen's module graph
const SocConsole = lazyScreen(() => import('./shell/SocConsole'))
const SocLogin = lazyScreen(() => import('./screens/login/LoginScreen'))
const ResetPassword = lazyScreen(() => import('./screens/login/ResetPasswordScreen'))
const ConfirmEmail = lazyScreen(() => import('./screens/login/ConfirmEmailScreen'))
const AcceptInvite = lazyScreen(() => import('./screens/login/AcceptInviteScreen'))
const SetupScreen = lazyScreen(() => import('./screens/setup/SetupScreen'))
const ConsentScreen = lazyScreen(() => import('./screens/oauth/ConsentScreen'))

function App() {
  return (
    <AuthProvider>
      {/* No layout wrapper: every routed surface — console, login, setup and
          the Loader — mounts its own `.soc-console` root, which is
          `position: fixed; inset: 0`. A sized wrapper here holds nothing but
          out-of-flow children, so its height is dead space the document has
          to scroll past. */}
      {/* anything that throws outside the console shell lands here, not on a blank page */}
      <ErrorBoundary fullPage>
        <Suspense fallback={<Loader />}>
          <Routes>
            {/* Public — the login screen is the single sign-in surface. */}
            <Route path="/login" element={<SocLogin />} />
            {/* Public — the emailed password-reset link lands here. */}
            <Route path="/reset-password" element={<ResetPassword />} />
            {/* Public — the emailed address-confirmation link lands here. */}
            <Route path="/confirm-email" element={<ConfirmEmail />} />
            {/* Public — the invite link lands here; the person sets up their own account. */}
            <Route path="/accept-invite" element={<AcceptInvite />} />

            {/* An MCP client's request to connect (#4789): /authorize sends the browser here.
                Signed out, ProtectedRoute signs the person in and returns. Outside SetupGate:
                a first visit must not be diverted to setup on its way to answering. */}
            <Route
              path="/oauth/authorize"
              element={<ProtectedRoute><ConsentScreen /></ProtectedRoute>}
            />

            {/* OUTSIDE SetupGate so it stays reachable while unconfigured (no redirect loop). */}
            <Route
              path="/setup"
              element={<ProtectedRoute><SetupScreen /></ProtectedRoute>}
            />

            {/* Primary app — the SOC console, behind auth. First visit (no
                vigil.setupDismissed) is sent to /setup once. Each screen owns a
                URL (/<screen>); cases deep-link via ?case=<caseId>. */}
            <Route
              element={
                <ProtectedRoute>
                  <SetupGate>
                    <Outlet />
                  </SetupGate>
                </ProtectedRoute>
              }
            >
              <Route index element={<LandingRedirect />} />
              <Route path=":screen" element={<SocConsole />} />
              {/* deeper junk paths (/a/b/…) fall through to the in-shell 404 */}
              <Route path="*" element={<SocConsole />} />
            </Route>
          </Routes>
        </Suspense>
      </ErrorBoundary>
    </AuthProvider>
  )
}

export default App
