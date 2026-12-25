import { createContext, useContext, useState, useEffect, useCallback, useRef, ReactNode } from 'react';
import api from '../services/api';
import { clearChatCache, retainChatCache } from '../shell/chatCache';
import { overviewCache } from '../screens/overview/overviewCache';
import { onMfaSetupRequired, onSignInEnded } from '../services/signInEnd';
import { RELOAD_GUARD_KEY } from '../routing/lazyScreen';
import type { paths } from '../services/generated/schema';
import { ENTITIES_CLEAR } from '../shell/landing';
import { HIDDEN_IDENTITY_ROUTES, ROUTE_PERMISSIONS } from '../services/generated/permissions.generated';

type Method = 'get' | 'put' | 'post' | 'delete' | 'options' | 'head' | 'patch' | 'trace';
/** `<method> <path>` for every operation in the spec, e.g. `post /api/parallel-run/{run_id}/tickets`. */
export type RouteKey = {
  [P in keyof paths]: {
    [M in keyof paths[P] & Method]: NonNullable<paths[P][M]> extends never ? never : `${M} ${P & string}`;
  }[keyof paths[P] & Method];
}[keyof paths];

const DEV_MODE = import.meta.env.VITE_DEV_MODE === 'true';

if (DEV_MODE) {
  console.warn('⚠️  DEV_MODE is ENABLED - Authentication is BYPASSED!');
  console.warn('⚠️  This should NEVER be enabled in production!');
}

const DEV_USER: User = {
  user_id: 'dev-user-id',
  username: 'dev-user',
  email: 'dev@localhost',
  full_name: 'Dev User (Full Admin)',
  role_id: 'role-admin',
  is_active: true,
  is_verified: true,
  mfa_enabled: false,
  last_login: new Date().toISOString(),
  login_count: 999,
};

interface User {
  user_id: string;
  username: string;
  email: string;
  full_name: string;
  role_id: string;
  is_active: boolean;
  is_verified: boolean;
  mfa_enabled: boolean;
  /** The MFA requirement covers this person and they have none yet: setup comes before anything else. */
  mfa_setup_required?: boolean;
  /** Whether this install offers security keys, and why not when it doesn't. */
  security_keys?: { available: boolean; reason?: string | null };
  /** Signs in only through SSO: a method change asks to confirm at the provider, not for a password. */
  sso_only?: boolean;
  /** The provider's host, for "Confirm at …". */
  sso_provider?: string | null;
  last_login: string | null;
  login_count: number;
  permissions?: Record<string, boolean>;
  /** A service account: the API refuses it anything that loosens autonomy. */
  service_account?: boolean;
  /** True once this account has been shown the console tour, on any browser.
   *  Logout clears this browser's storage, so the local flag alone can't hold it. */
  console_tour_seen?: boolean;
  /** True once this account has closed the setup guide; the console opens it by itself only before that. */
  setup_guide_seen?: boolean;
  /** The screen this person chose to land on; absent or null follows the rule (#7209). */
  landing_screen?: 'sitemap' | 'home' | 'overview' | null;
  /** A zone in the applied site declares a Purdue level: `/` lands on the Site map. */
  site_has_levels?: boolean;
}

/** A key's answer to the sign-in challenge, sent beside the password on the second call. */
export interface KeyAnswer {
  assertion: Record<string, unknown>;
  challenge: string;
}

/** What the 401 `X-MFA-Required` answer offers: the methods, the key challenge, and the server's note. */
export interface MfaOffer {
  methods: string[];
  securityKey: { options: Record<string, unknown>; challenge: string } | null;
  detail: string;
  /** A break-glass account: the code goes with a reason, in the same request. */
  breakGlass: boolean;
}

export interface LoginResult {
  recoveryCodes?: string[];
  mfaRemoved?: boolean;
}

interface AuthContextType {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  /** /auth/me failed for a reason other than 401, so the session state is unknown. */
  backendUnreachable: boolean;
  /** Set when the server ended this sign-in under the person; the reason is the server's, if it gave one. */
  signedOut: { reason: string | null } | null;
  /** Re-runs the /auth/me load. */
  retryLoadUser: () => Promise<void>;
  /** Re-reads /auth/me in place, without the loading screen that unmounts the console. */
  refreshUser: () => Promise<void>;
  /** Resolves to fresh recovery codes when the sign-in replaced an old set (show them once), and whether a recovery code removed the person's methods (setup comes next). */
  login: (usernameOrEmail: string, password: string, mfaCode?: string, key?: KeyAnswer, reason?: string) => Promise<LoginResult>;
  /** The second step after the SSO provider (#4757): no answer yet throws MFA_REQUIRED with the offer, as login's first call does. */
  finishSso: (mfaCode?: string, key?: KeyAnswer) => Promise<LoginResult>;
  logout: () => Promise<void>;
  hasPermission: (permission: string) => boolean;
  /** Whether the person holds what the server's own gate on this route requires. */
  can: (route: RouteKey) => boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

interface AuthProviderProps {
  children: ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [backendUnreachable, setBackendUnreachable] = useState(false);
  const [signedOut, setSignedOut] = useState<{ reason: string | null } | null>(null);
  const userRef = useRef<User | null>(null);
  // The Overview copy belongs to one person. Emptied here, before any screen below
  // renders, whenever the signed-in person changes by a path that does not sign out
  // first (another tab signed in as someone else, then this one refreshed).
  const overviewOwner = useRef<string | null>(null);
  const signedInAs = user?.user_id ?? null;
  if (overviewOwner.current !== signedInAs) {
    overviewOwner.current = signedInAs;
    overviewCache.clear();
  }
  // a person's own log out is not the server ending their sign-in
  const loggingOut = useRef(false);
  userRef.current = user;

  // The server ended the sign-in (idle, length limit, ended elsewhere): drop what
  // this browser holds and show the signed-out state. A refresh that fails with no
  // reason and no one signed in is just a visitor without a session.
  useEffect(
    () =>
      onSignInEnded((reason) => {
        if (loggingOut.current || (!userRef.current && !reason)) return;
        clearChatCache();
        overviewCache.clear();
        localStorage.clear();
        // keep the chunk-reload guard: SignedOutScreen lazy-loads right after this
        const reloadGuard = sessionStorage.getItem(RELOAD_GUARD_KEY);
        sessionStorage.clear();
        if (reloadGuard) sessionStorage.setItem(RELOAD_GUARD_KEY, reloadGuard);
        setUser(null);
        setSignedOut({ reason });
      }),
    [],
  );

  // Auth cookies are HttpOnly, so JS can't read them: call /auth/me and let the
  // cookie identify the user. If the API answered with a 4xx the user is not
  // logged in (a 401 on /auth/me surfaces as the failed /auth/refresh retry's
  // 401, or 403 before the csrf cookie exists); no answer or a 5xx leaves the
  // session unknown (backendUnreachable).
  const loadUser = useCallback(async () => {
    if (DEV_MODE) {
      console.log('DEV_MODE: Using mock dev user');
      retainChatCache(DEV_USER.user_id);
      setUser(DEV_USER);
      setIsLoading(false);
      return;
    }

    setBackendUnreachable(false);
    try {
      const response = await api.get('/auth/me');
      if (response.data?.user_id) retainChatCache(response.data.user_id);
      setUser(response.data);
    } catch (error: any) {
      // /auth/me also seeds the csrf_token cookie, so the login POST works
      const status: number | undefined = error?.response?.status;
      if (status === undefined || status >= 500) {
        setBackendUnreachable(true);
      } else {
        // A definite signed-out answer. Leave the cache in place only when the
        // session state is unknown, so an outage does not wipe this browser's copy.
        clearChatCache();
        overviewCache.clear();
      }
    }
    setIsLoading(false);
  }, []);

  const retryLoadUser = useCallback(async () => {
    setIsLoading(true);
    await loadUser();
  }, [loadUser]);

  const refreshUser = useCallback(async () => {
    if (DEV_MODE) return;
    try {
      const response = await api.get('/auth/me');
      if (response.data?.user_id) retainChatCache(response.data.user_id);
      setUser(response.data);
    } catch {
      // keep the current user; a real sign-out is handled by the next request's 401
    }
  }, []);

  useEffect(() => {
    loadUser();
  }, [loadUser]);

  // A request refused for lack of MFA: the requirement changed under a signed-in
  // person, so re-read who they are and the console moves to setup.
  useEffect(() => onMfaSetupRequired(() => void refreshUser()), [refreshUser]);

  const login = async (
    usernameOrEmail: string,
    password: string,
    mfaCode?: string,
    key?: KeyAnswer,
    reason?: string,
  ): Promise<LoginResult> => {
    if (DEV_MODE) {
      console.log('DEV_MODE: Bypassing login, using mock user');
      retainChatCache(DEV_USER.user_id);
      setUser(DEV_USER);
      return {};
    }

    return signIn('/auth/login', {
      username_or_email: usernameOrEmail,
      password,
      mfa_code: mfaCode,
      webauthn: key?.assertion,
      webauthn_challenge: key?.challenge,
      reason,
    });
  };

  const finishSso = (mfaCode?: string, key?: KeyAnswer) =>
    signIn('/auth/sso/finish', { mfa_code: mfaCode, webauthn: key?.assertion, webauthn_challenge: key?.challenge });

  const signIn = async (url: string, body: Record<string, unknown>): Promise<LoginResult> => {
    // the backend sets the HttpOnly cookies; only the user comes back in the body
    try {
      const response = await api.post(url, body);

      if (response.data.user?.user_id) retainChatCache(response.data.user.user_id);
      setSignedOut(null);
      setUser(response.data.user);
      return {
        recoveryCodes: response.data.recovery_codes ?? undefined,
        mfaRemoved: !!response.data.mfa_removed,
      };
    } catch (error: any) {
      const isMfaRequired =
        error.response?.headers?.['x-mfa-required'] === 'true' ||
        error.response?.data?.detail === 'MFA code required';
      if (isMfaRequired) {
        const body = error.response?.data;
        const offer: MfaOffer = {
          methods: body?.methods ?? ['authenticator_app'],
          securityKey: body?.security_key ?? null,
          detail: body?.detail ?? '',
          breakGlass: !!body?.break_glass,
        };
        throw Object.assign(new Error('MFA_REQUIRED', { cause: error }), { offer });
      }
      // The password is listed or otherwise refused now: no session, a reset
      // token for the change instead. Carried on the error for the login screen.
      const detail = error.response?.data?.detail;
      if (error.response?.status === 403 && detail?.code === 'password_change_required') {
        throw Object.assign(new Error('PASSWORD_CHANGE_REQUIRED', { cause: error }), {
          resetToken: detail.reset_token as string,
          reason: detail.message as string,
        });
      }
      throw error;
    }
  };

  const logout = async () => {
    if (DEV_MODE) {
      console.log('DEV_MODE: Mock logout');
      clearChatCache();
      overviewCache.clear();
      setUser(null);
      return;
    }

    // the backend clears the cookies and blacklists the JTI
    loggingOut.current = true;
    try {
      await api.post('/auth/logout');
    } catch (error) {
      console.error('Logout error:', error);
    } finally {
      loggingOut.current = false;
      clearChatCache();
      overviewCache.clear();
      setUser(null);
    }
  };

  const hasPermission = (permission: string): boolean => {
    if (DEV_MODE && user) return true;
    
    if (!user || !user.permissions) return false;
    return user.permissions[permission] === true;
  };

  // Every gate the route declares must be met, each by any one of its permissions. A route
  // with no declared gate is not hidden: the server decides it (or checks it where this
  // table cannot see), so offering it is the safe answer.
  // A role without entities.clear hides identities: the server refuses it every
  // route not covered yet, so those are not offered either (#6993).
  const can = (route: RouteKey): boolean =>
    (hasPermission(ENTITIES_CLEAR) || HIDDEN_IDENTITY_ROUTES.has(route)) &&
    (ROUTE_PERMISSIONS[route] ?? []).every((gate) => gate.some(hasPermission));

  const value: AuthContextType = {
    user,
    isAuthenticated: !!user,
    isLoading,
    backendUnreachable,
    signedOut,
    retryLoadUser,
    refreshUser,
    login,
    finishSso,
    logout,
    hasPermission,
    can,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}

