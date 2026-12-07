import React, { Suspense } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import Loader, { PageNotice } from './Loader';
import { lazyScreen } from './lazyScreen';

const SignedOutScreen = lazyScreen(() => import('../screens/login/SignedOutScreen'))
const MfaSetupScreen = lazyScreen(() => import('../screens/login/MfaSetupScreen'))

function BackendUnreachable({ onRetry }: { onRetry: () => void }) {
  return (
    <PageNotice
      title="Can't reach Vigil"
      body="The console couldn't get an answer from the Vigil API. Check that the backend is running, then retry."
      action="Retry"
      onAction={onRetry}
    />
  );
}

// Auth only. Per-screen permissions live in SocConsole's SCREEN_PERMS.
export default function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading, backendUnreachable, signedOut, retryLoadUser, user } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return <Loader />;
  }

  // Session state is unknown, not signed out: stay on the requested URL.
  if (!isAuthenticated && backendUnreachable) {
    return <BackendUnreachable onRetry={retryLoadUser} />;
  }

  // The server ended the sign-in: say why, at the address the person was on.
  if (!isAuthenticated && signedOut) {
    return (
      <Suspense fallback={<Loader />}>
        <SignedOutScreen reason={signedOut.reason} from={location} />
      </Suspense>
    )
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  // The MFA requirement covers this person and they have none: setup, then the console.
  if (user?.mfa_setup_required) {
    return (
      <Suspense fallback={<Loader />}>
        <MfaSetupScreen />
      </Suspense>
    );
  }

  return <>{children}</>;
}
