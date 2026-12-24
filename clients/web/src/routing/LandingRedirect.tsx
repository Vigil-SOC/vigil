import { Navigate } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { ACCOUNT_HREF, landingScreen } from '../shell/landing'

// `/` has no screen of its own; send each person to where their role starts
const LandingRedirect = () => {
  const { hasPermission } = useAuth()
  const landing = landingScreen(hasPermission)
  return <Navigate to={landing === 'settings' ? ACCOUNT_HREF : `/${landing}`} replace />
}

export default LandingRedirect
