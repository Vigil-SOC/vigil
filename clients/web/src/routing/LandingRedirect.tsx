import { Navigate } from 'react-router-dom'
import { useAuth } from '../contexts/AuthContext'
import { landingOf } from '../shell/consoleNav'
import { ACCOUNT_HREF } from '../shell/landing'

// `/` has no screen of its own; send each person to where their role starts
const LandingRedirect = () => {
  const { hasPermission, can } = useAuth()
  const landing = landingOf(hasPermission, can)
  return <Navigate to={landing === 'settings' ? ACCOUNT_HREF : `/${landing}`} replace />
}

export default LandingRedirect
