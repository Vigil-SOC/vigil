import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { ColorSchemeProvider } from './contexts/ColorSchemeContext'
import { basePath } from './config/basePath'
import { reloadOnce } from './routing/lazyScreen'
// before the router mounts: its popstate listener has to be the window's first
import './routing/popstateHold'

// Vite's preload of a lazy chunk's deps failed (a redeploy removed them): reload once
// for the new build; past the guard, let the error reach the root ErrorBoundary.
window.addEventListener('vite:preloadError', (event) => {
  if (reloadOnce()) event.preventDefault()
})

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter basename={basePath}>
      <ColorSchemeProvider>
        <App />
      </ColorSchemeProvider>
    </BrowserRouter>
  </React.StrictMode>,
)
