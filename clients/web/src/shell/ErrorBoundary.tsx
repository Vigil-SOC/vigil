/* A render throw in any screen would otherwise blank the whole console.
   React error boundaries must be class components. */
import { Component, type ErrorInfo, type ReactNode } from 'react'
import { useColorScheme } from '../contexts/ColorSchemeContext'
import { VigilMark } from '../shared/VigilLogo'
import { Icon } from '../shared/icons'

interface Props {
  children: ReactNode
  /** changing this value (e.g. the active screen key) resets the boundary */
  resetKey?: unknown
  /** outside the console shell: a full-page fallback with a Reload button */
  fullPage?: boolean
}
interface State {
  error: Error | null
}

// Same look as ProtectedRoute's BackendUnreachable.
function FullPageError({ error }: { error: Error }) {
  const { scheme } = useColorScheme()
  return (
    <div
      className={`soc-console soc-loader ${scheme === 'light' ? 'vg-light' : 'vg-dark'}`}
      data-theme={scheme}
    >
      <div className="soc-loader-inner soc-unreachable" role="alert">
        <VigilMark className="soc-loader-mark" />
        <h1 className="soc-unreachable-title">Something went wrong loading Vigil</h1>
        <p className="soc-unreachable-body">{error.message || 'Unknown error'}</p>
        <button type="button" className="btn primary" onClick={() => location.reload()}>
          <Icon name="refresh" />
          Reload
        </button>
      </div>
    </div>
  )
}

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidUpdate(prev: Props) {
    // recover automatically when the user navigates to another screen
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null })
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[shell] screen render error', error, info.componentStack)
  }

  render() {
    const { error } = this.state
    if (error) {
      if (this.props.fullPage) return <FullPageError error={error} />
      return (
        <div className="screen-error" role="alert">
          <h2>Something went wrong rendering this view.</h2>
          <p>{error.message || 'Unknown error'}</p>
          <button className="btn" onClick={() => this.setState({ error: null })}>
            Try again
          </button>
        </div>
      )
    }
    return this.props.children
  }
}
