import '../../../../docs/design/console/tokens/tokens.css'
import '../styles.css'
import '../shell/shell.css'
import { useColorScheme } from '../contexts/ColorSchemeContext'
import { VigilMark } from '../shared/VigilLogo'
import { Icon } from '../shared/icons'

export default function Loader({ label = 'Loading console…' }: { label?: string }) {
  const { scheme } = useColorScheme()
  return (
    <div
      className={`soc-console soc-loader ${scheme === 'light' ? 'vg-light' : 'vg-dark'}`}
      data-theme={scheme}
    >
      <div className="soc-loader-inner">
        <VigilMark className="soc-loader-mark" />
        <div className="soc-loader-track" />
        <div className="soc-loader-label">{label}</div>
      </div>
    </div>
  )
}

// Same look as the Loader, with a message and one action in place of the progress track.
export function PageNotice({ title, body, detail, action, onAction }: {
  title: string
  body: string
  detail?: string
  action: string
  onAction: () => void
}) {
  const { scheme } = useColorScheme()
  return (
    <div
      className={`soc-console soc-loader ${scheme === 'light' ? 'vg-light' : 'vg-dark'}`}
      data-theme={scheme}
    >
      <div className="soc-loader-inner soc-unreachable" role="alert">
        <VigilMark className="soc-loader-mark" />
        <h1 className="soc-unreachable-title">{title}</h1>
        <p className="soc-unreachable-body">{body}</p>
        {detail && <p className="soc-unreachable-detail">{detail}</p>}
        <button type="button" className="btn primary" onClick={onAction}>
          <Icon name="refresh" />
          {action}
        </button>
      </div>
    </div>
  )
}
