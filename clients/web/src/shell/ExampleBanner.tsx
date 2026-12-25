import { useState } from 'react'
import { useAuth } from '../contexts/AuthContext'
import { ingestionApi } from '../services/api'
import { ConfirmDialog } from '../shared/ui'
import {
  PRACTICE_SENTENCE,
  SAMPLE_CLEAR_NEEDS,
  clearedText,
  errorDetail,
  exampleClearBody,
  examplesLoaded,
  useExampleStatus,
} from '../screens/settings/example'
import { notifyExampleChanged } from '../screens/settings/useSettings'
import { useToast } from './toast'

/**
 * Shown while the example ("Watch Vigil work") is loaded. Re-read on each screen change (`screen`)
 * and on EXAMPLE_CHANGED. Demo mode's 409 and a refused read show nothing.
 */
export function ExampleBanner({ screen }: { screen: string }) {
  const { status } = useExampleStatus(screen)
  const { can } = useAuth()
  const { notify } = useToast()
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  if (!status?.kinds.length) return null

  const site = status.example_site
    ? `with the ${status.example_site} example site`
    : 'without an example site: only the alerts are loaded'
  const clear = async () => {
    setBusy(true)
    try {
      notify('ok', clearedText((await ingestionApi.clearSampleAlerts()).data))
    } catch (e) {
      notify('err', errorDetail(e, 'Could not clear the example.'))
    } finally {
      notifyExampleChanged()
      setBusy(false)
      setConfirm(false)
    }
  }

  return (
    <div className="example-banner" role="status">
      <span>
        {examplesLoaded(status.kinds)}, {site}. {PRACTICE_SENTENCE}
      </span>
      {can('delete /api/ingest/sample-alerts') ? (
        <button type="button" className="example-banner-clear" onClick={() => setConfirm(true)} disabled={busy}>
          Clear the example
        </button>
      ) : (
        <span className="example-banner-note">{SAMPLE_CLEAR_NEEDS}</span>
      )}
      <ConfirmDialog
        open={confirm}
        title="Clear the example"
        body={exampleClearBody(status.learned)}
        confirmLabel="Clear"
        busy={busy}
        onConfirm={clear}
        onClose={() => setConfirm(false)}
      />
    </div>
  )
}
