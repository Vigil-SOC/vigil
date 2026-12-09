import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '../../contexts/AuthContext'
import { useSourceProfile } from '../../contexts/SourceProfileProvider'
import { TabStrip } from '../../shared/TabStrip'
import CaseMetricsTab from './CaseMetricsTab'
import FindingsMetricsTab from './FindingsMetricsTab'
import ScoringMetricsTab from './ScoringMetricsTab'
import { DEFAULT_RANGE, type RangeChoice } from './metricsFormat'
import { isMetricsTab, metricsTabs, type MetricsTab } from './metricsTabs'

/**
 * Metrics, one tab per subject (`?tab=cases|findings|scoring`). Findings needs
 * the analytics read (platform.read); Scoring shows only when some source has
 * ever scored a finding, so an install without one never sees it, and a quiet
 * month keeps the tab with an empty window instead of hiding the history.
 */
export default function MetricsScreen() {
  const { hasPermission } = useAuth()
  const { capabilities, loading: profileLoading } = useSourceProfile()
  const [params, setParams] = useSearchParams()
  // one range for Findings and Scoring, so switching between them compares like with like
  const [choice, setChoice] = useState<RangeChoice>(DEFAULT_RANGE)

  const tabs = metricsTabs(hasPermission, capabilities)

  const asked = params.get('tab')
  const active: MetricsTab = isMetricsTab(asked) && tabs.some((t) => t.id === asked) ? asked : 'cases'

  // a link to a tab this person can't open lands on Cases without the stale param;
  // Scoring waits for the profile, which decides whether it exists
  useEffect(() => {
    if (!profileLoading && asked !== null && asked !== active) {
      const next = new URLSearchParams(params)
      next.delete('tab')
      setParams(next, { replace: true })
    }
  }, [asked, active, params, setParams, profileLoading])

  const choose = (id: MetricsTab) => {
    const next = new URLSearchParams(params)
    if (id === 'cases') next.delete('tab')
    else next.set('tab', id)
    setParams(next, { replace: true })
  }

  return (
    <>
      {tabs.length > 1 && (
        <div className="metrics-tabs border-b border-line">
          <TabStrip tabs={tabs} active={active} onChange={choose} label="Metrics" />
        </div>
      )}
      {active === 'cases' && <CaseMetricsTab />}
      {active === 'findings' && <FindingsMetricsTab choice={choice} onChoice={setChoice} />}
      {active === 'scoring' && <ScoringMetricsTab choice={choice} onChoice={setChoice} />}
    </>
  )
}
