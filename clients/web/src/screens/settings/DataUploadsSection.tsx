import { useRef } from 'react'
import { useSearchParams } from 'react-router-dom'
import { NotMeasured } from '../../shared/NotMeasured'
import { SettingsCard } from '../../shared/ui'
import { useAlignOnSettle } from '../../shared/useAlignOnSettle'
import { DemoDataClear, HistoryImportCard, SampleAlertsCard, StreamsCard, UploadCard } from './DataIngestion'
import DetectionRulesPanel from './DetectionRulesPanel'
import KevCard from './KevCard'
import LoglmCard from './LoglmCard'
import type { SectionProps } from './types'
import { useAuth } from '../../contexts/AuthContext'
import { useExtensions } from '../../extensions/ExtensionProvider'
import { useSourceProfile } from '../../contexts/SourceProfileProvider'

const RETENTION_NOTE =
  'Vigil does not record how long uploaded data is kept. No schedule deletes uploaded findings or cases. ' +
  'The daemon’s cleanup cutoff (daemon_cleanup_retention_days, 90 days by default) only prunes the episodic memory read log.'

export default function DataUploadsSection({ notify }: SectionProps) {
  const [searchParams] = useSearchParams()
  const page = useRef<HTMLDivElement>(null)
  // Home's setup steps land on a card by tab
  const anchor = { detection: 'rule-sources', history: 'history-imports', kev: 'kev' }[searchParams.get('tab') ?? '']
  useAlignOnSettle(anchor ?? null, page)
  // LogLM leads the page only where it is in use: enabled here, or sending findings.
  // Elsewhere it is one integration among the rest. The card reads the
  // integrations config, so a reader without integrations.read never gets it.
  const { hasPermission } = useAuth()
  const { enabledIntegrations } = useExtensions()
  const { sources } = useSourceProfile()
  const loglmInUse = enabledIntegrations.includes('loglm') || sources.some((s) => s.data_source === 'loglm')
  const showLoglm = hasPermission('integrations.read') && loglmInUse

  return (
    <div ref={page} className="data-page">
      {showLoglm && <LoglmCard notify={notify} />}
      <UploadCard notify={notify} />
      <div id="history-imports" className="data-anchor">
        <HistoryImportCard notify={notify} />
      </div>
      <SampleAlertsCard notify={notify} />
      <StreamsCard notify={notify} />
      <div id="kev" className="data-anchor">
        <KevCard notify={notify} />
      </div>
      <div id="rule-sources" className="data-anchor">
        <DetectionRulesPanel notify={notify} />
      </div>
      <DemoDataClear notify={notify} />
      <SettingsCard title="Retention" desc="How long Vigil keeps the data you bring in.">
        <NotMeasured tip={RETENTION_NOTE} />
      </SettingsCard>
    </div>
  )
}
