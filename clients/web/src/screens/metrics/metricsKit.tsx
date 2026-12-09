import type { ReactNode } from 'react'

/** One headline number in the strip under the toolbar. */
export function Kpi({ label, note, children }: { label: string; note: ReactNode; children: ReactNode }) {
  return (
    <div className="relative flex flex-col gap-[3px] px-[22px] py-4 border-r border-line-soft last:border-r-0">
      <span className="text-[11px] font-semibold tracking-[0.07em] uppercase text-tx-3 truncate">{label}</span>
      <div className="flex items-baseline gap-2.5">{children}</div>
      <span className="text-xs text-tx-faint [overflow-wrap:anywhere]">{note}</span>
    </div>
  )
}

/** A titled chart card; `aside` sits at the header's right (a legend or a hint). */
export function ChartCard({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <div className="card card-sq min-w-0">
      <div className="card-h">
        <h3 className="text-[14.5px]">{title}</h3>
        <span className="flex-1" />
        {aside}
      </div>
      <div className="card-b">{children}</div>
    </div>
  )
}

export function NoData({ children }: { children: ReactNode }) {
  return <div className="text-sm text-tx-3 py-10 text-center">{children}</div>
}
