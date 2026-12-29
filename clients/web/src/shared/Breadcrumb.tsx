import type { ReactNode } from 'react'

export function Breadcrumb({ parent, children }: { parent: ReactNode; children: ReactNode }) {
  return (
    <nav className="vg-crumbs" aria-label="Breadcrumb">
      {parent}
      <span aria-hidden="true">›</span>
      <span aria-current="page">{children}</span>
    </nav>
  )
}
