import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { figureHref } from './autonomy'

/** A figure about agents, as the link to the Cases list of what it counted (#7058). */
export function FigureLink({ figure, workflow, model, children }: { figure: string; workflow?: string; model?: string; children: ReactNode }) {
  return (
    <Link className="figure-link" to={figureHref(figure, { workflow, model })} title="Open the cases this figure counted">
      {children}
    </Link>
  )
}
