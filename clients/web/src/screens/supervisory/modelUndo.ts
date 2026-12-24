import { useState } from 'react'
import { useAuth } from '../../contexts/AuthContext'
import { refusalOf } from '../../shared/decisionOffer'
import { autonomyApi, type ModelChangePreview } from '../../services/api'
import type { HistoryEntry } from './supervisoryTypes'

/** What going back to `to` does to Act workflows, from the model-change judgement. */
function backWords(p: ModelChangePreview, to: string): { text: string; drops: boolean } {
  if (!p.moves) {
    return { text: `Going back to ${to} leaves the investigation model as it is, so no Act workflow changes.`, drops: false }
  }
  const drops = p.workflows.filter((w) => w.outcome === 'drop').map((w) => w.workflow_id)
  const keeps = p.workflows.filter((w) => w.outcome === 'keep').length
  const moved = `Going back moves investigation from ${p.investigation_model_before ?? 'an unresolved model'} to ${p.investigation_model_after ?? 'an unresolved model'}.`
  const dropText = drops.length
    ? ` ${drops.length === 1 ? 'This Act workflow drops' : `These ${drops.length} Act workflows drop`} to Assist: ${drops.join(', ')}.`
    : ' No Act workflow drops to Assist.'
  const keepText = keeps ? ` ${keeps} ${keeps === 1 ? 'keeps' : 'keep'} Act.` : ''
  return { text: moved + dropText + keepText, drops: drops.length > 0 }
}

function detail(e: unknown): string {
  if (refusalOf(e) === 'permission') return "your role can't read it"
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' && d ? d : 'no reason given'
}

/**
 * An applied model change asks what going back would do to Act workflows before it is undone.
 * `ask` reads the preview the first time and runs `undo` the second; any other key undoes at once.
 */
export function useModelUndo(entry: HistoryEntry | null) {
  const { refreshUser } = useAuth()
  const [preview, setPreview] = useState<{ text: string; drops: boolean } | null>(null)
  const [asking, setAsking] = useState(false)
  const isModel = !!entry && entry.key.startsWith('model.')
  const ask = async (undo: () => void) => {
    if (!entry || !isModel || preview) return undo()
    const component = entry.key.slice('model.'.length)
    const slash = entry.from.indexOf('/')
    setAsking(true)
    try {
      const p = (await autonomyApi.previewModelChange(component, entry.from.slice(0, slash), entry.from.slice(slash + 1))).data
      setPreview(backWords(p, entry.from))
    } catch (e) {
      if (refusalOf(e) === 'permission') void refreshUser()
      // a refused read, 503 when it can't be judged: the undo still goes ahead on a second click
      setPreview({ text: `The preview of going back is unavailable (${detail(e)}). The server still judges the change after the undo.`, drops: false })
    } finally {
      setAsking(false)
    }
  }
  return { preview, asking, ask, cancel: () => setPreview(null) }
}
