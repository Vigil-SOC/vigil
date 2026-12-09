/**
 * Runs `tick` every `ms` while the tab is visible, and once when it becomes
 * visible again. A hidden tab makes no requests. Returns the cleanup.
 */
export function pollWhileVisible(tick: () => void, ms: number): () => void {
  const id = setInterval(() => {
    if (!document.hidden) tick()
  }, ms)
  const onVisible = () => {
    if (!document.hidden) tick()
  }
  document.addEventListener('visibilitychange', onVisible)
  return () => {
    clearInterval(id)
    document.removeEventListener('visibilitychange', onVisible)
  }
}
