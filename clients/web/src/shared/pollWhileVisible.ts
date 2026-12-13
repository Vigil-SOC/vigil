/**
 * Runs `tick` every `ms` while the tab is visible, and once when it becomes
 * visible again. A hidden tab clears its timer and makes no requests; returning
 * to visibility refreshes once and starts a fresh `ms` interval. Returns cleanup.
 */
export function pollWhileVisible(tick: () => void, ms: number): () => void {
  let id: ReturnType<typeof setInterval> | null = null

  const stopTimer = () => {
    if (id !== null) {
      clearInterval(id)
      id = null
    }
  }

  const startTimer = () => {
    stopTimer()
    id = setInterval(tick, ms)
  }

  if (!document.hidden) {
    startTimer()
  }

  const onVisibilityChange = () => {
    if (document.hidden) {
      stopTimer()
    } else if (id === null) {
      tick()
      startTimer()
    }
  }

  document.addEventListener('visibilitychange', onVisibilityChange)
  return () => {
    stopTimer()
    document.removeEventListener('visibilitychange', onVisibilityChange)
  }
}
