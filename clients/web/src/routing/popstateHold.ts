/** Lets one page hold the browser's Back and Forward, e.g. the agent builder with unsaved edits. Imported before the
 *  router mounts, so this listener is the window's first popstate listener: listeners on the window run in the order
 *  they were added, and React flushes a popstate's updates at once, so a page asking later would be unmounted by the
 *  router before it heard the event. A hold that returns true keeps the router from hearing it. */
type Hold = (event: PopStateEvent) => boolean

let hold: Hold | null = null

window.addEventListener('popstate', (event) => {
  if (hold?.(event)) event.stopImmediatePropagation()
})

/** Set the hold, or clear it with null. */
export function holdPopstate(next: Hold | null) {
  hold = next
}
