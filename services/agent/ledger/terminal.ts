// A run's ending is its first terminal, and this is the one place that says so. The
// record refuses a second one now, but a run written before that holds two, and every
// reader must name the same one: scripts/check_one_loop.py fails a reader that doesn't
// come through here.
export function firstTerminal<E extends { kind: string }>(events: readonly E[]): E | undefined {
  return events.find((event) => event.kind === "terminal");
}
