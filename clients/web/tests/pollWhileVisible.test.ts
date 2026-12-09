// node --test: visibility-aware polling (src/utils/pollWhileVisible.ts)
import { afterEach, beforeEach, mock, test } from 'node:test'
import assert from 'node:assert/strict'
import { pollWhileVisible } from '../src/utils/pollWhileVisible.ts'

type Listener = () => void

function fakeDocument() {
  const listeners = new Map<string, Set<Listener>>()
  const doc = {
    hidden: false,
    addEventListener: (type: string, fn: Listener) => {
      if (!listeners.has(type)) listeners.set(type, new Set())
      listeners.get(type)!.add(fn)
    },
    removeEventListener: (type: string, fn: Listener) => listeners.get(type)?.delete(fn),
    fire: (type: string) => listeners.get(type)?.forEach((fn) => fn()),
    count: (type: string) => listeners.get(type)?.size ?? 0,
  }
  ;(globalThis as { document?: unknown }).document = doc
  return doc
}

beforeEach(() => mock.timers.enable({ apis: ['setInterval'] }))
afterEach(() => {
  mock.timers.reset()
  delete (globalThis as { document?: unknown }).document
})

test('ticks every interval while visible', () => {
  fakeDocument()
  let ticks = 0
  const stop = pollWhileVisible(() => ticks++, 1000)
  mock.timers.tick(3000)
  assert.equal(ticks, 3)
  stop()
})

test('a hidden tab makes no requests', () => {
  const doc = fakeDocument()
  let ticks = 0
  const stop = pollWhileVisible(() => ticks++, 1000)
  doc.hidden = true
  mock.timers.tick(5000)
  assert.equal(ticks, 0)
  stop()
})

test('ticks once at once when the tab becomes visible again', () => {
  const doc = fakeDocument()
  let ticks = 0
  const stop = pollWhileVisible(() => ticks++, 1000)
  doc.hidden = true
  doc.fire('visibilitychange')
  assert.equal(ticks, 0, 'hiding does not tick')
  doc.hidden = false
  doc.fire('visibilitychange')
  assert.equal(ticks, 1)
  stop()
})

test('the cleanup stops the timer and the listener', () => {
  const doc = fakeDocument()
  let ticks = 0
  const stop = pollWhileVisible(() => ticks++, 1000)
  assert.equal(doc.count('visibilitychange'), 1)
  stop()
  mock.timers.tick(5000)
  doc.fire('visibilitychange')
  assert.equal(ticks, 0)
  assert.equal(doc.count('visibilitychange'), 0)
})
