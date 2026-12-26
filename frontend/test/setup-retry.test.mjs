// A page opened on a room URL has no person acting, so a failed first
// /api/config or /api/room (Chromium reports a network change as a failed fetch)
// must be retried by the page itself, bounded, and then give up with a reason.
// Run with: node test/setup-retry.test.mjs
import assert from 'node:assert/strict'
import { setupRetryDelayMs, SETUP_RETRY_MAX } from '../src/lib/signalReady.js'

let passed = 0
const t = (name, fn) => { fn(); passed++; console.log('  ok -', name) }

t('the first failures retry soon, with growing waits', () => {
  const d = [0, 1, 2, 3].map((n) => setupRetryDelayMs(n))
  assert.ok(d.every((x) => Number.isFinite(x) && x > 0))
  assert.ok(d[0] <= 1000, 'the first retry is quick: a network change settles in a moment')
  for (let i = 1; i < d.length; i++) assert.ok(d[i] >= d[i - 1])
})
t('retries are bounded: after SETUP_RETRY_MAX there is none', () => {
  assert.ok(SETUP_RETRY_MAX >= 3)
  assert.equal(setupRetryDelayMs(SETUP_RETRY_MAX), null)
  assert.equal(setupRetryDelayMs(SETUP_RETRY_MAX + 5), null)
})
t('no single wait exceeds 15 s', () => {
  for (let n = 0; n < SETUP_RETRY_MAX; n++) assert.ok(setupRetryDelayMs(n) <= 15000)
})
console.log(`${passed} passed`)
