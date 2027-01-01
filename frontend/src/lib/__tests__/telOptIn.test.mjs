// Browser connection diagnostics are on unless turned off (owner decision
// 2027-01-01, like the Google STUN server; the CLI's `tunlion set telemetry`
// has the same default). GUARD: fails if the default flips back to off, if
// turning it off stops stopping every request to /api/telemetry (by beacon
// or by fetch), or if a second file in frontend/src reads the stored choice
// (telemetryEnabled() in tel.js is the one decision). Storage that cannot be
// read means on; turning it off there holds for the rest of the page.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, dirname, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const sent = []
const store = new Map()
let storageThrows = false
const localStorage = {
  getItem(k) { if (storageThrows) throw new Error('blocked'); return store.has(k) ? store.get(k) : null },
  setItem(k, v) { if (storageThrows) throw new Error('blocked'); store.set(k, String(v)) },
  removeItem(k) { if (storageThrows) throw new Error('blocked'); store.delete(k) },
}
Object.defineProperty(globalThis, 'localStorage', { value: localStorage, configurable: true })
Object.defineProperty(globalThis, 'navigator', {
  value: { userAgent: 'test-agent', sendBeacon: (url, body) => { sent.push({ via: 'beacon', url, body }); return true } },
  configurable: true,
})
globalThis.fetch = async (url, opts) => { sent.push({ via: 'fetch', url, body: opts?.body }); return {} }

const { tel, telPeer, flush, telemetryEnabled, setTelemetryEnabled, TELEMETRY_KEY } = await import('../tel.js')

// On by default: a fresh browser (nothing stored) sends.
assert.equal(store.has(TELEMETRY_KEY), false)
assert.equal(telemetryEnabled(), true, 'diagnostics are on unless turned off')
tel('session-open', { ua: navigator.userAgent })
flush()
assert.equal(sent.length, 1)
assert.match(sent[0].url, /\/api\/telemetry$/)
assert.deepEqual(JSON.parse(sent[0].body).map((e) => e.ev), ['session-open'])

// Turning it off drops the queue and stops every send.
tel('hidden', {})
assert.equal(setTelemetryEnabled(false), false)
assert.equal(store.get(TELEMETRY_KEY), '0')
for (let i = 0; i < 45; i++) tel('session-open', { ua: navigator.userAgent })
telPeer('peer-abcdef', 'connecting')
telPeer('peer-abcdef', 'failed') // failed flushes immediately when on
flush()
assert.equal(sent.length, 1, 'telemetry sent after turning it off')

// Only the exact off value counts as off; anything else is the default.
store.set(TELEMETRY_KEY, 'false')
assert.equal(telemetryEnabled(), true)
store.set(TELEMETRY_KEY, '0')

// Turning it back on sends, and events recorded while off were never queued.
assert.equal(setTelemetryEnabled(true), true)
assert.equal(store.has(TELEMETRY_KEY), false, 'on is the default, so nothing is stored')
tel('visible', {})
flush()
assert.equal(sent.length, 2)
assert.deepEqual(JSON.parse(sent[1].body).map((e) => e.ev), ['visible'], 'events from the off period leaked')

// Storage that throws means on (owner decision 2027-01-01), and turning
// them off there still holds for the rest of the page.
storageThrows = true
assert.equal(telemetryEnabled(), true)
tel('pagehide', {})
flush()
assert.equal(sent.length, 3, 'telemetry not sent while storage is unavailable')
assert.equal(setTelemetryEnabled(false), false)
tel('pagehide', {})
flush()
assert.equal(sent.length, 3, 'telemetry sent after it was turned off on a page without storage')
assert.equal(setTelemetryEnabled(true), true)
storageThrows = false

// One decision: no other source file reads or writes the stored choice.
const src = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const files = []
const walk = (d) => {
  for (const n of readdirSync(d)) {
    const p = join(d, n)
    if (statSync(p).isDirectory()) { if (n !== '__tests__' && n !== 'node_modules') walk(p) }
    else if (/\.(m?js|jsx|ts|tsx)$/.test(n)) files.push(p)
  }
}
walk(src)
const readers = files
  .filter((p) => /TELEMETRY_KEY|tunlion\.telemetry/.test(readFileSync(p, 'utf8')))
  .map((p) => relative(src, p).split('\\').join('/'))
assert.deepEqual(readers, ['lib/tel.js'], 'a second place reads the diagnostics choice')

console.log('telOptIn.test: ok')
