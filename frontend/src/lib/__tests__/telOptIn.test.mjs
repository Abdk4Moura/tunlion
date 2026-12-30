// Browser telemetry is opt-in, off by default (owner decision; mirrors the
// CLI's `tunlion set telemetry`). Nothing may reach /api/telemetry, by beacon
// or by fetch, until the user turns it on; a broken localStorage means off.
import assert from 'node:assert/strict'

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

// Off by default: events and flushes send nothing.
assert.equal(telemetryEnabled(), false)
for (let i = 0; i < 45; i++) tel('session-open', { ua: navigator.userAgent })
telPeer('peer-abcdef', 'connecting')
telPeer('peer-abcdef', 'failed') // failed flushes immediately when on
flush()
assert.deepEqual(sent, [], 'telemetry sent while off')

// Only the exact on value counts.
store.set(TELEMETRY_KEY, 'true')
assert.equal(telemetryEnabled(), false)
store.delete(TELEMETRY_KEY)

// Turning it on sends, and events recorded while off were never queued.
assert.equal(setTelemetryEnabled(true), true)
tel('session-open', { ua: 'x' })
flush()
assert.equal(sent.length, 1)
assert.match(sent[0].url, /\/api\/telemetry$/)
const batch = JSON.parse(sent[0].body)
assert.deepEqual(batch.map((e) => e.ev), ['session-open'], 'events from the off period leaked')

// Turning it off drops the queue and stops sending.
tel('hidden', {})
assert.equal(setTelemetryEnabled(false), false)
flush()
tel('visible', {})
flush()
assert.equal(sent.length, 1, 'telemetry sent after turning it off')

// Storage that throws means off, even if it was on before.
setTelemetryEnabled(true)
storageThrows = true
assert.equal(telemetryEnabled(), false)
tel('pagehide', {})
flush()
assert.equal(sent.length, 1, 'telemetry sent while storage is unavailable')
assert.equal(setTelemetryEnabled(true), false)

console.log('telOptIn.test: ok')
