// Where a returning visitor lands (src/ui/landing.js). A temporary guest whose
// session ended (by a reload, the host ending it, or expiry) lands on Home and
// is told the session ended, never on an empty Devices screen.
// Run with: node test/landing.test.mjs
import assert from 'node:assert/strict'
import { landing, landingFromStorage, CONNECTED_KEY, TEMPORARY_KEY } from '../src/ui/landing.js'

let passed = 0
const t = (name, fn) => { fn(); passed++; console.log('  ok -', name) }
const store = (entries) => ({ getItem: (k) => (k in entries ? entries[k] : null) })

t('a temporary guest whose session ended lands on Home with the ended notice', () => {
  // The temporary session also marked this browser as connected.
  assert.deepEqual(landing({ connected: true, knownDevices: 0, temporaryEnded: true }),
    { screen: 'home', notice: 'temporary-ended' })
  assert.deepEqual(landingFromStorage(store({ [CONNECTED_KEY]: '1', [TEMPORARY_KEY]: '1' }), { knownDevices: 0 }),
    { screen: 'home', notice: 'temporary-ended' })
})

t('a visitor with paired devices lands on Devices', () => {
  assert.deepEqual(landing({ connected: true, knownDevices: 2 }), { screen: 'devices', notice: null })
  // A temporary session that ended does not hide the devices they have.
  assert.deepEqual(landingFromStorage(store({ [CONNECTED_KEY]: '1', [TEMPORARY_KEY]: '1' }), { knownDevices: 1 }),
    { screen: 'devices', notice: null })
})

t('a first-time visitor lands on Home with no notice', () => {
  assert.deepEqual(landing({}), { screen: 'home', notice: null })
  assert.deepEqual(landingFromStorage(store({}), { knownDevices: 0 }), { screen: 'home', notice: null })
})

t('a code in the link always opens Home, with no notice', () => {
  assert.deepEqual(landing({ deepLink: true, connected: true, knownDevices: 0, temporaryEnded: true }),
    { screen: 'home', notice: null })
})

t('storage that throws or is missing reads as a first visit', () => {
  const throwing = { getItem: () => { throw new Error('blocked') } }
  assert.deepEqual(landingFromStorage(throwing, { knownDevices: 0 }), { screen: 'home', notice: null })
  assert.deepEqual(landingFromStorage(null), { screen: 'home', notice: null })
})

console.log(`landing: ${passed} passed`)
