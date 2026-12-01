// The browser's "Custom" window must take the same forms as the CLI's
// (cli/src/ask_window.rs) and echo the same end time.
import assert from 'node:assert/strict'
import { parseWindow, endText, preview, requestOf, shortWord, FORMS } from '../askWindow.js'

const NOW = 1796032800 // Mon 30 Nov 2026 10:00 UTC
assert.equal(endText(NOW), 'Mon 30 Nov 10:00 UTC')

const secs = (s) => parseWindow(s, NOW).secs
assert.equal(secs('30m'), 1800)
assert.equal(secs('3h'), 3 * 3600)
assert.equal(secs('2d'), 2 * 86400)
assert.equal(secs('2w'), 14 * 86400)
assert.equal(parseWindow('never', NOW).never, true)
assert.equal(parseWindow('no end', NOW).never, true)

const end = (s) => endText(NOW + parseWindow(s, NOW).secs)
assert.equal(end('until 2026-12-15'), 'Tue 15 Dec 00:00 UTC')
assert.equal(end('until 2026-12-15 18:30'), 'Tue 15 Dec 18:30 UTC')
assert.equal(end('until fri 18:00'), 'Fri 4 Dec 18:00 UTC')
assert.equal(end('until friday'), 'Fri 4 Dec 00:00 UTC')
assert.equal(end('until mon 18:00'), 'Mon 30 Nov 18:00 UTC')
assert.equal(end('until mon 09:00'), 'Mon 7 Dec 09:00 UTC')
assert.equal(end('until 18:00'), 'Mon 30 Nov 18:00 UTC')
assert.equal(end('until 09:00'), 'Tue 1 Dec 09:00 UTC')

for (const bad of ['', '1x', 'until', 'until someday', 'until 2026-13-40', 'until fri 25:00', '3', '-1h', '0h', 'until fri 18:00 x']) {
  const r = parseWindow(bad, NOW)
  assert.equal(r.ok, false, bad)
  assert.ok(r.error.includes(FORMS), bad)
}
assert.ok(parseWindow('until 2026-01-01', NOW).error.includes('already past'))

assert.equal(preview('3d', NOW).text, '→ until Thu 3 Dec 10:00 UTC')
assert.equal(preview('3x', NOW).ok, false)
assert.equal(shortWord({ secs: 3600 }), '1h')
assert.equal(shortWord({ never: true }), 'no end')

assert.deepEqual(requestOf({ err: "shell serving is off there (no device holds a shell grant on it) [request 4: pending]" }), { id: 4, status: 'pending' })
assert.deepEqual(requestOf({ err: 'x', request: { id: 9, status: 'denied' } }), { id: 9, status: 'denied' })
assert.equal(requestOf({ err: 'shell not granted' }), null)
console.log('askWindow.test: ok')
