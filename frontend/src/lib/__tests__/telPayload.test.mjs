// GUARD (PRIVACY.md: a report holds no device names, file names, keys or
// free text; diagnostics are on by default): whatever a caller hands tel(),
// telPeer() or the link-diagnostics send, the body that reaches
// /api/telemetry carries only numbers, booleans, fixed codes, short hashes
// of ids, and the user-agent string. Fails if a field can carry a name or
// free text, or if a second place posts to /api/telemetry.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, dirname, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const sent = []
Object.defineProperty(globalThis, 'localStorage', { value: { getItem: () => null, setItem() {}, removeItem() {} }, configurable: true })
Object.defineProperty(globalThis, 'navigator', {
  value: { userAgent: 'test-agent', sendBeacon: (url, body) => { sent.push(body); return true } },
  configurable: true,
})
globalThis.fetch = async (url, opts) => { sent.push(opts?.body); return {} }

const { tel, telPeer, flush, scrub, telHash, TEL_CODE_KEYS, TEL_HASH_KEYS, TEL_UA_KEYS, TEL_WORDS, TEL_EVENTS } = await import('../tel.js')

const NAME = 'alice-macbook'
const FILE = 'holiday photo.jpg'
const KEY = 'ab'.repeat(32)
const SENTENCE = 'the link was refused: alice-macbook is not allowed'
const SECRETS = [NAME, FILE, KEY, SENTENCE]
const leaks = (text) => ['alice', 'holiday', KEY, 'refused:'].filter((s) => text.includes(s))

// Every key a caller could use, listed or not, at the top level, nested in an
// object and inside an array (the link-diagnostics header and timeline).
const keys = [...TEL_CODE_KEYS, ...TEL_HASH_KEYS, 'name', 'file', 'fileName', 'message', 'note', 'header', 'e', 'text']
for (const key of keys) {
  for (const secret of SECRETS) {
    for (const data of [{ [key]: secret }, { header: { [key]: secret } }, { e: [{ [key]: secret }, secret] }]) {
      const out = JSON.stringify(scrub(data))
      assert.deepEqual(leaks(out), [], `${key}: ${JSON.stringify(data)} -> ${out}`)
    }
  }
}
// A key that is not a plain identifier is dropped, value and all.
assert.deepEqual(scrub({ [NAME + ' x']: 1 }), {})
// Ids become short hashes; codes stay codes; unknown words become 'other'.
assert.match(scrub({ peer: KEY }).peer, /^[0-9a-f]{8}$/)
assert.equal(scrub({ peer: 'abc123' }).peer, telHash('abc123'))
assert.deepEqual(scrub({ to: 'ready', route: 'relayed', reason: NAME, dwellMs: 12, up: true, x: null }), { to: 'ready', route: 'relayed', reason: 'other', dwellMs: 12, up: true, x: null })
// The user-agent string is the one text kept, under its own keys only.
assert.deepEqual([...TEL_UA_KEYS].sort(), ['ua', 'userAgent'])
assert.equal(scrub({ ua: 'test-agent' }).ua, 'test-agent')
// Every code is a fixed word: no spaces, nothing a sentence fits in.
for (const w of [...TEL_WORDS, ...TEL_EVENTS]) assert.match(w, /^[A-Za-z0-9-]{1,40}$/, w)

// The whole path: what the callers hand in, as sent.
telPeer('peer-' + NAME, 'connecting')
telPeer('peer-' + NAME, 'peer identity is invalid; reload this page')
tel('pake-refused', { why: SENTENCE, name: NAME, ev: NAME, s: NAME, n: NAME, t: NAME })
tel(NAME, {})
tel('linkdiag-header', { header: { userAgent: 'test-agent', generatedAt: new Date().toISOString(), connection: { type: 'wifi' } } })
tel('linkdiag-chunk', { i: 0, e: [{ k: 'action', what: 'refused', reason: SENTENCE, uid: NAME, t: 1 }] })
flush()
const body = sent.join('\n')
assert.deepEqual(leaks(body), [], body)
const events = sent.flatMap((b) => JSON.parse(b))
assert.deepEqual(events.map((e) => e.ev), ['peer-status', 'peer-status', 'pake-refused', 'other', 'linkdiag-header', 'linkdiag-chunk'])
assert.equal(events[1].to, 'other', 'a status sentence is not sent')
assert.equal(events[2].why, 'other')
assert.equal(typeof events[2].n, 'number', 'the envelope is not overridden')
assert.deepEqual(events[4].header, { userAgent: 'test-agent', connection: { type: 'wifi' } })
assert.deepEqual(events[5].e, [{ k: 'action', what: 'refused', reason: 'other', uid: telHash(NAME), t: 1 }])

// One sink: only tel.js posts to /api/telemetry, and every tel() call names
// its event with a literal code from TEL_EVENTS.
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
const rel = (p) => relative(src, p).split('\\').join('/')
const posters = files.filter((p) => /api\/telemetry'/.test(readFileSync(p, 'utf8'))).map(rel)
assert.deepEqual(posters, ['lib/tel.js'], 'a second place posts diagnostics')
const literal = /^'[a-z][a-z0-9-]*'$|^[\w.]+ \? '[a-z][a-z0-9-]*' : '[a-z][a-z0-9-]*'$/
for (const p of files) {
  for (const m of readFileSync(p, 'utf8').matchAll(/(?<![\w.])tel\(([^,)]*)[,)]/g)) {
    const arg = m[1].trim()
    if (rel(p) === 'lib/tel.js' && (arg === 'ev' || arg === "'peer-status'")) continue
    assert.match(arg, literal, `${rel(p)}: tel(${arg}, ...) names its event with a literal code`)
    for (const [, ev] of arg.matchAll(/'([a-z0-9-]+)'/g)) assert.ok(TEL_EVENTS.has(ev), `${rel(p)}: event '${ev}' is not in TEL_EVENTS`)
  }
}

console.log('telPayload.test: ok')
