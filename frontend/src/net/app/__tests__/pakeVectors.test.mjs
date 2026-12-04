// node frontend/src/net/app/__tests__/pakeVectors.test.mjs
//
// The committed browser module derives what the native crate derives: one
// whole pairing session from fixed seeds and coins
// (crates/filament-pair/vectors/pair_session_v1.json, checked natively by
// filament-pair's session_vectors test).
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import initPake, * as api from '../../../pake/filament_pake.js'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))
await initPake({ module_or_path: readFileSync(here('../../../pake/filament_pake_bg.wasm')) })
const V = JSON.parse(readFileSync(here('../../../../../crates/filament-pair/vectors/pair_session_v1.json'), 'utf8'))

let ok = true
const check = (label, cond, detail = '') => {
  if (!cond) { console.log(`  !! ${label} ${detail}`); ok = false }
  else console.log(`  ${label}: OK`)
}
const hex = (u8) => Buffer.from(u8).toString('hex')
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'))
const utf8 = (s) => new TextEncoder().encode(s)

if (typeof api.PakeSession.fromSeed !== 'function') {
  // The committed module predates the vector seam (it is rebuilt by CI).
  console.log('FAIL: the committed module has no fromSeed seam; rebuild it')
  process.exit(1)
}
const a = api.PakeSession.fromSeed(utf8(V.password), utf8(V.nameplate), unhex(V.seed_a))
const b = api.PakeSession.fromSeed(utf8(V.password), utf8(V.nameplate), unhex(V.seed_b))
check('elements match the native ones', hex(a.message()) === V.msg_a && hex(b.message()) === V.msg_b)
const coins = unhex(V.coins)
check('a finishes', a.finishWithCoins(b.message(), b.kemKey(), coins) === 'ok')
check('b finishes', b.finishWithCoins(a.message(), a.kemKey(), coins) === 'ok')
const enc = V.a_role === 'Encapsulate' ? a : b
const dec = enc === a ? b : a
const ct = enc.ciphertext_js ? enc.ciphertext_js() : enc.ciphertext()
check('the ciphertext matches', hex(ct) === V.ciphertext)
check('the decapsulating side absorbs it', (dec.absorbCiphertext ?? dec.absorb_ciphertext_js).call(dec, ct) !== false)
const ourConfirm = (s, mine, theirs) => (s.ourConfirm ?? s.our_confirm_js).call(s, mine, theirs, V.caps)
check('confirm_a matches', hex(ourConfirm(a, V.fp_a, V.fp_b)) === V.confirm_a)
check('confirm_b matches', hex(ourConfirm(b, V.fp_b, V.fp_a)) === V.confirm_b)
const secret = (s) => (s.secret ?? s.secret_js).call(s)
check('the pinned secret matches', secret(a) === V.pinned_secret && secret(b) === V.pinned_secret)

// The vector seams exist only for this test: no app code may call them.
{
  const { readdirSync, statSync } = await import('node:fs')
  const { join } = await import('node:path')
  const root = here('../../../')
  const files = (d) => readdirSync(d).flatMap((n) => {
    const p = join(d, n)
    if (statSync(p).isDirectory()) return n === '__tests__' || n === 'pake' ? [] : files(p)
    return /\.(js|jsx|mjs)$/.test(n) ? [p] : []
  })
  const uses = files(root).filter((f) => /\b(fromSeed|finishWithCoins)\s*\(/.test(readFileSync(f, 'utf8')))
  check('no app code uses the vector seams', uses.length === 0, uses.join(', '))
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('pairing session vectors (browser): all checks pass')
