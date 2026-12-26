// node frontend/src/net/app/__tests__/pakePairing.test.mjs
//
// The browser code ceremony over a lossy, duplicating relay. The SPAKE2 session
// is a stand-in with the same shape as the WASM one (K depends on the password
// and both elements; each side's MAC binds its own fingerprint), so these pin
// the ceremony's state machine, not the cryptography (the Rust tests do that).
import { PakeCeremony, resendDelay, PEER_REFUSED, PAKE_VERSION } from '../pakePairing.js'

let ok = true
const check = (label, cond, detail = '') => {
  if (!cond) { console.log(`  !! ${label} ${detail}`); ok = false }
  else console.log(`  ${label}: OK`)
}

const enc = (s) => new TextEncoder().encode(s)
const dec = (u8) => new TextDecoder().decode(u8)

let nextId = 0
// Same shape as the WASM session: SPAKE2 K from the password and both
// elements, then an ML-KEM stand-in where the lower element decapsulates and
// the higher one encapsulates (its ciphertext rides on its confirmation). The
// session key needs both halves.
function fakeSession(password, el) {
  const mine = el || `el-${String(++nextId).padStart(6, '0')}`
  const s = { finishes: 0, k: null, key: null, ct: null }
  s.message = () => enc(mine)
  s.kemKey = () => enc(`ek-${mine}`)
  s.finish = (peer, ek) => {
    s.finishes += 1
    if (s.k) return 'ok' // a real session is consumed by its first finish
    const theirs = dec(peer)
    const encapsulate = mine > theirs
    if (encapsulate && !ek.length) return 'wait'
    s.k = `${password}|${[mine, theirs].sort().join('|')}`
    if (encapsulate) {
      s.ct = `ct-for-${dec(ek)}`
      s.key = `${s.k}|${s.ct}`
    }
    return 'ok'
  }
  s.ciphertext = () => (s.ct ? enc(s.ct) : undefined)
  s.absorbCiphertext = (ct) => { if (!s.key) s.key = `${s.k}|${dec(ct)}`; return true }
  s.hasKey = () => !!s.key
  s.ourConfirm = (myFp) => (s.key ? enc(`${s.key}|${myFp}`) : undefined)
  s.verifyPeerConfirm = (_myFp, theirFp, _caps, mac) => !!s.key && dec(mac) === `${s.key}|${theirFp}`
  s.secret = () => (s.key ? `secret:${s.key}` : undefined)
  return s
}

// Two ceremonies joined by a relay that can drop or duplicate each message.
// `fate(from, payload, n)` is 'drop' | 'dup' | 'ok' for the n-th copy of that
// message kind from that side.
function rig({ pwA = 'brave-otter', pwB = 'brave-otter', fate = () => 'ok', aEncapsulates = false } = {}) {
  let t = 0
  const now = () => t
  const queue = []
  const sent = { a: [], b: [] }
  const counts = {}
  const mk = (name, pw, myFp, theirFp) => {
    const session = fakeSession(pw, (name === 'a') === aEncapsulates ? `el-2-${name}` : `el-1-${name}`)
    const c = new PakeCeremony({
      nameplate: '314', caps: ['transfer'], capsCanon: 'transfer', session, now,
      getFingerprints: () => ({ mine: myFp, theirs: theirFp }),
      sendSignal: (payload) => {
        sent[name].push(payload)
        const key = `${name}:${payload.type}`
        counts[key] = (counts[key] || 0) + 1
        const f = fate(name, payload, counts[key])
        if (f === 'drop') return
        queue.push([name, payload])
        if (f === 'dup') queue.push([name, payload])
      },
    })
    c.fake = session
    return c
  }
  const a = mk('a', pwA, 'fp-a', 'fp-b')
  const b = mk('b', pwB, 'fp-b', 'fp-a')
  const pump = () => {
    while (queue.length) {
      const [from, payload] = queue.shift()
      ;(from === 'a' ? b : a).onSignal(structuredClone(payload))
    }
  }
  const step = (ms) => {
    t += ms
    for (const c of [a, b]) { c.tick(); c.sendOurMessage(); c.tryConfirm() }
    pump()
  }
  // Run until both settle (or the bound), ticking at the hook's 100 ms.
  const run = (boundMs) => {
    a.sendOurMessage(); b.sendOurMessage(); pump()
    while (t < boundMs && !((a.secret || a.aborted) && (b.secret || b.aborted))) step(100)
    return t
  }
  return { a, b, run, sent, pump, queue }
}

// --- backoff schedule ---------------------------------------------------------
check('backoff: 250 then 500, 1000, capped at 2000',
  [0, 1, 2, 3, 4, 9].map(resendDelay).join(',') === '250,500,1000,2000,2000,2000')

// --- the first copy of every ceremony message is lost --------------------------
{
  const r = rig({ fate: (_from, _p, n) => (n === 1 ? 'drop' : 'ok') })
  const ms = r.run(3000)
  check('first copies lost: both sides confirm', !!r.a.secret && !!r.b.secret, `after ${ms}ms`)
  check('first copies lost: same secret', r.a.secret === r.b.secret)
  check('first copies lost: well under 3s', ms < 3000, `${ms}ms`)
  console.log(`    (completed in ${ms}ms of relay time)`)
}

// --- only one element lost: the confirmation carries it -------------------------
{
  const r = rig({ fate: (from, p, n) => (from === 'a' && p.type === 'pake-msg' && n === 1 ? 'drop' : 'ok') })
  const ms = r.run(3000)
  check('element lost, confirm arrives first: no abort', !r.a.aborted && !r.b.aborted, `${r.a.aborted || r.b.aborted}`)
  check('element lost: completes', !!r.a.secret && r.a.secret === r.b.secret, `after ${ms}ms`)
}

// --- every message delivered twice --------------------------------------------
{
  const r = rig({ fate: () => 'dup' })
  r.run(3000)
  check('duplicates: both confirm, no abort', !!r.a.secret && !!r.b.secret && !r.a.aborted && !r.b.aborted)
  check('duplicates: one SPAKE2 finish per side', r.a.fake.finishes === 1 && r.b.fake.finishes === 1,
    `a=${r.a.fake.finishes} b=${r.b.fake.finishes}`)
  // A confirmed side that gets the peer's confirmation again answers it with
  // its same confirmation, and stays confirmed.
  const ours = r.sent.b.filter((p) => p.type === 'pake-confirm')[0]
  const theirs = r.sent.a.filter((p) => p.type === 'pake-confirm')[0]
  const before = r.sent.b.length
  const secret = r.b.secret
  r.b.onSignal(structuredClone(theirs))
  const reply = r.sent.b.slice(before)
  check('duplicate confirm is answered once, with the same confirmation',
    reply.length === 1 && JSON.stringify({ ...reply[0], answer: undefined }) === JSON.stringify(ours))
  check('the answer is marked, so a confirmed peer does not answer back', reply[0]?.answer === true)
  const sentByA = r.sent.a.length
  r.a.onSignal(structuredClone(reply[0]))
  check('an answer is never answered', r.sent.a.length === sentByA)
  check('duplicate confirm changes nothing', r.b.secret === secret && !r.b.aborted)
  // A copy that does not verify (an old link's) is not a second attempt.
  r.b.onSignal({ ...theirs, mac: btoa('garbage') })
  check('a non-verifying copy after confirming is ignored', r.b.secret === secret && !r.b.aborted)
}

// --- wrong code, with loss: re-sends are never another guess -------------------
{
  const r = rig({ pwB: 'brave-ottar', fate: (_from, _p, n) => (n === 1 ? 'drop' : 'ok') })
  r.run(3000)
  check('wrong code: nobody confirms', !r.a.secret && !r.b.secret)
  check('wrong code: refused', !!r.a.aborted || !!r.b.aborted)
  // Both sides end refused: the one whose check failed tells the other, which
  // ends with the wrong-code sentence instead of waiting out its deadline.
  check('wrong code: both sides end refused', !!r.a.aborted && !!r.b.aborted, `${r.a.aborted} / ${r.b.aborted}`)
  check('wrong code: one side ends on the peer\'s refusal', r.a.aborted === PEER_REFUSED || r.b.aborted === PEER_REFUSED)
  check('wrong code: one SPAKE2 finish per side', r.a.fake.finishes <= 1 && r.b.fake.finishes <= 1)
  const els = new Set([...r.sent.a.filter((p) => p.type !== 'pake-refused').map((p) => p.msg)])
  check('every copy carries the same element', els.size === 1)
  const after = r.sent.a.length + r.sent.b.length
  for (const c of [r.a, r.b]) for (let i = 0; i < 50; i++) c.tick()
  check('a refused or confirmed ceremony stops re-sending', r.sent.a.length + r.sent.b.length === after)
}

// --- either side may be the encapsulating one -----------------------------------
for (const aEncapsulates of [false, true]) {
  const r = rig({ aEncapsulates, fate: (_from, _p, n) => (n === 1 ? 'drop' : 'ok') })
  r.run(3000)
  check(`roles (a encapsulates=${aEncapsulates}): both confirm, same secret`, !!r.a.secret && r.a.secret === r.b.secret)
  const enc = aEncapsulates ? r.sent.a : r.sent.b
  const decs = aEncapsulates ? r.sent.b : r.sent.a
  check(`roles (a encapsulates=${aEncapsulates}): only the encapsulating side sends a ciphertext`,
    enc.some((p) => p.type === 'pake-confirm' && p.ct) && !decs.some((p) => p.ct))
  check(`roles (a encapsulates=${aEncapsulates}): every element carries a key`,
    [...r.sent.a, ...r.sent.b].filter((p) => p.type === 'pake-msg').every((p) => p.ek))
}

// --- a peer without the KEM exchange is refused ------------------------------
{
  const r = rig()
  r.a.sendOurMessage()
  r.b.onSignal({ type: 'pake-msg', v: 2, msg: btoa('el-old'), np: '314' })
  check('an older peer (v2) is refused with the update sentence', /update both devices/.test(r.b.aborted || ''), r.b.aborted)
}

// --- the link is replaced mid-ceremony (a same-room rejoin) ---------------------
// Both browsers were in one room with a link up, the claimer left and re-joined
// that room, and the ceremony moved to a fresh link with new fingerprints. A's
// confirmation made for the OLD link reaches B after B moved to the new one.
function relinkRig({ pwB = 'brave-otter', rememberOld = true } = {}) {
  let t = 0
  const now = () => t
  const queue = []
  const fps = { a: { mine: 'old-a', theirs: 'old-b' }, b: { mine: 'old-b', theirs: 'old-a' } }
  const closed = { a: [], b: [] }
  const mk = (name, pw) => {
    const c = new PakeCeremony({
      nameplate: '314', caps: ['transfer'], capsCanon: 'transfer', session: fakeSession(pw, name === 'a' ? 'el-2' : 'el-1'), now,
      getFingerprints: () => fps[name],
      getStaleFingerprints: () => (rememberOld ? closed[name] : []),
      sendSignal: (payload) => queue.push([name, payload]),
    })
    return c
  }
  const a = mk('a', 'brave-otter')
  const b = mk('b', pwB)
  const deliver = (n) => {
    for (let i = 0; i < n && queue.length; i++) {
      const [from, payload] = queue.shift()
      ;(from === 'a' ? b : a).onSignal(structuredClone(payload))
    }
  }
  // B's element (old link) reaches A; A (the encapsulating side, so it can
  // confirm first) derives the key and confirms for the OLD link.
  b.sendOurMessage()
  deliver(1)
  a.sendOurMessage()
  // B rejoins: its old link closes; A's element + old-link confirm are in flight.
  closed.b.unshift(fps.b)
  fps.b = null
  deliver(queue.length) // B absorbs A's element; A's confirm is stashed (no link)
  // A sees the leave + join: its old link closes too; the new link comes up.
  closed.a.unshift(fps.a)
  fps.a = { mine: 'new-a', theirs: 'new-b' }
  fps.b = { mine: 'new-b', theirs: 'new-a' }
  a.relinked(); b.relinked()
  for (let i = 0; i < 100 && !((a.secret || a.aborted) && (b.secret || b.aborted)); i++) {
    t += 100
    for (const c of [a, b]) { c.tick(); c.tryConfirm() }
    deliver(queue.length)
  }
  return { a, b, t }
}
{
  const r = relinkRig()
  check('relink: an old-link confirmation is not a wrong code', !r.a.aborted && !r.b.aborted, `${r.a.aborted || r.b.aborted}`)
  check('relink: both confirm on the new link', !!r.a.secret && r.a.secret === r.b.secret)
  check('relink: the stale copy was seen and ignored', r.b.staleConfirms >= 1, `stale=${r.b.staleConfirms}`)
  check('relink: done within a second of the new link', r.t <= 1000, `${r.t}ms`)
  // Without the old link remembered, the same sequence refuses the code: this
  // is the fault the browser gate saw ("That code didn't match").
  const bad = relinkRig({ rememberOld: false })
  check('relink: without the closed link it is refused (the gate fault)', !!bad.b.aborted)
  // A wrong code across the same relink is still refused.
  const wrong = relinkRig({ pwB: 'brave-ottar' })
  check('relink: a wrong code is still refused', !wrong.a.secret && !wrong.b.secret && (!!wrong.a.aborted || !!wrong.b.aborted))
}

// --- a refusal before K changes nothing (no peer could have checked yet) -----
{
  const r = rig({})
  r.a.onSignal({ type: 'pake-refused', v: PAKE_VERSION, np: r.a.nameplate })
  check('early: a refusal before K is ignored', !r.a.aborted)
}

// --- a settled ceremony ignores a late refusal ----------------------------------
{
  const r = rig({})
  r.run(3000)
  const before = r.a.secret
  check('settled: confirmed first', !!before)
  r.a.onSignal({ type: 'pake-refused', v: PAKE_VERSION, np: r.a.nameplate })
  r.a.onSignal({ type: 'pake-confirm', v: 2, np: r.a.nameplate, mac: 'x' })
  check('settled: a late refusal or old frame changes nothing', r.a.secret === before && !r.a.aborted)
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('PASS')
