// node frontend/src/net/app/__tests__/channelKex.test.mjs
//
// The browser's link key exchange on the REAL wasm module (the Rust core in
// crates/filament-pair/src/channel.rs): the shared vectors the CLI checks, two
// browser ends keying over an in-memory channel, and every refusal.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import initPake, * as api from '../../../pake/filament_pake.js'
import { ChannelKex, openSealed, KEX_DEADLINE_MS, LINK_VERSION } from '../channelKex.js'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))
await initPake({ module_or_path: readFileSync(here('../../../pake/filament_pake_bg.wasm')) })
const V = JSON.parse(readFileSync(here('../../../../../crates/filament-pair/vectors/channel_v2.json'), 'utf8'))

let ok = true
const check = (label, cond, detail = '') => {
  if (!cond) { console.log(`  !! ${label} ${detail}`); ok = false }
  else console.log(`  ${label}: OK`)
}
const hex = (u8) => Buffer.from(u8).toString('hex')
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'))

// ---- the shared vectors: the browser derives what the CLI derives ----------
{
  const o = api.ChannelOfferer.fromSeed(unhex(V.seed))
  check('offer matches the vector', hex(o.offer()) === V.offer)
  const a = api.channelAnswerWithCoins(unhex(V.offer), V.fp_offerer, V.fp_answerer, unhex(V.coins))
  check('answer matches the vector', hex(a.answer()) === V.answer)
  const ak = a.keys()
  const ok_ = o.finish(unhex(V.answer), V.fp_offerer, V.fp_answerer)
  check('link identity matches the vector', ok_.linkIdentity(V.fp_offerer) === V.link_identity_offerer)
  check('both ends hold the same identity', ak.linkIdentity(V.fp_offerer) === V.link_identity_offerer)
  const frame = unhex(V.frame)
  check('offerer seals as the CLI does', hex(ok_.sealControl(V.control)) === V.offerer_sealed[0] && hex(ok_.sealFrame(frame)) === V.offerer_sealed[1])
  check('answerer seals as the CLI does', hex(ak.sealControl(V.control)) === V.answerer_sealed[0] && hex(ak.sealFrame(frame)) === V.answerer_sealed[1])
  const c = openSealed(ak, unhex(V.offerer_sealed[0]).buffer, JSON.parse)
  check('the answerer opens the offerer\'s control', c.control?.type === 'ping')
  const f = openSealed(ok_, unhex(V.answerer_sealed[1]).buffer, JSON.parse)
  check('the offerer opens the answerer\'s frame', hex(new Uint8Array(f.frame)) === V.frame)
}

// ---- two ends over an in-memory channel ------------------------------------
// An open channel whose writes land in `push`.
function wireChannel(push) {
  const ch = new EventTarget()
  ch.readyState = 'open'
  ch.send = push
  return ch
}
function link({ offererApi = api, answererApi = api, fpsO, fpsA, now } = {}) {
  const wire = { toO: [], toA: [] }
  const out = { o: {}, a: {} }
  const timers = []
  const setTimer = (fn, ms) => { timers.push({ fn, ms }); return timers.length - 1 }
  const clearTimer = (i) => { if (timers[i]) timers[i].fn = null }
  const mk = (side, offerer, fps, a) => new ChannelKex({
    api: a, offerer, fps,
    channel: wireChannel((b) => (offerer ? wire.toA : wire.toO).push(b)),
    onKeyed: (k) => { out[side].keys = k },
    onRefused: (line) => { out[side].refused = line },
    setTimer, clearTimer,
  })
  const o = mk('o', true, fpsO || { mine: V.fp_offerer, theirs: V.fp_answerer }, offererApi)
  const a = mk('a', false, fpsA || { mine: V.fp_answerer, theirs: V.fp_offerer }, answererApi)
  const pump = () => {
    while (wire.toA.length || wire.toO.length) {
      if (wire.toA.length) { const m = wire.toA.shift(); a.onMessage(m.buffer ?? m) }
      if (wire.toO.length) { const m = wire.toO.shift(); o.onMessage(m.buffer ?? m) }
    }
  }
  return { o, a, out, wire, pump, timers }
}

{
  const L = link()
  L.o.start(); L.a.start(); L.pump()
  check('both ends keyed', !!L.out.o.keys && !!L.out.a.keys && !L.out.o.refused && !L.out.a.refused)
  const m = L.out.o.keys.sealControl(JSON.stringify({ type: 'hello' }))
  check('a sealed control crosses', openSealed(L.out.a.keys, m.buffer, JSON.parse).control.type === 'hello')
  const g = L.out.a.keys.sealFrame(new Uint8Array([0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 7]))
  check('a sealed frame crosses', new Uint8Array(openSealed(L.out.o.keys, g.buffer, JSON.parse).frame)[3] === 9)
  check('the deadline stands down once keyed', L.timers.every((t) => t.fn === null))
  let threw = false
  try { openSealed(L.out.a.keys, m.buffer, JSON.parse) } catch { threw = true }
  check('a replayed message is refused', threw)
}

// A man in the middle of DTLS shows each end another certificate: both key,
// but nothing one seals opens at the other.
{
  const L = link({ fpsA: { mine: 'SHA-256 EVIL', theirs: V.fp_offerer } })
  L.o.start(); L.a.start(); L.pump()
  let threw = false
  try { openSealed(L.out.a.keys, L.out.o.keys.sealControl('{}').buffer, JSON.parse) } catch { threw = true }
  check('different fingerprints, different keys', threw)
  check('and different link identities', L.out.o.keys.linkIdentity('X') !== L.out.a.keys.linkIdentity('X'))
}

// ---- refusals ---------------------------------------------------------------
const refusalLine = api.channelRefusalLine()
check('the refusal sentence names the exchange', /ML-KEM-768/.test(refusalLine) && /update both devices/.test(refusalLine))
{
  // A classical peer's first message is a control (text) or a plain frame.
  for (const [label, first] of [['text control', '{"type":"announce"}'], ['plain frame', new Uint8Array([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5]).buffer]]) {
    for (const offerer of [true, false]) {
      const L = link()
      const k = offerer ? L.o : L.a
      k.start()
      k.onMessage(first)
      const r = offerer ? L.out.o : L.out.a
      check(`a ${label} first is refused (${offerer ? 'offerer' : 'answerer'})`, r.refused === refusalLine && !r.keys)
      const sent = offerer ? L.wire.toA : L.wire.toO
      check(`  and nothing but the offer was sent (${offerer ? 'offerer' : 'answerer'})`, sent.length === (offerer ? 1 : 0) && (!offerer || sent[0][0] === 0x54))
    }
  }
}
{
  const L = link()
  L.a.start()
  const t = L.timers[0]
  check('the deadline is the CLI\'s', t.ms === KEX_DEADLINE_MS && KEX_DEADLINE_MS === 20000)
  t.fn()
  check('a silent peer is refused at the deadline', /did not answer/.test(L.out.a.refused || ''))
  L.a.onMessage(new Uint8Array(10).buffer)
  check('  and a late message changes nothing', !L.out.a.keys)
}
{
  const L = link()
  L.o.start()
  const offer = L.wire.toA.shift()
  const v1 = new Uint8Array(offer); v1[4] = 1
  L.a.start(); L.a.onMessage(v1.buffer)
  check('another version is refused and named', /version 1 of the link key exchange, this one runs 2/.test(L.out.a.refused || ''))
}

// A browser's setTimeout throws "Illegal invocation" when called as a method
// of another object; node's does not. The exchange must call its timers as
// plain functions, or the offerer never sends its offer.
{
  const strictTimer = function (fn, ms) {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
    return 7
  }
  const strictClear = function () {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
  }
  const sent = []
  const k = new ChannelKex({
    api, offerer: true, fps: { mine: V.fp_offerer, theirs: V.fp_answerer },
    channel: wireChannel((b) => sent.push(b)), onKeyed: () => {}, onRefused: () => {},
    setTimer: strictTimer, clearTimer: strictClear,
  })
  let threw = null
  try { k.start() } catch (e) { threw = e }
  check('timers are called the way a browser allows', threw === null, String(threw))
  check('  and the offer goes out', sent.length === 1 && sent[0][0] === 0x54)
  k.cancel()
}

// ---- the exchange follows the channel's real state --------------------------
// A DataChannel as a browser has it: send() throws unless the channel is open,
// and open/close arrive as events.
class FakeChannel extends EventTarget {
  constructor(readyState) { super(); this.readyState = readyState; this.sent = [] }
  send(b) {
    if (this.readyState !== 'open') throw new DOMException("Failed to execute 'send' on 'RTCDataChannel': RTCDataChannel.readyState is not 'open'", 'InvalidStateError')
    this.sent.push(b)
  }
  open() { this.readyState = 'open'; this.dispatchEvent(new Event('open')) }
  close() { this.readyState = 'closed'; this.dispatchEvent(new Event('close')) }
}
const CLOSED = /the channel closed during the ML-KEM-768 link key exchange/
function onChannel(channel, offerer) {
  const out = {}
  const k = new ChannelKex({
    api, offerer, channel,
    fps: offerer ? { mine: V.fp_offerer, theirs: V.fp_answerer } : { mine: V.fp_answerer, theirs: V.fp_offerer },
    onKeyed: (keys) => { out.keys = keys },
    onRefused: (line) => { out.refused = line },
    setTimer: () => 1, clearTimer: () => {},
  })
  // A throw out of the exchange is what the link reported as its refusal.
  const guard = (fn) => (...a) => { try { return fn(...a) } catch (e) { out.threw = String(e?.message ?? e); out.refused ??= out.threw } }
  return { k: { start: guard(() => k.start()), onMessage: guard((m) => k.onMessage(m)), cancel: () => k.cancel() }, out }
}
{
  // Started before the channel opened: the offer waits for open.
  const ch = new FakeChannel('connecting')
  const { k, out } = onChannel(ch, true)
  k.start()
  check('an offer waits for the channel to open', ch.sent.length === 0 && !out.refused, out.refused || '')
  ch.open()
  check('  and goes out when it opens', ch.sent.length === 1 && ch.sent[0][0] === 0x54 && !out.refused, out.refused || '')
  k.cancel()
}
{
  // The channel closes before the answer goes out: a clear refusal, no keys,
  // and not the browser's send() exception.
  const och = new FakeChannel('open')
  const o = onChannel(och, true)
  o.k.start()
  const ach = new FakeChannel('open')
  const a = onChannel(ach, false)
  a.k.start()
  ach.readyState = 'closing'
  a.k.onMessage(och.sent[0].buffer ?? och.sent[0])
  check('an answer on a closing channel refuses with the reason', CLOSED.test(a.out.refused || '') && !a.out.keys, a.out.refused || '')
}
{
  // The channel closes mid-exchange: the exchange ends at once with the
  // reason, without waiting out its deadline, and a late message is ignored.
  const ch = new FakeChannel('open')
  const { k, out } = onChannel(ch, true)
  k.start()
  ch.close()
  check('a channel that closes mid-exchange refuses with the reason', CLOSED.test(out.refused || '') && !out.keys, out.refused || '')
  const first = out.refused
  k.onMessage(new Uint8Array(10).buffer)
  check('  and nothing after it changes the verdict', out.refused === first && !out.keys)
}
{
  // An answer due before open waits, and the link keys only once it is sent.
  const och = new FakeChannel('open')
  const o = onChannel(och, true)
  o.k.start()
  const ach = new FakeChannel('connecting')
  const a = onChannel(ach, false)
  a.k.start()
  a.k.onMessage(och.sent[0].buffer ?? och.sent[0])
  check('an answer due before open waits, unkeyed', ach.sent.length === 0 && !a.out.keys && !a.out.refused, a.out.refused || '')
  ach.open()
  check('  and on open it goes out, then the link keys', ach.sent.length === 1 && !!a.out.keys && !a.out.refused, a.out.refused || '')
}
{
  // Closed before it ever opened: the waiting offer is never sent.
  const ch = new FakeChannel('connecting')
  const { k, out } = onChannel(ch, true)
  k.start()
  ch.close()
  check('a channel that closes before opening refuses with the reason', CLOSED.test(out.refused || '') && ch.sent.length === 0, out.refused || '')
}

// The description's link version is the exchange's: the version byte of the
// shared vectors' offer (the CLI refuses a description of another).
check('the description names the exchange version', LINK_VERSION === parseInt(V.offer.slice(8, 10), 16))

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('channel key exchange (browser): all checks pass')
