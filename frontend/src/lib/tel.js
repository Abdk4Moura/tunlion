// Debugger-grade client telemetry (C24). Connection lifecycle ONLY, never
// file names, never contents. Events queue locally and flush via
// navigator.sendBeacon (survives page-hide/unload, exactly the moments we
// most need to observe) with a fetch-keepalive fallback.
//
// What it answers, per the live bug reports:
//   - when did this tab's session open / hide / refocus / die
//   - was the tab FROZEN (heartbeat gap) and for how long
//   - socket connect/disconnect/reconnect, with sid transitions
//   - pair-create round-trip (clicked -> code received, or never: the
//     zombie-socket smoking gun)
//   - per-peer status transitions with dwell times (connecting -> ready in
//     800ms, or connecting -> failed after 21s of lingering)
import { api } from './api.js'

// Connection diagnostics are on unless turned off (owner decision
// 2027-01-01, like the Google STUN server; the same default as the CLI's
// `tunlion set telemetry`). The choice lives in localStorage under this key:
// only the exact string '0' means off, and never set means on. Storage that
// cannot be read means on too (owner decision 2027-01-01); turning them off
// there still holds for the rest of the page's life.
export const TELEMETRY_KEY = 'tunlion.telemetry'

// A choice that storage could not keep, for this page only.
let offThisPage = false

/// The one decision: may this browser send connection diagnostics?
export function telemetryEnabled() {
  if (offThisPage) return false
  try {
    const store = globalThis.localStorage
    return !store || store.getItem(TELEMETRY_KEY) !== '0'
  } catch {
    return true
  }
}

/// Record the user's choice. Turning it off also drops anything queued.
/// Returns the effective state after the write.
export function setTelemetryEnabled(on) {
  try {
    if (on) globalThis.localStorage.removeItem(TELEMETRY_KEY)
    else globalThis.localStorage.setItem(TELEMETRY_KEY, '0')
    offThisPage = false
  } catch {
    offThisPage = !on
  }
  if (!telemetryEnabled()) Q.length = 0
  return telemetryEnabled()
}

const Q = []
let session = Math.random().toString(36).slice(2, 10)
let seq = 0

// ---- what a report may carry -----------------------------------------------
// PRIVACY.md: a report holds no device names, file names, keys or free text.
// Every event goes through `scrub` before it is queued, so a caller cannot
// send one by mistake: a field is kept only as a number, a boolean, null, a
// word from TEL_WORDS under a key in TEL_CODE_KEYS, a short hash of an id
// under a key in TEL_HASH_KEYS, or the user-agent string. A code field whose
// value is not a known word is sent as 'other'; any other string, and any
// key not listed, is dropped. Objects and arrays (the link-diagnostics send)
// are scrubbed the same way, field by field. The event's own name must be
// one of TEL_EVENTS.

/// Keys whose value is a fixed code.
export const TEL_CODE_KEYS = new Set([
  'to', 'from', 'route', 'kind', 'why', 'which', 'was', 'state', 'before', 'vis', 'visibility',
  'k', 'what', 'reason', 'localType', 'remoteType', 'protocol', 'relayProtocol', 'networkType',
  'dc', 'effectiveType', 'type',
])
/// Keys whose value is an id, sent as a short hash.
export const TEL_HASH_KEYS = new Set(['peer', 'uid', 'gen', 'session'])
/// Keys whose value is the browser's user-agent string.
export const TEL_UA_KEYS = new Set(['ua', 'userAgent'])
/// Every word a code field may carry.
export const TEL_WORDS = new Set([
  'other',
  // peer statuses
  'complete', 'connecting', 'declined', 'denied', 'failed', 'offered', 'paused', 'pending', 'ready',
  'refused', 'transferring',
  // routes
  'local', 'direct', 'relayed',
  // state-diverged kinds, version answers, pairing failures
  'transfer', 'trust', 'older', 'newer', 'no-signalling', 'timeout', 'setup-broken', 'send-failed',
  'old-peer', 'peer-refused', 'signalling',
  // RTCPeerConnection, ICE, gathering, signaling and data-channel states
  'new', 'connected', 'disconnected', 'closed', 'checking', 'completed', 'gathering', 'stable',
  'have-local-offer', 'have-remote-offer', 'have-local-pranswer', 'have-remote-pranswer', 'open',
  'closing', 'connect', 'disconnect',
  // page and network
  'visible', 'hidden', 'prerender', 'online', 'offline',
  // link-diagnostics kinds and actions
  'diag', 'makeLink', 'signal', 'ice', 'gather', 'signaling', 'conn-state', 'action', 'pty', 'pair',
  'stat', 'env', 'net', 'conn', 'pagehide', 'pageshow', 'start', 'restartIce', 'rebuild', 'keyed',
  'remote-close', 'close', 'reattach', 'attach', 'failActive',
  // why a link closed
  'remote-pc-rotated', 'unspecified', 'digest-drop', 'effect-cleanup', 'known-peer-left', 'link-rotated',
  'never-connected', 'peer-left', 'peer-version-refused', 'rebuild-replaces-old-link', 'refocus-revive',
  'room-switch', 'session-superseded', 'stall-escalate-relay', 'welcome-link-not-connected',
  // candidate pair
  'host', 'srflx', 'prflx', 'relay', 'udp', 'tcp', 'tls',
  // network information
  'wifi', 'cellular', 'ethernet', 'vpn', 'bluetooth', 'wimax', 'none', 'unknown', 'mixed',
  'slow-2g', '2g', '3g', '4g',
])
/// Every event a report may name; any other name is sent as 'other'.
export const TEL_EVENTS = new Set([
  'bfcache-restore', 'digest-adopt', 'digest-drop', 'frozen', 'hidden', 'keep-ack-declined',
  'keep-ack-ok', 'known-peer', 'linkdiag-chunk', 'linkdiag-header', 'link-rotated', 'pagehide',
  'pair-claim-queued', 'pair-create-blocked', 'pair-create-click', 'pair-create-downgrade',
  'pair-create-ok', 'pair-create-retry', 'pair-create-timeout', 'pair-create-wait-reconnect',
  'pair-keep-declined', 'pair-keep-offered', 'pair-keep-stored', 'pake-failed',
  'pake-keep-declined', 'pake-paired', 'pake-paired-stored', 'pake-peer-back',
  'pake-peer-left-grace', 'pake-refused', 'pake-refuse-v1-peer', 'pake-temporary',
  'pake-transfer-authed', 'peer-left-kept', 'peer-route', 'peer-status', 'peer-version',
  'peer-version-ignored', 'proof-fail', 'proof-ok', 'proof-rejected', 'proof-sent',
  'proof-unverifiable', 'refocus-revive', 'second-wind', 'self-renamed', 'self-renamed-other-tab',
  'session-closed-echo', 'session-open', 'session-superseded', 'signalling-setup-failed',
  'socket-down', 'socket-up', 'state-diverged', 'stuck-relay', 'sync', 'sync-ack', 'visible',
])
const KEY_SHAPE = /^[A-Za-z][A-Za-z0-9]{0,23}$/

/// A short, stable, non-reversible tag for an id (FNV-1a, 8 hex).
export function telHash(v) {
  let h = 0x811c9dc5
  for (const c of String(v)) h = Math.imul(h ^ c.codePointAt(0), 0x01000193) >>> 0
  return h.toString(16).padStart(8, '0')
}

/// One field's value as a report may carry it, or undefined to drop it.
function scrubValue(key, v, depth) {
  if (v === null || typeof v === 'boolean') return v
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined
  if (typeof v === 'string') {
    if (TEL_UA_KEYS.has(key)) return v.slice(0, 160)
    if (TEL_HASH_KEYS.has(key)) return telHash(v)
    if (TEL_CODE_KEYS.has(key)) return TEL_WORDS.has(v) ? v : 'other'
    return undefined
  }
  if (depth >= 4) return undefined
  if (Array.isArray(v)) return v.map((x) => scrubValue(key, x, depth + 1)).filter((x) => x !== undefined)
  if (typeof v === 'object') return scrub(v, depth + 1)
  return undefined
}

/// `data` as a report may carry it: see TEL_CODE_KEYS and friends. Pure.
export function scrub(data, depth = 0) {
  const out = {}
  for (const [key, v] of Object.entries(data || {})) {
    if (!KEY_SHAPE.test(key)) continue
    const x = scrubValue(key, v, depth)
    if (x !== undefined) out[key] = x
  }
  return out
}

export function tel(ev, data = {}) {
  if (!telemetryEnabled()) return
  Q.push({ ...scrub(data), ev: TEL_EVENTS.has(ev) ? ev : 'other', s: session, n: seq++, t: Date.now() })
  if (Q.length >= 20) flush()
}

export function flush() {
  if (!telemetryEnabled()) {
    Q.length = 0
    return
  }
  if (!Q.length) return
  const body = JSON.stringify(Q.splice(0, 50))
  try {
    if (navigator.sendBeacon && navigator.sendBeacon(api('/api/telemetry'), body)) return
  } catch {}
  fetch(api('/api/telemetry'), { method: 'POST', body, keepalive: true }).catch(() => {})
}

// ---- automatic lifecycle instrumentation (installed once) ----
let installed = false
export function installTel(uid) {
  if (installed) return
  installed = true
  tel('session-open', { uid, ua: navigator.userAgent.slice(0, 80), vis: document.visibilityState })

  // freeze detector: a 1s heartbeat; a gap means the tab was suspended,
  // the prime suspect for stale create-code and dead emits.
  let last = Date.now()
  setInterval(() => {
    const now = Date.now()
    if (now - last > 5000) tel('frozen', { gapMs: now - last })
    last = now
  }, 1000)

  let hiddenAt = 0
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      hiddenAt = Date.now()
      tel('hidden', {})
      flush() // beacon NOW; we may be about to die
    } else {
      tel('visible', { hiddenMs: hiddenAt ? Date.now() - hiddenAt : 0 })
      flush()
    }
  })
  window.addEventListener('pagehide', () => {
    tel('pagehide', {})
    flush()
  })
  setInterval(flush, 10000)
}

/// Track one peer's status dwell times: call on every transition.
const dwell = new Map() // peerId -> { status, since }
export function telPeer(id, status, extra = {}) {
  const prev = dwell.get(id)
  if (prev && prev.status === status) return
  if (prev) tel('peer-status', { peer: id.slice(-6), from: prev.status, to: status, dwellMs: Date.now() - prev.since, ...extra })
  else tel('peer-status', { peer: id.slice(-6), to: status, ...extra })
  dwell.set(id, { status, since: Date.now() })
  if (status === 'failed') flush() // the lingering-then-unreachable case
}
