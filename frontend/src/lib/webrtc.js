// PeerLink: one live connection to one remote peer.
//
// Owns an RTCPeerConnection + a single RTCDataChannel and moves files across it
// in chunks. The signalling server never sees file contents, it only relayed
// the SDP/ICE that got us here. Control messages are JSON strings; file chunks are ArrayBuffers.
//
// Transfer lifecycle (both directions surfaced to the UI via onTransfer):
//   offered      -> receiver has been told a file is coming, not yet accepted
//   transferring -> bytes are moving (progress 0..1)
//   complete     -> done; a receive transfer also carries { url, blob }
//   declined     -> receiver said no
//   failed       -> connection/transfer error
import { log } from './log.js'
import { ChannelKex, openSealed, KEX_DEADLINE_MS } from '../net/app/channelKex.js'
import * as linkdiag from './linkdiag.js'
import { respondToChallenge } from './deviceKey.js'
import { HEARTBEAT_LABEL, HEARTBEAT_CAPABILITY, HeartbeatLane } from './heartbeatLane.js'
// PROTOCOL codec layer: message-type registry + binary framing + control codec.
// Extracted from this file so the wire format is one pure, node-testable module
// (net/protocol/wire.js) that stays byte-identical to the CLI (CONTRACT.md).
// CTRL is the message registry (re-exported as MSG; it additionally carries the
// caps/pty-*/l2-close strings that some inline literals below still use).
import { decideRemotePc } from '../net/app/recovery.js'
import {
  MSG as CTRL,
  frame as wireFrame,
  parseFrame as wireParseFrame,
  isCloseFrame,
  highHalfSid,
  encodeControl,
  decodeControl,
  ptyOpenMsg,
} from '../net/protocol/wire.js'
// PROTOCOL transfer layer: the file-offer/accept/end/delivery-ack ceremony's
// message vocabulary + pure decisions, extracted from this file. PeerLink keeps
// the state/IO/timers and delegates the protocol decisions here (CONTRACT.md
// frozen). decideAckFallback now lives there too; re-exported below to keep the
// frozen export surface of this module.
import {
  offerMsg,
  acceptMsg,
  declineMsg,
  endMsg,
  deliveryAckMsg,
  decideOnOffer,
  decideAfterVerify,
  placeChunk,
  decideOnEnd,
  decideAckFallback,
  sendsToResume,
} from '../net/protocol/transfer.js'
export { decideAckFallback }
// RESILIENCE layer: the timer-owning idle-shell (PTY) liveness controller.
import { LivenessController } from '../net/resilience/livenessController.js'
// RESILIENCE layer: the timer-owning in-flight stall controller (state + ladder).
import { StallController } from '../net/resilience/stallController.js'
// RESILIENCE layer: the timer-owning delivery-ack fallback (no-ack window + peer-acks memory).
import { AckFallbackController } from '../net/resilience/ackFallback.js'
// RESILIENCE layer: the timer-owning relay→direct upgrade prober.
import { UpgradeProber } from '../net/resilience/upgradeProber.js'

const rlog = log.scope('rtc')

// ICE candidate flush bounds: a candidate whose ufrag generation has been
// retired by a newer remote description is pruned, and a permanently
// failing candidate is dropped after a bounded number of attempts.
const MAX_CANDIDATE_ATTEMPTS = 3
function ufragOfSdp(sdp) {
  const m = /a=ice-ufrag:(\S+)/.exec(sdp || '')
  return m ? m[1] : null
}
function candidateUfrag(c) {
  if (c?.usernameFragment) return c.usernameFragment
  const m = /ufrag (\S+)/.exec(c?.candidate || '')
  return m ? m[1] : null
}

// P4: bound the whole-file re-fetch so a genuinely-corrupt payload fails CLEANLY
// instead of looping forever; the partial is kept, the transfer stays resumable.
const MAX_VERIFY_FAILS = 2
// P4: the window we wait for a genuine delivery-ack after CTRL.END + drain. If it
// elapses with no ack we do NOT complete (silent data-loss bug): we re-probe once
// (re-send END to prompt a lost ack) and, failing that, end honestly as
// unconfirmed/failed (resumable). See decideAckFallback + the _ackTimers logic.
const ACK_FALLBACK_MS = 30000
// P4: after the first window with no ack, re-send CTRL.END once and wait this much
// longer for a (possibly lost) ack before giving up. Short: the ack is a tiny
// control message, if the link is healthy it returns fast.
const ACK_REPROBE_MS = 5000


// P4 test shims, INERT unless a `?test=` query flag (persisted to localStorage)
// is set, so they ship in the bundle with zero effect on real users. They exist
// only to drive the deterministic browser↔CLI integrity e2e:
//   ?test=fixedid    -> mint a deterministic transfer id so the CLI's
//                       TUNLION_TEST_CORRUPT_RECV=<id> hook can target it.
//   ?test=trunconce  -> on the RECEIVER, drop the final chunk before file-end
//                       exactly once, inducing a truncated receive so the
//                       whole-file verify + re-request path is exercised live.
//   ?test=freeze     -> P0: after FREEZE_AFTER_BYTES on a transfer, make
//                       _streamFile's channel.send a no-op for THAT transfer
//                       once (one-shot) while the channel stays open, a
//                       faithful NAT-rebind black-hole that drives the in-flight
//                       stall watchdog + correction ladder. Mirrors the Rust
//                       client's TUNLION_TEST_FREEZE_AFTER_BYTES. Inert for
//                       real users (TEST.freeze is false).
//   ?test=freezepersist -> P5: like ?test=freeze but PERSISTENT, EVERY
//                       _streamFile run (not just the first) black-holes after
//                       FREEZE_AFTER_BYTES, so a relayOnly link rebuilt on stall
//                       (P1) STAYS the carrying path: the relay is a one-way
//                       trapdoor we then escape. Lifted for any send begun after
//                       `?healafter=<ms>` (the network "heals") so the P5 upgrade
//                       prober's re-probe can re-detect a direct route and the
//                       verify-before-commit path runs live. Mirrors the Rust
//                       TUNLION_TEST_FREEZE_PERSIST + TUNLION_TEST_DIRECT_UNBLOCK_MS.
//                       Inert for real users.
function _testFlags() {
  try {
    const q = new URLSearchParams(window.location.search).get('test')
    if (q != null) localStorage.setItem('tunlionTest', q)
    return (q ?? localStorage.getItem('tunlionTest') ?? '').split(',').filter(Boolean)
  } catch {
    return []
  }
}
//   ?test=freezepty -> M1: black-hole the INTERACTIVE (PTY) data path while
//                       keeping the channel open + the pc 'connected', a faithful
//                       NAT-rebind on an idle shell link (no file transfer in
//                       flight). sendPtyInput becomes a no-op once a PTY is open,
//                       so no bytes leave AND, crucially, the selected candidate
//                       pair stops receiving ICE consent responses are NOT
//                       affected by app traffic, so to exercise M1 honestly the
//                       seam ALSO stops counting consent progress via
//                       `_testPtyFrozen` (see _checkPtyLiveness). This drives the
//                       getStats-based interactive-link dead-detector (M1), the
//                       fast shell grace (M2), and the fast relay escalation (M6)
//                       with no file transfer present. Inert for real users.
const TEST = (() => {
  const f = _testFlags()
  return {
    fixedId: f.includes('fixedid'),
    truncOnce: f.includes('trunconce'),
    freeze: f.includes('freeze'),
    freezePersist: f.includes('freezepersist'),
    freezePty: f.includes('freezepty'),
  }
})()
// P5 test knob: ms after page load before the persistent freeze "heals" (the
// network recovers and a direct path becomes possible). Mirrors the Rust
// TUNLION_TEST_DIRECT_UNBLOCK_MS. Only meaningful with ?test=freezepersist.
const HEAL_AFTER_MS = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('healafter') || '', 10)
    return Number.isFinite(v) && v >= 0 ? v : Infinity
  } catch {
    return Infinity
  }
})()
const _bootAt = (() => {
  try {
    return performance.now()
  } catch {
    return Date.now()
  }
})()

// P0 test knob: bytes a frozen transfer is allowed to send before the data path
// goes dark (mirrors TUNLION_TEST_FREEZE_AFTER_BYTES). Overridable via
// ?freezeafter=<bytes>; defaults to a value a multi-chunk file crosses quickly.
const FREEZE_AFTER_BYTES = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('freezeafter') || '', 10)
    return Number.isFinite(v) && v > 0 ? v : 700000
  } catch {
    return 700000
  }
})()

// P0 (GAP-1): the in-flight STALL watchdog. We tick every STALL_TICK_MS and, if
// a transfer is `transferring` over an OPEN channel yet no bytes have moved (and
// the SCTP send buffer isn't draining) for >= STALL_MS, the data path has gone
// dark (NAT-rebind black-hole / path death) even though the channel reports
// `open` and the pc stays `connected`. Mirrors the Rust client's idle_ms()
// watchdog (STALL_MS_DEFAULT=6000, cli/src/net.rs:55). The threshold is on TIME
// SINCE THE LAST BYTE, never throughput, so a slow-but-moving link never trips.
const STALL_TICK_MS = 2000
// Override STALL_MS via ?stallms=<ms> for the A/B baseline (huge => the watchdog
// is effectively off and a freeze must HANG), mirroring TUNLION_STALL_MS.
const STALL_MS = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('stallms') || '', 10)
    return Number.isFinite(v) && v > 0 ? v : 6000
  } catch {
    return 6000
  }
})()
// Ladder ceiling (mirror Rust STALL_MAX_REPAIRS' intent): rungs a→c, then fail
// clean through _failActive (paused/resumable, never silently dead).
const MAX_STALL_ATTEMPTS = 3

// M1 (mobile): the IDLE INTERACTIVE-LINK dead-detector. P0's _checkStall is gated
// on an active file transfer, so a SHELL link that gets black-holed (NAT rebind on
// a cellular handoff) while idle is invisible to it, the only thing that finally
// notices is the browser's native ICE consent timeout (~30s), which is far too
// slow for an interactive terminal. M1 closes that gap WITHOUT needing a file
// transfer and WITHOUT an app-layer pong: it polls pc.getStats() for the selected
// candidate pair and watches a liveness signal that advances ONLY while the path
// is alive. We use ICE CONSENT progress (`responsesReceived`, with
// `lastPacketReceivedTimestamp` / `bytesReceived` as fallbacks) because the
// browser sends STUN consent checks ~every 5s on a connected pair and the peer
// answers them: that counter keeps climbing on a HEALTHY idle link (so we do NOT
// false-positive on an idle-but-alive terminal) and FREEZES the instant the path
// dies. App bytes would be the wrong signal (a genuinely idle shell sends none).
// The window is generous enough to clear the ~5s consent cadence plus jitter.
const PTY_LIVENESS_WINDOW_MS = 8000
// Poll cadence is the existing 2s stall tick (we piggy-back on _stallTimer), so a
// dead idle shell is caught in ~PTY_LIVENESS_WINDOW_MS + one tick (~8-10s) vs the
// ~30s native consent timeout, fast enough for an interactive link to feel alive.

// P5 (GAP-6): the relay→direct UPGRADE prober. P1 makes a stalled direct path
// fall to the TURN relay, but that's a ONE-WAY TRAPDOOR: once on relay the link
// STAYS on relay even after the network heals and direct would work again. P5
// fixes that: while serving on relay, periodically restartIce() on the SAME PC
// (the data channel SURVIVES an ICE restart, non-disruptive) and re-detect the
// route; if a direct candidate-pair wins re-nomination AND holds (verify-before-
// commit), commit to direct and release the relay. "Relay is a way-station, not
// a destination." Mirrors the Rust upgrade prober (cli/src/net.rs).
//
// Cadence: eager FIRST probe (the cause is often a transient hiccup that heals in
// seconds), then each failed probe backs off toward a calm STEADY cap so a
// symmetric-NAT peer that will NEVER get direct isn't hammered (CPU/battery).
const UPGRADE_FIRST_MS = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('upgradefirstms') || '', 10)
    return Number.isFinite(v) && v > 0 ? v : 5000
  } catch {
    return 5000
  }
})()
const UPGRADE_STEADY_MS = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('upgradesteadyms') || '', 10)
    return Number.isFinite(v) && v > 0 ? v : 25000
  } catch {
    return 25000
  }
})()
// VERIFY-before-commit window: once re-detection reports a non-relay route, it
// must READ non-relay AND keep moving bytes continuously for this long before we
// cut over. Prevents thrash on a flaky direct path that wins re-nomination then
// immediately re-stalls (the mandatory no-flap guard).
const UPGRADE_VERIFY_MS = (() => {
  try {
    const v = parseInt(new URLSearchParams(window.location.search).get('upgradeverifyms') || '', 10)
    return Number.isFinite(v) && v > 0 ? v : 2500
  } catch {
    return 2500
  }
})()

let _tid = 0
const nextTransferId = () =>
  TEST.fixedId ? `webtest-${++_tid}` : `t${++_tid}_${Math.random().toString(36).slice(2, 7)}`

// Content identity for resume (docs/cli-resilience.md C7): sha256 over the
// first 256 KiB, carried in file-offer. Disk-based receivers (the CLI) use it
// to reject a different file wearing the same name + size before offsetting
// into it. Returns null where crypto.subtle is unavailable (insecure origins);
// receivers then fall back to size-only matching.
const HEAD_BYTES = 256 * 1024
async function headHash(file) {
  try {
    const buf = await file.slice(0, Math.min(HEAD_BYTES, file.size)).arrayBuffer()
    const digest = await crypto.subtle.digest('SHA-256', buf)
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return null
  }
}

// P4 (whole-file integrity): hex sha256 over the WHOLE file, carried in the
// file-offer alongside `head`. The receiver recomputes it over every byte it
// received and only declares the transfer done (and acks it) on a match, so a
// silently-truncated/corrupt receive (the 7 KB stub class) is caught. Wire-
// compatible with the Rust client's offer `full` field. Web Crypto has no
// incremental digest, so we hash the whole buffer for the common case and fall
// back to slice-accumulation above a threshold to bound peak memory. Returns
// null where crypto.subtle is unavailable (insecure origin), receivers then
// degrade to size-only acceptance, exactly like headHash.
const FULL_DIRECT_MAX = 64 * 1024 * 1024 // hash in one shot below this
const FULL_SLICE = 8 * 1024 * 1024 // slice size above it
async function fullHash(file) {
  try {
    if (!crypto?.subtle) return null
    let bytes
    if (file.size <= FULL_DIRECT_MAX) {
      bytes = new Uint8Array(await file.arrayBuffer())
    } else {
      // Web Crypto can't update incrementally; concatenate slices into one
      // buffer (bounded read pressure, we never hold two full copies of a
      // slice). Peak is the file size in one contiguous buffer, which the
      // single-shot path would also need, so this only caps per-read memory.
      bytes = new Uint8Array(file.size)
      let off = 0
      while (off < file.size) {
        const end = Math.min(off + FULL_SLICE, file.size)
        const part = new Uint8Array(await file.slice(off, end).arrayBuffer())
        bytes.set(part, off)
        off = end
      }
    }
    const digest = await crypto.subtle.digest('SHA-256', bytes)
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return null
  }
}

// P4: hex sha256 over an assembled Blob (the received bytes), to compare against
// the offered `full`. Same null-on-insecure-origin degradation as fullHash.
async function blobHash(blob) {
  try {
    if (!crypto?.subtle) return null
    const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer())
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return null
  }
}

// Deterministic negotiation roles: compare the same (uid, session-id) tuple on
// both sides. UIDs must be ASCII because Rust and JS order non-ASCII strings
// differently. Session IDs must differ whenever UIDs tie.
export function politeRole({ myUid, peerUid, myId, peerId }) {
  if (myUid == null || peerUid == null || myId == null || peerId == null) {
    throw new Error('politeRole requires peer and local UIDs and session IDs')
  }
  if (!/^[\x00-\x7F]*$/.test(myUid) || !/^[\x00-\x7F]*$/.test(peerUid)) {
    throw new Error('politeRole requires ASCII UIDs')
  }
  if (myUid === peerUid && myId === peerId) {
    throw new Error(`politeRole identity tuple collision: uid=${myUid} sid=${myId}`)
  }
  return myUid > peerUid || (myUid === peerUid && myId > peerId)
}

// Phase-1 compatibility only. Mixed-version peers can still disagree here;
// this path is measured and must be removed in phase 2.
export function legacyPoliteRole({ myUid, peerUid, myId, peerId }) {
  console.warn('politeRole: legacy path', { peerPresent: true, uidAvailable: peerUid != null, myId, peerId })
  if (myUid && peerUid && myUid !== peerUid) return myUid > peerUid
  if (myId && peerId) return myId > peerId
  return true
}

// A browser has no direct-QUIC rung: the native clients race an authenticated
// QUIC dial before falling back to WebRTC, and a browser can never answer that
// transport-offer. Without a hint a direct-first CLI spends its whole direct
// budget (plus the fallback tick) waiting before it even sends an SDP answer,
// which is the web client's "connecting" stall. Send `direct:false` as the
// FIRST signal of every link, BEFORE any offer/candidate, so the CLI can skip
// that ladder for this peer while keeping direct-first for CLI peers. Old CLIs
// ignore an unknown signal type, so this is a pure latency hint, not a protocol
// dependency (identity/PAKE still gate trust).
//
// `client:"browser"` is the explicit device-kind marker. It lets a CLI explain
// a completed pairing correctly (a browser pairs for files and shell; it has no
// device key and cannot join a fleet). It is advisory UX only: it never admits
// a device, and only the CLI's PAKE partner's hint is considered. `direct:false`
// alone is NOT kind evidence, because a native peer may run without direct.
export function transportHint(uid) {
  // `name` is deliberately absent: PeerLink.name is the REMOTE peer's name, and
  // an unauthenticated hint must not be able to write a display name (or uid)
  // into the receiver's roster before pair-proof/PAKE resolves identity. The
  // uid is used only for the symmetric politeness election; `direct:false` and
  // the kind marker are the only durable facts.
  return { type: 'transport-hint', v: 1, direct: false, client: 'browser', uid: uid || null }
}


export class PeerLink {
  /**
   * @param {object}  o
   * @param {string}  o.id          remote peer id
   * @param {string}  o.name        remote display name
   * @param {Array}   o.iceServers  RTCIceServer[]
   * @param {number}  o.chunkSize
   * @param {boolean} o.initiator   true if WE create the offer + data channel
   * @param {(data:any)=>void}      o.sendSignal  relay signaling to this peer
   * @param {(status:string)=>void} o.onStatus    'connecting'|'ready'|'failed'
   * @param {(t:object)=>void}      o.onTransfer  transfer state changed
   */
  constructor({ id, name, iceServers, relayOnly, chunkSize, polite, myUid, peerUid, stores, sendSignal, loadKex, onStatus, onRefused, onTransfer, onRoute, onChannelOpen, onStuck, onStall, watchdogMs, onPairKeep, onPairKeepAck, onPairProof, onPairProofAck, onPeerStateDiverged, onPtyData, onPtyClose, onPtyReady, onCaps, onVersion, onClose, onRotated }) {
    this.id = id
    this.myUid = myUid
    this.name = name
    this.chunkSize = chunkSize || 64 * 1024
    this.sendSignal = sendSignal
    this.onStatus = onStatus || (() => {})
    this.onTransfer = onTransfer || (() => {})
    this.onRoute = onRoute || (() => {})
    this.onChannelOpen = onChannelOpen || (() => {})
    // P0: escalation hook fired at rung (c) when an in-flight stall persists past
    // the in-place repair ladder. P1 wires this to the relay-preferred rebuild +
    // the amber UI; until then it's a no-op (the ladder still fails clean via
    // _failActive on exhaustion, partials preserved).
    this.onStall = onStall || (() => {})
    this.onPairKeep = onPairKeep || (() => {}) // C12: peer handed us a pair secret
    this.onPairKeepAck = onPairKeepAck || (() => {}) // C27: peer answered our remember offer
    this.onPairProof = onPairProof || (() => {}) // C20: peer claims to be a known device
    this.onPairProofAck = onPairProofAck || (() => {}) // C27: peer judged our proof
    this.onPeerStateDiverged = onPeerStateDiverged || (() => {}) // C30 ph3: one-sided belief detected
    // web-shell: the Terminal component reassigns these directly on the link.
    this.onPtyData = onPtyData || (() => {}) // raw PTY bytes (Uint8Array) from the peer
    this.onPtyClose = onPtyClose || (() => {}) // shell exited / stream closed
    this.onPtyReady = onPtyReady || (() => {}) // pty-open-ack arrived
    this.onCaps = onCaps || (() => {}) // peer announced capabilities (e.g. shell)
    // The peer runs another tunlion version ('older' | 'newer'): its identity
    // challenge asked for a proof this page does not make. Nothing was sent.
    this.onVersion = onVersion || (() => {})
    this.onClose = onClose || (() => {}) // closed: gets this link's identities (or null)
    this.onRotated = onRotated || (() => {}) // the peer answered from a rebuilt peer connection
    // The link key exchange refused this link: gets the sentence to show.
    this.onRefused = onRefused || (() => {})
    // Loads the link key exchange's wasm bindings (pairing.js channelKexApi).
    // Without one no channel can be keyed, so every link is refused.
    this.loadKex = loadKex || (() => Promise.reject(new Error('no link key exchange module')))
    this._keys = null // the wasm ChannelKeys once the link key exchange keyed the channel
    this._kex = null
    this._refusal = null
    this.peerShell = false // does the peer offer a web-shell? (set by a 'caps' msg)
    // Temporary access (net/app/temporaryAccess.js TemporaryGuest), set once a
    // temporary code's PAKE confirmed. The host's session accepts only its
    // own vocabulary, so this link then sends nothing else: no state, away or
    // pty-close frames, and the shell opens through the agreement.
    this.temporary = null
    this.temporaryMode = false // set as soon as the code turns out to be temporary
    this._ptySid = null
    this._ptySession = null // stable PTY session id, reused across reconnects (#4)
    this.route = null // 'local' | 'direct' | 'relayed'

    // Resume support: a stable per-tab identity for the remote peer, plus
    // hook-owned stores that OUTLIVE this link, partial receive buffers and
    // unfinished outgoing files survive a drop and resume on the next link.
    this.peerUid = peerUid || null
    this.stores = stores || { partials: new Map(), outgoing: new Map() }

    // Perfect negotiation (docs/resilience.md RED-1): exactly one peer per pair
    // is "impolite" and owns the offer; the polite peer yields on a glare.
    this.polite = polite
    this._makingOffer = false
    this._ignoreOffer = false
    this._signalQ = Promise.resolve() // per-peer FIFO: an offer lands before its candidates
    // This peer connection's tag on every description and candidate, and the
    // remote's (see decideRemotePc): a peer that rebuilt its connection is
    // told apart from one renegotiating the same one.
    this.pcTag = 1 + Math.floor(Math.random() * 2 ** 52)
    this._remotePc = null
    this._pendingCandidates = [] // candidates that arrived before the remote description
    this._remoteUfrag = null // ufrag of the currently applied remote description
    this._retiredUfrags = new Set() // ufrags rotated past by a newer remote description
    this._candidateTries = new WeakMap() // candidate -> failed add attempts
    this._flushChain = null // single-flight chain serializing candidate flushes

    this.transfers = new Map() // id -> transfer state (mirrored to the UI)
    this._outgoingFiles = new Map() // id -> { file, sid } streaming on THIS link
    this._incomingBySid = new Map() // sid -> transferId (chunk routing, #4)
    this._nextSid = 1 // channel-local stream id assigned per transfer
    this._drainWaiters = [] // backpressure waiters fed by one shared onbufferedamountlow
    this._closed = false // guards late callbacks after teardown (#3)
    this._dcTimer = null // grace timer for transient 'disconnected' (#6)

    // P0 (GAP-1): in-flight bytes-moved liveness. `_bytesMoved` counts FILE
    // bytes sent + received on this link (PTY bytes excluded, file-transfer
    // liveness only). The watchdog compares it (and the SCTP send buffer level)
    // against the last tick's snapshot to tell "data wedged, link alive" (→ the
    // correction ladder) from a slow-but-moving link (→ no action).
    this._bytesMoved = 0
    // RESILIENCE: the in-flight stall watchdog state + ladder live in a
    // controller (idle clock, episode latch, moved/buffered snapshots). PeerLink
    // keeps the 2s interval below (it also ticks PTY liveness) and delegates.
    this._stall = new StallController(this, { stallMs: STALL_MS, tickMs: STALL_TICK_MS })
    this._stallTimer = null // the watchdog interval (armed on channel open)
    // RESILIENCE: the P4 delivery-ack fallback (per-transfer no-ack windows +
    // the "this peer acks" memory).
    this._ack = new AckFallbackController(this, { fallbackMs: ACK_FALLBACK_MS, reprobeMs: ACK_REPROBE_MS })

    // M1 (mobile): idle-interactive-link liveness lives in a timer-owning
    // controller (consent read + dead clock + recovery ladder). PeerLink ticks it
    // from the shared 2s interval below and resets it on channel-open / teardown.
    this._liveness = new LivenessController(this, {
      windowMs: PTY_LIVENESS_WINDOW_MS,
      tickMs: STALL_TICK_MS,
      freezePtyTest: TEST.freezePty,
    })

    // P5 (GAP-6): the relay→direct upgrade prober (timer-owning controller).
    // Armed when the route becomes 'relayed' (_detectRoute), disarmed on
    // direct/local / close. Owns its backoff timer, cadence, and verify latch.
    this._upgrade = new UpgradeProber(this, {
      firstMs: UPGRADE_FIRST_MS,
      steadyMs: UPGRADE_STEADY_MS,
      verifyMs: UPGRADE_VERIFY_MS,
    })

    // P1 (GAP-4): when this link is rebuilt relay-preferred after a chronically
    // stalled direct/STUN path, force EVERY ICE candidate through the TURN relay
    // (`iceTransportPolicy:'relay'`), the same auto-relay the Rust client takes
    // at ladder exhaustion. The amber RELAY UI then lights itself off the normal
    // `_detectRoute()`→onRoute('relayed') path; P5 later upgrades back to direct.
    this.relayOnly = !!relayOnly
    // Transport hint FIRST (before the RTCPeerConnection and therefore before
    // any offer/candidate): tell a direct-first CLI not to wait out its direct
    // budget for a peer that cannot speak QUIC. Sent synchronously so it is
    // ordered ahead of every SDP on the same signaling socket.
    try {
      this.sendSignal(transportHint(this.myUid))
    } catch (err) {
      rlog.debug('transport hint failed', this.id.slice(-6), err)
    }
    this.pc = new RTCPeerConnection({
      iceServers,
      // Pre-gather a candidate so the srflx/relay path is ready the moment the
      // offer is built, instead of gathering from cold afterward — shaves a beat
      // off first connect on a high-RTT link. (Trickle already sends each
      // candidate as it arrives; this just starts the gather earlier.)
      iceCandidatePoolSize: 1,
      ...(this.relayOnly ? { iceTransportPolicy: 'relay' } : {}),
    })
    // Link-diagnostics (telemetry capture): a per-link getStats sampler that
    // records the selected candidate pair (route + candidate types), periodic
    // compact deltas (RTT, bytes/packets advancing, ICE consent advancing), and
    // a 'pair' event whenever the selected pair id changes (the NAT-rebind
    // smoking gun). It reads the live pc + identity each tick. start()/stop()
    // ride the channel-open / fail / close lifecycle below. Tagged with the peer
    // uid and whether this is the shell (PTY) link.
    this._diagMeta = () => ({ uid: this.peerUid || this.id, shell: this._ptySid != null })
    this._diag = linkdiag.attach({ getPc: () => this.pc, getMeta: this._diagMeta })
    // Capture every ICE-level transition with the new state (the brief's #1).
    this.pc.oniceconnectionstatechange = () =>
      linkdiag.record('ice', { state: this.pc.iceConnectionState }, this._diagMeta())
    this.pc.onicegatheringstatechange = () => {
      linkdiag.record('gather', { state: this.pc.iceGatheringState }, this._diagMeta())
      // Feed the verdict the same gathering evidence the native registry
      // gets: hold at Dialing through a restart instead of letting ack-age
      // deadlines retire a transport that is still being rebuilt. Guarded
      // so an older wasm without the binding degrades to prior behavior.
      if (this.pc.iceGatheringState === 'gathering') {
        this._heartbeatState?.transportRestarting?.()
      } else if (this.pc.iceGatheringState === 'complete') {
        this._heartbeatState?.transportReady?.(BigInt(Math.floor(performance.now())))
      }
    }
    this.pc.onsignalingstatechange = () =>
      linkdiag.record('signaling', { state: this.pc.signalingState }, this._diagMeta())
    this.pc.onicecandidate = (e) => {
      if (e.candidate) {
        rlog.trace('ice candidate', this.id.slice(-6), e.candidate.candidate)
        this.sendSignal({ type: 'candidate', uid: this.myUid, pc: this.pcTag, candidate: e.candidate })
      }
    }
    // All (re)negotiation funnels through here, we never hand-roll offers.
    // Explicit createOffer (not the no-arg setLocalDescription()) for older
    // Safari, where the implicit form throws and silently kills the handshake.
    this.pc.onnegotiationneeded = async () => {
      try {
        this._makingOffer = true
        const offer = await this.pc.createOffer()
        await this.pc.setLocalDescription(offer)
        this.sendSignal({ type: 'description', uid: this.myUid, pc: this.pcTag, description: this.pc.localDescription })
      } catch (err) {
        rlog.error('negotiation failed', this.id.slice(-6), err)
      } finally {
        this._makingOffer = false
      }
    }
    this.pc.ondatachannel = (e) => this._setChannel(e.channel)
    this.pc.onconnectionstatechange = () => {
      const s = this.pc.connectionState
      rlog.trace('connectionState', this.id.slice(-6), s)
      linkdiag.record('conn-state', { state: s }, this._diagMeta())
      if (s === 'connected') {
        clearTimeout(this._dcTimer)
        clearTimeout(this._watchdog) // established, watchdog stands down (#8)
        // Ready only once the channel is keyed (_onKeyed); until then nothing
        // can be sent on it.
        this.onStatus(this.channel ? 'ready' : 'connecting')
        this._diag?.start() // begin the getStats poll now that we're connected
        this._detectRoute() // which physical path did ICE actually pick?
      } else if (s === 'disconnected') {
        rlog.debug('peer disconnected, attempting recovery', this.id.slice(-6))
        // Usually a transient blip (#6): show 'connecting' (or keep 'away' if
        // they announced the absence), nudge an ICE restart from the impolite
        // side, and only fail if it doesn't recover in time.
        this.onStatus((this._awayUntil || 0) > Date.now() ? 'away' : 'connecting')
        if (!this.polite) {
          try {
            rlog.debug('restarting ICE (repair)', this.id.slice(-6))
            linkdiag.record('action', { what: 'restartIce', reason: 'disconnected' }, this._diagMeta())
            this.pc.restartIce()
          } catch {}
        }
        clearTimeout(this._dcTimer)
        // Dynamic grace (#12/C21): 6s mid-transfer (fail fast, resume covers
        // it); a peer that declared `brb` gets its announced window; 45s for
        // an unannounced idle drop (mobile pickers suspend the whole tab).
        // M2: a SHELL link (_ptySid != null) is interactive, a 45s freeze on a
        // dropped terminal feels broken, so treat it like the mid-transfer case
        // and use the short 6s grace, failing over fast. The PTY reattaches on
        // the next link via the stable sessionId, so a fast fail is recoverable.
        // Genuinely idle NON-shell links keep the patient 45s grace.
        const midTransfer = [...this.transfers.values()].some((t) => t.status === 'transferring')
        const shellLink = this._ptySid != null
        const awayMs = Math.max(0, (this._awayUntil || 0) - Date.now())
        const grace = midTransfer || shellLink ? 6000 : awayMs > 0 ? awayMs + 15000 : 45000
        this._dcTimer = setTimeout(() => {
          if (this.pc.connectionState !== 'connected') {
            this.onStatus('failed')
            this._failActive()
          }
        }, grace)
      } else if (s === 'failed') {
        clearTimeout(this._dcTimer)
        this.onStatus('failed')
        this._failActive()
      } else if (s === 'connecting' || s === 'new') {
        this.onStatus('connecting')
      }
    }

    // The impolite peer owns the data channel; creating it triggers the first
    // negotiationneeded → offer. The polite peer just answers.
    if (!polite) this._setChannel(this.pc.createDataChannel('tunlion'))

    // Establishment watchdog (#8): if signaling is lost (offer to a dead sid,
    // peer suspended, swallowed SDP error), the connection would otherwise sit
    // at 'connecting' FOREVER, ICE only times out once descriptions exchange.
    // Let the hook tear down and retry instead of hanging.
    this.onStuck = onStuck || null
    this._watchdog = setTimeout(() => {
      if (!this._closed && this.pc.connectionState !== 'connected') this.onStuck?.()
    }, watchdogMs || 15000)
  }

  // --------------------------------------------------------------- signaling
  // Relayed signals are processed STRICTLY IN ORDER per peer (docs/resilience.md
  // RED-2): otherwise an offer and the candidates that follow it race, and a
  // candidate applied before the remote description is set gets dropped.
  enqueueSignal(data) {
    this._signalQ = this._signalQ
      .then(() => this._handleSignal(data))
      .catch((err) => rlog.error('signal handling failed', this.id.slice(-6), err))
    return this._signalQ
  }

  async _handleSignal(data) {
    if (data.type === 'description') {
      const description = data.description
      const collision =
        description.type === 'offer' && (this._makingOffer || this.pc.signalingState !== 'stable')
      this._ignoreOffer = !this.polite && collision
      if (this._ignoreOffer) return // impolite peer keeps its own offer
      const origin = decideRemotePc({
        recorded: this._remotePc,
        incoming: data.pc,
        type: description.type,
        signalingState: this.pc.signalingState,
      })
      if (origin.action === 'rotated') {
        rlog.info('peer answered from a rebuilt connection, rebuilding this link', this.id.slice(-6))
        linkdiag.record('action', { what: 'rebuild', reason: 'remote-pc-rotated' }, this._diagMeta())
        this.onRotated()
        return
      }
      const prevUfrag = this._remoteUfrag || ufragOfSdp(this.pc.remoteDescription?.sdp)
      await this.pc.setRemoteDescription(description) // polite peer rolls back implicitly on a glare
      if (origin.action === 'record') this._remotePc = data.pc
      const newUfrag = ufragOfSdp(this.pc.remoteDescription?.sdp)
      if (newUfrag) {
        if (prevUfrag && newUfrag !== prevUfrag) (this._retiredUfrags ||= new Set()).add(prevUfrag)
        this._remoteUfrag = newUfrag
      }
      await this._flushCandidates()
      if (description.type === 'offer') {
        const answer = await this.pc.createAnswer() // explicit, for older Safari
        await this.pc.setLocalDescription(answer)
        this.sendSignal({ type: 'description', uid: this.myUid, pc: this.pcTag, description: this.pc.localDescription })
      }
      this._maybeStartKex()
    } else if (data.type === 'candidate') {
      // Hold candidates until there's a remote description to attach them to,
      // and flush through the same pending queue afterwards so a rejected
      // add is retried on the next flush instead of being dropped.
      this._pendingCandidates.push(data.candidate)
      if (!this.pc.remoteDescription) return
      await this._flushCandidates()
    }
  }

  _flushCandidates() {
    const run = () => this._flushCandidatesNow()
    this._flushChain = (this._flushChain || Promise.resolve()).then(run, run)
    return this._flushChain
  }

  async _flushCandidatesNow() {
    const pending = this._pendingCandidates
    this._pendingCandidates = []
    const failed = []
    const retired = this._retiredUfrags || new Set()
    for (const c of pending) {
      const uf = candidateUfrag(c)
      if (uf && retired.has(uf)) continue // stale generation: prune instead of retrying forever
      try {
        await this.pc.addIceCandidate(c)
        this._candidateTries?.delete(c)
      } catch (err) {
        const tries = (this._candidateTries ||= new WeakMap())
        const n = (tries.get(c) || 0) + 1
        tries.set(c, n)
        if (n >= MAX_CANDIDATE_ATTEMPTS) {
          if (!this._ignoreOffer) rlog.warn('dropping candidate after repeated failures', this.id.slice(-6), err)
          continue
        }
        if (!this._ignoreOffer) rlog.warn('queued candidate failed, keeping it pending', this.id.slice(-6), err)
        failed.push(c)
      }
    }
    if (failed.length) this._pendingCandidates = [...failed, ...this._pendingCandidates]
  }

  // Inspect the ICE stats to learn which path the connection actually took:
  //   local   (host↔host, i.e. straight across the LAN, never hit the internet)
  //   direct  (peer-to-peer over the internet, NAT-traversed, no relay)
  //   relayed (falling back through a TURN relay)
  // ICE renominates occasionally, so we poll a few times after connecting.
  // PURE read of the currently-selected candidate-pair route (no commit, no UI,
  // no prober side-effects). Returns 'local'|'direct'|'relayed', or null when no
  // pair is selected yet / getStats is unsupported. Shared by _detectRoute (the
  // committing path) and the P5 prober's verify (which must NOT commit until the
  // path is verified, see _beginUpgradeVerify).
  async _measureRoute() {
    if (this._closed) return null
    try {
      const stats = await this.pc.getStats()
      const cands = {}
      let selected = null
      let transportSelectedId = null
      stats.forEach((r) => {
        if (r.type === 'local-candidate' || r.type === 'remote-candidate') cands[r.id] = r
        if (r.type === 'transport' && r.selectedCandidatePairId) transportSelectedId = r.selectedCandidatePairId
      })
      stats.forEach((r) => {
        if (r.type !== 'candidate-pair') return
        if (r.id === transportSelectedId || (!transportSelectedId && r.state === 'succeeded' && (r.nominated || r.selected)))
          selected = r
      })
      if (!selected) return null
      const lt = cands[selected.localCandidateId]?.candidateType
      const rt = cands[selected.remoteCandidateId]?.candidateType
      if (lt === 'relay' || rt === 'relay') return 'relayed'
      if (lt === 'host' && rt === 'host') return 'local'
      return 'direct'
    } catch {
      return null // getStats unsupported
    }
  }

  async _detectRoute(attempt = 0) {
    if (this._closed) return null
    const route = await this._measureRoute()
    if (this._closed) return null
    if (!route) {
      if (attempt < 5) setTimeout(() => this._detectRoute(attempt + 1), 400)
      return null
    }
    if (route !== this.route) {
      linkdiag.record('route', { route, from: this.route || null }, this._diagMeta())
      this.route = route
      this.onRoute(route)
    }
    // P5: arm the upgrade prober whenever we're serving on relay; disarm it the
    // moment we're on a direct/local path (nothing to upgrade away from). This
    // runs on the initial connect detection AND every prober re-poll, so a route
    // that drops back to relay re-arms automatically.
    if (route === 'relayed') this._upgrade.arm()
    else this._upgrade.disarm()
    return route
  }

  // ---------------------------------------------------- P5 relay→direct upgrade
  // The prober (timer + backoff cadence + verify-before-commit) lives in
  // resilience/UpgradeProber; PeerLink arms/disarms it from _detectRoute and on
  // close. Re-probe NOW on a network change — the hook's public entrypoint
  // (frozen surface), delegated to the controller.
  probeUpgradeNow() {
    this._upgrade.probeNow()
  }

  // ------------------------------------------------------------- data channel
  // The channel carries nothing but the link key exchange until it is keyed,
  // and `this.channel` stays unset until then: every sender and every "is the
  // link up" check reads `this.channel`, so none of them sees the channel early.
  _setChannel(channel) {
    rlog.debug('channel', this.id.slice(-6), channel.label, 'polite', this.polite)
    if (channel.label === HEARTBEAT_LABEL) {
      if (this.polite && this._heartbeat) {
        this._heartbeatChannel = channel
        this._heartbeat.attach(channel)
      } else channel.close()
      return
    }
    // One channel per connection, keyed once (the CLI's admit_channel): a
    // second one is refused and the connection closes, so a link that proved
    // itself on one exchange never moves to another without a new proof.
    if (this._raw) {
      try { channel.close() } catch {}
      return this._refuseLink('the other device opened a second data channel on a connection that already has one')
    }
    this._raw = channel
    channel.binaryType = 'arraybuffer'
    channel.bufferedAmountLowThreshold = this.chunkSize
    channel.onopen = () => {
      rlog.debug('channel open', this.id.slice(-6), channel.label)
      this._startKex(channel)
    }
    channel.onmessage = (e) => {
      if (this._keys && channel === this.channel) return this._onSealed(e.data)
      if (this._kex) return this._kex.onMessage(e.data)
      // Arrived while the wasm module loads: the exchange's first message,
      // and nothing more than a few can be honest.
      if ((this._early ||= []).length >= 4) return this._refuseLink('the other device sent data before the link key exchange')
      this._early.push(e.data)
    }
    // One persistent drain handler feeds ALL concurrent senders, never
    // clobbered by a per-transfer assignment (#4).
    channel.onbufferedamountlow = () => {
      const waiters = this._drainWaiters
      this._drainWaiters = []
      waiters.forEach((r) => r())
    }
    if (channel.readyState === 'open') this._startKex(channel)
  }

  _startKex(channel) {
    if (this._closed || this._kexDeadline || channel !== this._raw) return
    // The deadline runs from the channel opening, not from the module loading:
    // a module that never loads must not leave the link waiting forever.
    this._kexDeadline = setTimeout(() => {
      const reason = this._dtlsFingerprints()
        ? `the other device did not answer the ML-KEM-768 link key exchange within ${KEX_DEADLINE_MS / 1000}s`
        : 'could not connect: both DTLS fingerprints were not available before link setup ended'
      this._refuseLink(reason, 'transport')
    }, KEX_DEADLINE_MS)
    this._maybeStartKex()
  }

  _maybeStartKex() {
    const channel = this._raw
    if (this._closed || !this._kexDeadline || this._kexStarting || channel?.readyState !== 'open') return
    // Native SCTP can report open while the async SDP operation is still
    // publishing the answer to JS. Neither event alone authorizes KEX.
    if (this.pc.signalingState !== 'stable') return
    const fps = this._dtlsFingerprints()
    if (!fps) return
    this._kexStarting = true
    this.loadKex().then(
      (api) => {
        if (this._closed || channel !== this._raw) {
          rlog.debug('link key exchange not started: link closed or channel replaced', this.id.slice(-6))
          return
        }
        try {
          this._kex = new ChannelKex({
            api,
            offerer: !this.polite, // the impolite side created the channel
            fps,
            send: (bytes) => channel.send(bytes),
            onKeyed: (keys) => this._onKeyed(channel, keys, api.LinkHeartbeat),
            onRefused: (line) => this._refuseLink(line),
          })
          this._kex.start()
          rlog.debug('link key exchange started', this.id.slice(-6), this.polite ? 'answerer' : 'offerer', 'early', (this._early || []).length)
          const early = this._early || []
          this._early = null
          early.forEach((d) => this._kex.onMessage(d))
        } catch (e) {
          // Never a silent stall: whatever stopped the exchange ends the link visibly.
          this._refuseLink(`the link key exchange could not run: ${e?.message ?? e}`)
        }
      },
      (err) => this._refuseLink(`the link key exchange could not start: ${err}`),
    )
  }

  _onKeyed(channel, keys, LinkHeartbeat) {
    if (this._closed || channel !== this._raw) return
    if (this._keys) return this._refuseLink('the other device opened a second data channel on a connection that already has one')
    clearTimeout(this._kexDeadline)
    this._keys = keys
    this.channel = channel
    if (LinkHeartbeat && typeof keys.sealHeartbeat === 'function' && typeof keys.openHeartbeat === 'function') {
      const state = new LinkHeartbeat(BigInt(Math.floor(performance.now())))
      this._heartbeat = new HeartbeatLane(keys, (nonce, receivedMs) => {
        state.acknowledge(nonce, BigInt(Math.floor(receivedMs)), BigInt(Math.floor(performance.now())))
        rlog.debug('heartbeat ACK', this.id.slice(-6))
      }, () => rlog.debug('heartbeat echo', this.id.slice(-6)), (frame) => this._sendHeartbeat(frame))
      // The capability is sent from noteProof(), not here: a temporary
      // link's host refuses any control outside its session vocabulary,
      // and at keyed time this link may yet become one.
      this._heartbeatTimer = setInterval(() => {
        const now = BigInt(Math.floor(performance.now()))
        if (this._heartbeat.channel?.readyState === 'open') {
          state.heartbeatSupported()
          if (state.probeDue(now)) {
            const [nonce] = crypto.getRandomValues(new BigUint64Array(1))
            if (state.tryProbe(nonce, now)) this._heartbeat.send(0, nonce)
          }
        }
        const redial = state.advance(!!this._verified, now)
        const verdict = state.verdict()
        if (verdict !== this._linkLiveness) {
          rlog.debug('heartbeat state', this.id.slice(-6), verdict)
          // The verdict is the status: up is ready, suspect is away
          // (warn, not dead), down is failed, still proving connects.
          // Unverified links can never verdict Up (no proof path exists
          // for them), so keyed-and-open IS their ready; the verdict still
          // drives away/failed from here (suspect/down arms above).
          this.onStatus(
            verdict === 'up' ? 'ready'
            : verdict === 'suspect' ? 'away'
            : verdict === 'down' ? 'failed'
            : this._verified ? 'connecting' : 'ready',
          )
        }
        this._linkLiveness = verdict
        this._heartbeatRtt = state.rttMs()
        if (redial) this.onHeartbeatSuspect?.()
      }, 250)
      this._heartbeatState = state
    }
    rlog.debug('link keyed', this.id.slice(-6))
    linkdiag.record('action', { what: 'keyed' }, this._diagMeta())
    clearTimeout(this._watchdog) // established, watchdog stands down (#8)
    if (!this._heartbeatState) this.onStatus('ready')
    this.onChannelOpen() // the hook re-offers any paused sends to this peer
    // C30 ph3: tell this peer our truth every ~10s, transfers we hold,
    // whether we verified them, whether our tab is hidden. One-sided
    // beliefs (lost END, lost proof, stale away) self-correct.
    clearInterval(this._stateTimer)
    this._stateTimer = setInterval(() => this._sendState(), 10000)
    // P0: arm the in-flight stall watchdog alongside the state ticker. It is
    // disjoint from the establishment _watchdog (which only runs pre-connected)
    // and from C4's _dcTimer (which only arms on 'disconnected'): during a
    // black-hole the pc stays 'connected' and the channel 'open', so only this
    // detector runs. Reset the baseline so the first tick starts clean.
    this._stall.reset()
    this._liveness.reset() // M1: shares this tick; reset its baseline too
    clearInterval(this._stallTimer)
    this._stallTimer = setInterval(() => {
      this._stall.tick()
      this._liveness.tick() // M1: idle-shell black-hole detector
    }, STALL_TICK_MS)
  }

  // The link key exchange refused this link: say why, then end it. Nothing was
  // sent on it but the exchange.
  _refuseLink(line, kind = 'protocol') {
    if (this._refusal || this._closed) return
    this._refusal = line
    rlog.error('link refused', this.id.slice(-6), line)
    linkdiag.record('action', { what: 'refused', reason: line }, this._diagMeta())
    this.onRefused(line, kind)
    this.close()
  }

  _onSealed(data) {
    let opened
    try {
      opened = openSealed(this._keys, data, decodeControl)
    } catch (e) {
      return this._refuseLink(String(e?.message ?? e))
    }
    if (opened.control) return this._onControl(opened.control)
    this._onFrame(opened.frame)
  }

  _onFrame(data) {
    // Binary frame: [4-byte sid][8-byte offset][payload]; parseFrame returns
    // null for a runt.
    const f = wireParseFrame(data)
    if (!f) return
    const { sid, offset, payload } = f
    // web-shell: PTY bytes for the open terminal stream (empty frame = closed).
    if (sid === this._ptySid) {
      if (isCloseFrame(payload)) { linkdiag.record('pty', { what: 'remote-close', session: this._ptySession }, this._diagMeta()); this.onPtyClose(); this._ptySid = null }
      else this.onPtyData(payload)
      return
    }
    const id = this._incomingBySid.get(sid)
    const entry = id && this.stores.partials.get(id)
    if (!entry) return
    this._bytesMoved += payload.byteLength // P0: inbound file bytes = data path alive (PTY excluded, handled above)
    // Place by offset (placeChunk): after a resume on the same link the old
    // stream's in-flight bytes and the new stream overlap.
    const place = placeChunk({ received: entry.received, offset, length: payload.byteLength })
    if (place.action === 'drop') {
      entry.overlap = (entry.overlap || 0) + payload.byteLength
      return
    }
    if (place.action === 'gap') {
      // Bytes before this one are missing: ask once per gap for the rest.
      if (entry.gapAt !== entry.received) {
        entry.gapAt = entry.received
        entry.awaitingRestream = true
        rlog.debug('chunk past a gap, re-requesting from', id, entry.received, offset)
        this._control(acceptMsg(id, entry.received))
      }
      return
    }
    if (place.skip) entry.overlap = (entry.overlap || 0) + place.skip
    const fresh = place.skip ? payload.subarray(place.skip) : payload
    entry.buffers.push(fresh)
    entry.received += fresh.byteLength
    entry.gapAt = null
    entry.awaitingRestream = false
    this._update(this.transfers.get(id), { progress: entry.size ? entry.received / entry.size : 0 })
  }

  // C21: declared absences make waits informed: the peer holds the line for
  // the announced ttl instead of failing on the picker-induced disconnect.
  sendBrb(ttl = 120) {
    if (this.temporaryMode) return
    this._control({ type: CTRL.BRB, ttl })
  }
  sendBack() {
    if (this.temporaryMode) return
    this._control({ type: CTRL.BACK })
  }
  /// Send one temporary-access control on this link.
  sendAccess(obj) {
    this._control(obj)
  }

  // C20: prove to the peer that we hold a secret they remembered. The mac is
  // computed by the hook (it owns the device store and our uid).
  sendPairProof(mac) {
    this._control({ type: CTRL.PAIR_PROOF, mac })
  }

  // C27: answer a remember offer, the sender discards its half on false.
  sendPairKeepAck(ok) {
    this._control({ type: CTRL.PAIR_KEEP_ACK, ok: !!ok })
  }

  // C27: judge a received proof: false tells a stale prover we never met.
  sendPairProofAck(ok) {
    this._control({ type: CTRL.PAIR_PROOF_ACK, ok: !!ok })
  }

  /// The link identities every proof on THIS link binds, as the CLI forms
  /// them: each DTLS fingerprint (a=fingerprint: value, trimmed, uppercased)
  /// followed by the link key exchange's binding. Null until the channel is
  /// keyed, so nothing proves or confirms on a link without the exchange.
  /// A description carrying more than one distinct fingerprint names no single
  /// certificate (a browser may accept any of them), so it binds nothing:
  /// null, and every proof bound to the link is refused. The device's end,
  /// which takes exactly one fingerprint and checks the DTLS certificate
  /// against it, anchors the binding.
  fingerprints() {
    const fps = this._keys && this._dtlsFingerprints()
    return fps ? { mine: this._keys.linkIdentity(fps.mine), theirs: this._keys.linkIdentity(fps.theirs) } : null
  }

  _dtlsFingerprints() {
    const grab = (desc) => {
      const fps = new Set((desc?.sdp || '').split(/\r?\n/)
        .filter((l) => l.startsWith('a=fingerprint:'))
        .map((l) => l.slice('a=fingerprint:'.length).trim().toUpperCase()))
      return fps.size === 1 ? [...fps][0] : null
    }
    const mine = grab(this.pc.localDescription)
    const theirs = grab(this.pc.remoteDescription)
    return mine && theirs ? { mine, theirs } : null
  }

  // ---- web-shell (PTY over the data channel) -------------------------------
  // The browser allocates a HIGH-HALF sid (top bit set) so the CLI acceptor's
  // is_l2_sid router delivers our input frames to the PTY mux (the low range is
  // file transfer). Output rides the same sid; _onFrame routes it to onPtyData.
  // web-shell: open (or REATTACH to) a PTY. `session` is a stable id chosen by
  // the terminal that survives a reconnect; passing the same one after a dropped
  // channel tells the CLI to rebind the still-running PTY and replay its buffered
  // output instead of spawning a fresh shell (issue #4). Each open allocates a
  // NEW per-link sid (the old link is gone), but the `session` is what binds the
  // two opens to the same remote PTY.
  // `resumeFrom` is how many bytes of this session's output the terminal has
  // already shown. On a reattach it lets the CLI replay only what was missed
  // instead of the whole buffer again; omitted on the first open.
  openPty(cols, rows, session, resumeFrom, ask) {
    this._ptySid = highHalfSid(this._nextSid++)
    this._ptyOut = 0 // bytes sent on this sid: the frame offset (wire.js)
    this._ptySession = session || null
    // PTY session event: an open is a fresh-or-reattach request carrying the
    // stable session id (the persistence path); the ack ('pty-attach') tells us
    // which it was. Tagged shell:true since a PTY now exists on this link.
    linkdiag.record('pty', { what: 'open', session: this._ptySession }, this._diagMeta())
    if (this.temporary) {
      // The accepted agreement is the only way in; no resume, no asking.
      const frame = this.temporary.ptyOpen(this._ptySid, cols, rows)
      if (!frame) {
        const sid = this._ptySid
        this._ptySid = null
        queueMicrotask(() => this.onPtyClose({ err: 'this temporary access has no shell, or it has ended', code: null, as: null, request: null }))
        return sid
      }
      this._control(frame)
      return this._ptySid
    }
    this._control(ptyOpenMsg(this._ptySid, cols, rows, this._ptySession, resumeFrom, ask))
    return this._ptySid
  }
  sendPtyInput(u8) {
    if (this._ptySid == null || this.channel?.readyState !== 'open') return
    // M1 test seam (?test=freezepty): once a PTY is open, black-hole the
    // interactive data path while leaving the channel 'open' and the pc
    // 'connected', a faithful idle-shell NAT rebind. Marking the liveness
    // controller frozen makes it ignore real ICE-consent progress (the test peer
    // is a local CLI whose path is genuinely alive), so the M1 detector fires as
    // it would against a truly dead remote path. Inert in production.
    if (TEST.freezePty) {
      this._liveness.markFrozenForTest()
      return // drop input on the floor; nothing reaches the wire
    }
    this.channel.send(this._keys.sealFrame(wireFrame(this._ptySid, u8, this._ptyOut)))
    this._ptyOut += u8.byteLength
  }
  resizePty(cols, rows) {
    if (this._ptySid != null) this._control({ type: 'pty-resize', sid: this._ptySid, cols, rows })
  }
  // Explicitly END the remote PTY session (the ✕ / unmount). Carries the stable
  // session id so the CLI kills the right persistent shell. Distinct from a bare
  // channel drop, which the CLI treats as a DETACH (the shell keeps running for a
  // reattach). Sending both the session-scoped close and the per-link l2-close
  // covers a CLI that has the session AND frees the per-link stream bookkeeping.
  closePty() {
    if (this._ptySid == null && this._ptySession == null) return
    linkdiag.record('pty', { what: 'close', session: this._ptySession }, this._diagMeta())
    if (this._ptySession && !this.temporaryMode) this._control({ type: 'pty-close', session: this._ptySession })
    if (this._ptySid != null) this._control({ type: 'l2-close', sid: this._ptySid })
    this._ptySid = null
    this._ptySession = null
  }

  _onControl(msg) {
    if (this.temporary && typeof msg?.type === 'string' && msg.type.startsWith('access-')) {
      this.temporary.onControl(msg)
      return
    }
    switch (msg.type) {
      case HEARTBEAT_CAPABILITY:
        if (!this.polite && this._heartbeat) {
          try { this._heartbeat.create(this.pc) } catch { /* do not close the application link */ }
        }
        return
      case 'identity-nonce-challenge':
        // The device asks this browser to prove its device key on THIS link:
        // a proof bound to both DTLS fingerprints (deviceKey.js). A browser
        // that holds no key answers so explicitly, and the device treats it
        // as an anonymous code transfer peer instead of waiting for a proof.
        // Another version: nothing is sent, and the hook decides whether
        // this link is the code partner to stop (deviceKey respondToChallenge).
        respondToChallenge(msg, this.fingerprints(), {
          send: (frame) => this._control(frame),
          onVersion: (which) => this.onVersion(which),
        })
        return
      case 'caps':
        this.peerShell = !!msg.shell
        this.onCaps({ shell: this.peerShell })
        return
      case 'pty-open-ack':
        // The CLI confirmed the PTY is live. msg.reattached (when the CLI
        // reports it) distinguishes a reattach to a surviving shell from a fresh
        // spawn, the persistence path the brief asks us to capture.
        linkdiag.record('pty', { what: msg.reattached ? 'reattach' : 'attach', session: this._ptySession }, this._diagMeta())
        this.onPtyReady()
        return
      case 'l2-close':
        // A refused open arrives as an l2-close carrying the CLI's reason
        // (`err`), its code and the CLI's name for this device (`as`): pass
        // them on so the terminal can say why instead of "session ended".
        if (msg.sid === this._ptySid) {
          this.onPtyClose(msg.err ? { err: msg.err, code: msg.code || null, as: msg.as || null, request: msg.request || null } : null)
          this._ptySid = null
        }
        return
      case CTRL.BRB:
        this._awayUntil = Date.now() + Math.min(msg.ttl || 120, 300) * 1000
        this.onStatus('away') // surfaced on the peer tile (C21 UX)
        return
      case CTRL.BACK:
        this._awayUntil = 0
        if (!this._heartbeatState) this.onStatus(this.pc.connectionState === 'connected' ? 'ready' : 'connecting')
        return
      default:
        if (this._awayUntil) {
          this._awayUntil = 0 // any real traffic means they're back
          if (!this._heartbeatState) this.onStatus(this.pc.connectionState === 'connected' ? 'ready' : 'connecting')
        }
    }
    switch (msg.type) {
      case CTRL.OFFER: {
        const t = this._track({
          id: msg.id, peerId: this.id, peerName: this.name, direction: 'receive',
          name: msg.name, size: msg.size, mime: msg.mime, progress: 0, status: 'offered',
        })
        t._sid = msg.sid
        // P4: stash the offered whole-file digest on the transfer so accept can
        // copy it onto the partial; verified at file-end.
        t._full = msg.full || null
        // Resume: if we already hold partial bytes for this transfer (the link
        // dropped mid-receive), accept automatically from where we left off,
        // the user already said yes once.
        const partial = msg.resume && this.stores.partials.get(msg.id)
        if (decideOnOffer({ resume: msg.resume, hasPartial: !!partial }).action === 'auto-accept') {
          // P4: a re-offer may carry the digest the first offer did (or update
          // it); keep the partial verifiable across a resume.
          if (msg.full) partial.full = msg.full
          this._incomingBySid.set(msg.sid, msg.id)
          this._update(t, { status: 'transferring', progress: t.size ? partial.received / t.size : 0 })
          this._control(acceptMsg(msg.id, partial.received))
        } else {
          this.onTransfer(t)
        }
        break
      }
      case CTRL.ACCEPT:
        this._streamFile(msg.id, msg.offset || 0)
        break
      case CTRL.DECLINE: {
        const t = this.transfers.get(msg.id)
        this._outgoingFiles.delete(msg.id)
        this.stores.outgoing.delete(msg.id)
        if (t) this._update(t, { status: 'declined' })
        break
      }
      case CTRL.END: {
        const id = this._incomingBySid.get(msg.sid)
        const entry = id && this.stores.partials.get(id)
        if (!entry) return
        // A file-end is a verdict only when the bytes say so (decideOnEnd): a
        // stale one from a re-requested stream is ignored, and a short one asks
        // for the rest without spending a verify attempt.
        const end = decideOnEnd({
          received: entry.received,
          size: entry.size,
          awaitingRestream: !!entry.awaitingRestream,
          lastShortEnd: entry.lastShortEnd ?? null,
        })
        if (end.action === 'ignore') return
        if (end.action === 'rerequest') {
          entry.lastShortEnd = entry.received
          entry.awaitingRestream = true
          this._control(acceptMsg(id, end.offset))
          return
        }
        // P4: whole-file verify happens here. If the offer carried `full`,
        // recompute sha256 over the received bytes and only finalize + ack on a
        // match; on a mismatch keep the partial and re-request, bounded by
        // MAX_VERIFY_FAILS. No digest (old/insecure peer) -> legacy accept.
        this._finishReceive(id, entry, msg.sid)
        break
      }
      case CTRL.PAIR_KEEP:
        // C12: the peer minted a pair secret and asked us to remember them.
        // C27: the hook asks the HUMAN before storing, never automatic.
        if (typeof msg.secret === 'string' && /^[0-9a-f]{64}$/.test(msg.secret)) this.onPairKeep(msg.secret)
        break
      case CTRL.PAIR_KEEP_ACK:
        this.onPairKeepAck(!!msg.ok)
        break
      case CTRL.PAIR_PROOF:
        if (typeof msg.mac === 'string') this.onPairProof(msg.mac)
        break
      case CTRL.PAIR_PROOF_ACK:
        this.onPairProofAck(!!msg.ok)
        break
      case CTRL.STATE: {
        // (the first switch's default already cleared any away-mark, a
        // state ping is proof of life.) Corrections: a send I believe is
        // COMPLETE that the peer holds short means the tail/END was lost —
        // re-offer with resume (decision in protocol/transfer.js).
        for (const id of sendsToResume(msg.transfers, this.transfers)) {
          this.onPeerStateDiverged('transfer')
          this.resumeSend(id)
        }
        // They say they don't recognize us; the hook may hold a secret for
        // them, let it re-prove. Report ONCE per link: the re-prove is
        // one-shot, and a genuinely asymmetric peer (no secret for us) would
        // otherwise repeat trusted:false on every 10s ping forever (observed
        // live). Aligning the signal with the action keeps the monitor honest.
        if (msg.trusted === false && !this._trustReported) {
          this._trustReported = true
          this.onPeerStateDiverged('trust')
        }
        break
      }
      case CTRL.DELIVERY_ACK: {
        // P4: the receiver verified the WHOLE file (sha256 matched). Only NOW is
        // an outgoing send truly done (vs the old fire-and-forget on file-end).
        const t = this.transfers.get(msg.id)
        if (!t || t.direction !== 'send') break
        this._ack.onAck(msg.id) // genuine ack → cancel the no-ack window
        if (t.status === 'complete') break // already accepted via a prior ack
        // This peer DOES delivery-ack. Remember it (this link + persisted per
        // peerUid) so a future ack-window NEVER falls back to a weak completion:
        // for an ack-capable peer the ack is mandatory.
        this._ack.markPeerAcks()
        this._outgoingFiles.delete(msg.id)
        this.stores.outgoing.delete(msg.id)
        this._update(t, { status: 'complete', progress: 1 })
        rlog.info('delivery-ack received, send verified + complete', msg.id)
        break
      }
    }
  }

  // P4 (whole-file integrity + delivery-ack, RECEIVER side). Called at file-end.
  // - no offered digest -> finalize as before (interop with old/insecure peers).
  // - digest present + MATCH -> finalize AND send delivery-ack.
  // - digest present + MISMATCH -> keep the partial, log a checksum-fail, and
  //   re-request: a short receive (buffered < size) resumes from where we are;
  //   a full-size-but-wrong-hash receive (corrupt body) restarts from 0 (the
  //   buffers are poisoned). Bounded by MAX_VERIFY_FAILS, then fail CLEAN
  //   (paused/resumable, partial kept), never an infinite loop.
  async _finishReceive(id, entry, sid) {
    const t = this.transfers.get(id)
    const finalize = (blob) => {
      this._incomingBySid.delete(sid)
      this.stores.partials.delete(id)
      this._update(t, { status: 'complete', progress: 1, blob, url: URL.createObjectURL(blob) })
    }
    if (!entry.full) {
      // Legacy: no whole-file digest offered, accept on size, no ack.
      finalize(new Blob(entry.buffers, { type: entry.mime || 'application/octet-stream' }))
      return
    }
    // Test shim (?test=trunconce): drop the tail ONCE to simulate a lost final
    // chunk, so the whole-file mismatch + re-request path runs against a CLI
    // sender. Inert in production (TEST.truncOnce is false).
    if (TEST.truncOnce && !entry._truncated && entry.buffers.length > 1) {
      entry._truncated = true
      const dropped = entry.buffers.pop()
      entry.received -= dropped.byteLength
      rlog.debug('[test] dropped final chunk to simulate truncation', id)
    }
    const blob = new Blob(entry.buffers, { type: entry.mime || 'application/octet-stream' })
    const got = await blobHash(blob)
    // Insecure origin on our side (can't hash): degrade to size-only acceptance
    // rather than rejecting forever, matches headHash's null-degrade contract.
    if (got == null) {
      rlog.debug('no crypto.subtle, accepting received file on size (no whole-file verify)', id)
      finalize(blob)
      return
    }
    // Post-hash protocol decision (net/protocol/transfer.js). On a match
    // verifyFails resets; a mismatch increments it BEFORE the decision so the
    // give-up bound is checked against this attempt.
    if (got === entry.full) entry.verifyFails = 0
    else entry.verifyFails = (entry.verifyFails || 0) + 1
    const decision = decideAfterVerify({
      hashMatches: got === entry.full,
      received: entry.received,
      size: entry.size,
      verifyFails: entry.verifyFails,
      maxFails: MAX_VERIFY_FAILS,
    })
    if (decision.action === 'finalize-ack') {
      // INTACT: finalize, then tell the sender it landed whole (delivery-ack).
      finalize(blob)
      rlog.info('whole-file sha256 matched, finalizing + acking', id)
      if (entry.overlap) rlog.info(`placed by offset: ${entry.overlap} overlapping bytes dropped`, id)
      this._control(deliveryAckMsg(id, sid))
      return
    }
    // MISMATCH: do NOT finalize. Keep the partial.
    const truncated = entry.received < (entry.size || 0)
    rlog.debug(
      `whole-file checksum FAILED (${truncated ? 'truncated ' + entry.received + '/' + entry.size : 'corrupt'}), attempt ${entry.verifyFails}`,
      id,
    )
    if (decision.action === 'fail') {
      // Give up CLEANLY: keep the partial on the store (resumable), mark paused,
      // do not finalize, do not ack. No silent bad file, no hang.
      rlog.warn(`whole-file checksum still wrong after ${MAX_VERIFY_FAILS} re-fetches, refusing corrupt file (partial kept)`, id)
      this._incomingBySid.delete(sid)
      this._update(t, { status: 'paused' })
      return
    }
    // Re-request: truncated -> resume from current offset; corrupt (full size,
    // wrong hash, poisoned buffers) -> reset and restart from 0.
    if (decision.reset) {
      entry.buffers = []
      entry.received = 0
      entry.lastShortEnd = null
    }
    // Until a byte of the re-requested stream arrives, a file-end belongs to
    // the old one (decideOnEnd).
    entry.awaitingRestream = true
    const offset = decision.offset
    // Keep the stream routable so resumed chunks land in the same partial, and
    // ask the sender to (re)stream from offset.
    this._incomingBySid.set(sid, id)
    this._update(t, { status: 'transferring', progress: entry.size ? offset / entry.size : 0 })
    this._control(acceptMsg(id, offset))
  }

  // ------------------------------------------------------------- send / accept
  // Queue files to a peer. Each becomes an 'offered' transfer the receiver must
  // accept before bytes flow. Each gets a stream id so multiple can run at once,
  // and the File is kept in the hook-owned store so a drop can resume later.
  sendFiles(fileList) {
    const ids = []
    for (const file of fileList) {
      const id = nextTransferId()
      const sid = this._nextSid++
      this._outgoingFiles.set(id, { file, sid })
      this.stores.outgoing.set(id, {
        file, name: file.name, size: file.size, mime: file.type, peerUid: this.peerUid,
      })
      const t = this._track({
        id, peerId: this.id, peerName: this.name, direction: 'send',
        name: file.name, size: file.size, mime: file.type, progress: 0, status: 'offered',
      })
      t._sid = sid
      this.onTransfer(t)
      // The offer ships once the hashes resolve: head (C7 resume) AND the
      // whole-file digest (P4 integrity). Order across concurrent offers
      // doesn't matter, ids are independent.
      Promise.all([headHash(file), fullHash(file)]).then(([head, full]) => {
        const cur = this._outgoingFiles.get(id)
        if (cur) cur.offeredDigest = !!full // P4: a digest means a modern receiver acks
        this._control(offerMsg({ id, sid, name: file.name, size: file.size, mime: file.type, head, full }))
      })
      ids.push(id)
    }
    return ids
  }

  // Re-offer an unfinished outgoing transfer on this (new) link after a drop.
  resumeSend(id) {
    const entry = this.stores.outgoing.get(id)
    if (!entry || this._outgoingFiles.has(id)) return
    const sid = this._nextSid++
    this._outgoingFiles.set(id, { file: entry.file, sid })
    const t = this._track({
      id, peerId: this.id, peerName: this.name, direction: 'send',
      name: entry.name, size: entry.size, mime: entry.mime, progress: 0, status: 'offered',
    })
    t._sid = sid
    this.onTransfer(t)
    Promise.all([headHash(entry.file), fullHash(entry.file)]).then(([head, full]) => {
      const cur = this._outgoingFiles.get(id)
      if (cur) cur.offeredDigest = !!full // P4: a digest means a modern receiver acks
      this._control(offerMsg({ id, sid, name: entry.name, size: entry.size, mime: entry.mime, resume: true, head, full }))
    })
  }

  // Receiver accepts an offered incoming transfer (fresh, from byte 0).
  acceptTransfer(id) {
    const t = this.transfers.get(id)
    if (!t || t.direction !== 'receive') return
    this.stores.partials.set(id, { received: 0, buffers: [], size: t.size, mime: t.mime, name: t.name, full: t._full || null })
    this._incomingBySid.set(t._sid, id)
    this._update(t, { status: 'transferring' })
    this._control(acceptMsg(id, 0))
  }

  declineTransfer(id) {
    const t = this.transfers.get(id)
    if (!t || t.direction !== 'receive') return
    this.stores.partials.delete(id)
    this._update(t, { status: 'declined' })
    this._control(declineMsg(id))
  }

  async _streamFile(id, startOffset = 0) {
    const entry = this._outgoingFiles.get(id)
    const t = this.transfers.get(id)
    if (!entry || !t) return
    const { file, sid } = entry
    this._update(t, { status: 'transferring', progress: file.size ? startOffset / file.size : 0 })
    let offset = Math.max(0, Math.min(startOffset, file.size))
    let sentThisRun = 0 // P0 freeze shim: bytes pushed since this _streamFile call began
    while (offset < file.size) {
      if (this._closed || this.channel?.readyState !== 'open') return // dropped mid-transfer
      const buf = await file.slice(offset, offset + this.chunkSize).arrayBuffer()
      // Backpressure: park without clobbering other senders (#4).
      if (this.channel.bufferedAmount > this.chunkSize * 16) {
        await new Promise((res) => this._drainWaiters.push(res))
        if (this._closed || this.channel?.readyState !== 'open') return
      }
      // Frame: [uint32 sid][uint64 offset][payload] (net/protocol/wire.js). The
      // CLI receiver places bytes by this offset.
      const framed = wireFrame(sid, new Uint8Array(buf), offset)
      // P0 test shim (?test=freeze): after FREEZE_AFTER_BYTES on THIS transfer,
      // make the data-path send a no-op ONCE (one-shot per transfer) while the
      // channel stays open, a faithful NAT-rebind black-hole. The control path
      // keeps flowing, the channel stays 'open', the pc stays 'connected'; only
      // the bytes-moved watchdog can catch this. Inert in production.
      if (TEST.freeze && !this._frozenIds?.has(id) && sentThisRun + buf.byteLength > FREEZE_AFTER_BYTES) {
        ;(this._frozenIds ||= new Set()).add(id) // one-shot: rung (a)/(b)'s re-stream sends normally
        rlog.debug('[test] data-path FREEZE engaged, dropping chunks (channel stays open)', id, 'after', sentThisRun)
        return // park the sender loop without advancing offset; the partial is preserved
      }
      // P5 test shim (?test=freezepersist): a PERSISTENT freeze, EVERY run of
      // this loop black-holes after FREEZE_AFTER_BYTES (not just the first), so a
      // direct path can never carry the transfer and the link stays trapped on the
      // relay P1 rebuilds it onto. It LIFTS once HEAL_AFTER_MS has elapsed since
      // boot ("the network heals"), letting the P5 upgrade prober's re-probe
      // re-detect a usable direct route. relayOnly links are exempt (the relay
      // path must keep carrying bytes, only DIRECT is frozen). Inert in prod.
      if (TEST.freezePersist && !this.relayOnly && sentThisRun + buf.byteLength > FREEZE_AFTER_BYTES) {
        const now = (() => { try { return performance.now() } catch { return Date.now() } })()
        if (now - _bootAt < HEAL_AFTER_MS) {
          rlog.debug('[test] PERSISTENT data-path FREEZE engaged (direct dark, not yet healed)', id, 'after', sentThisRun)
          // Re-arm the sender shortly so it resumes (and re-freezes), this keeps
          // the transferring transfer "in flight" so the stall watchdog + the P5
          // verify both have live signal once the heal lifts.
          setTimeout(() => { if (!this._closed && this.channel?.readyState === 'open') this._streamFile(id, offset) }, 500)
          return
        }
        // Healed. Fall through and send normally.
      }
      this.channel.send(this._keys.sealFrame(framed))
      offset += buf.byteLength
      sentThisRun += buf.byteLength
      this._bytesMoved += buf.byteLength // P0: outbound file bytes handed to SCTP = progress
      this._update(t, { progress: Math.min(offset / file.size, 1) })
    }
    this._control(endMsg(id, sid))
    // Don't declare 'complete' while bytes still sit in the SCTP buffer: the
    // user reads 'complete' as permission to close the tab, and closing then
    // truncates the receiver's tail (caught by CLI gate 6, ledger F5).
    while (!this._closed && this.channel?.readyState === 'open' && this.channel.bufferedAmount > 0) {
      await new Promise((res) => setTimeout(res, 50))
    }
    if (this._closed) return
    // P4 (silent-data-loss fix): a send is "done" ONLY on a genuine delivery-ack
    // (CTRL.DELIVERY_ACK). The bytes "draining" out of the SCTP buffer proves
    // nothing: a path that black-holes without ICE noticing drains the buffer
    // while NOTHING arrives. So the no-ack window NEVER completes. After it
    // elapses we re-probe once (re-send END to prompt a possibly-lost ack), and
    // if still unacked we end HONESTLY (failed, resumable) rather than claiming a
    // false success. The never-hangs property is preserved: we always reach a
    // terminal state in bounded time, just an honest one.
    this._ack.arm(id, sid, false)
  }

  // P4: the no-ack window (arm/re-probe/fail) + the "peer acks" memory live in
  // resilience/AckFallbackController; PeerLink arms it after END+drain (above),
  // cancels it on a genuine delivery-ack (this._ack.onAck), and clears it on
  // teardown (this._ack.clear).

  // ------------------------------------------------------------------ helpers
  _control(obj) {
    try {
      if (this.channel) this.channel.send(this._keys.sealControl(encodeControl(obj)))
    } catch {}
  }

  // The heartbeat lane's sealed send, beside _control: PeerLink owns every
  // channel write, sealed with the lane's own keys (never before _onKeyed
  // created them). Returns whether the frame went out.
  _sendHeartbeat(frame) {
    try {
      // The lane's own channel, creator or polite-attached alike: the
      // impolite creator's channel never passes through _setChannel, so
      // _heartbeatChannel alone would drop every frame it sends.
      const channel = this._heartbeat?.channel || this._heartbeatChannel
      if (channel) channel.send(this._keys.sealHeartbeat(frame))
      return !!channel
    } catch { return false }
  }

  // A peer proof just verified this link (the hook's proof-ok). Mark it
  // and, on a device link, offer the heartbeat lane: the polite side asks
  // once, here, where the link is known not to be a temporary one (its
  // host would refuse the control). Temporary links never call this.
  noteProof() {
    this._verified = true
    if (this.polite && !this.temporaryMode && !this._heartbeatCapabilitySent) {
      this._heartbeatCapabilitySent = true
      this._control({ type: HEARTBEAT_CAPABILITY })
    }
  }
  _track(t) {
    this.transfers.set(t.id, t)
    return t
  }
  _update(t, patch) {
    if (!t) return
    Object.assign(t, patch)
    this.onTransfer({ ...t })
  }

  // When the link drops, in-flight transfers become 'paused' if they can resume
  // (we still hold the File / the partial bytes, kept in the hook-owned stores,
  // which deliberately survive this link), else 'failed' (#5 + resume).
  _failActive() {
    linkdiag.record('action', { what: 'failActive', route: this.route || null }, this._diagMeta())
    this._diag?.stop() // the getStats poll is meaningless once the link is torn down
    // P0: the in-flight watchdog is meaningless once we've torn the link's
    // transfers down, disarm it and clear the episode so a fresh link starts
    // clean (close() also clears it; this covers a mid-life link drop).
    clearInterval(this._stallTimer)
    this._stallTimer = null
    this._stall.clearState()
    // M1: the idle-interactive liveness watchdog rode the same timer; clear its
    // latches too so a rebuilt link starts judging liveness fresh.
    this._liveness.reset()
    this._upgrade.disarm() // P5: the upgrade prober dies with the link's transfers
    for (const t of this.transfers.values()) {
      if (t.status !== 'transferring' && t.status !== 'offered') continue
      const resumable =
        (t.direction === 'send' && this.stores.outgoing.has(t.id)) ||
        (t.direction === 'receive' && this.stores.partials.has(t.id))
      this._update(t, { status: resumable ? 'paused' : 'failed' })
    }
    this._incomingBySid.clear() // sid routing dies with the link; partials survive
    this._outgoingFiles.clear() // per-link send state; the Files survive in stores
    // P4: drop pending ack-fallback timers, the send is no longer 'complete' on
    // this link (it becomes 'paused' above and re-offers on the next link).
    this._ack.clear()
    const waiters = this._drainWaiters
    this._drainWaiters = []
    waiters.forEach((r) => r()) // unblock parked sender loops so they exit
  }

  _sendState() {
    if (this.temporaryMode) return
    const transfers = {}
    for (const t of this.transfers.values()) {
      if (t.direction !== 'receive') continue
      const p = this.stores.partials.get(t.id)
      transfers[t.id] = t.status === 'complete' ? t.size : p ? p.received : 0
    }
    this._control({
      type: CTRL.STATE, v: 1, transfers,
      trusted: !!this._verified, // set by the hook on proof-ok
      away: typeof document !== 'undefined' && document.visibilityState === 'hidden',
    })
  }

  // -------------------------------------------------------------- P0 stall (GAP-1)
  // The in-flight stall watchdog (state + detection + correction ladder) now
  // lives in resilience/StallController; PeerLink ticks it from the channel-open
  // interval (this._stall.tick(), alongside _checkPtyLiveness below) and resets
  // it on open (this._stall.reset()) / teardown (this._stall.clearState()).

  // -------------------------------------------------- M1 idle-interactive liveness
  // The idle-shell consent-liveness detector + its short recovery ladder live in
  // resilience/LivenessController (consent read via getStats, dead clock,
  // ice→relay ladder). PeerLink ticks it from the channel-open interval
  // (this._liveness.tick(), alongside this._stall.tick()), resets it on open /
  // teardown (this._liveness.reset()), and flags the ?test=freezepty seam via
  // this._liveness.markFrozenForTest() from sendPtyInput.

  close() {
    linkdiag.record('action', { what: 'close', route: this.route || null }, this._diagMeta())
    this._diag?.stop() // P5/diag: stop the getStats poll
    clearInterval(this._stateTimer)
    clearInterval(this._stallTimer) // P0: disarm the in-flight stall watchdog
    this._upgrade.disarm() // P5: disarm the relay→direct upgrade prober
    if (this._closed) return
    this._closed = true
    try { this.onClose(this.fingerprints()) } catch {}
    clearTimeout(this._dcTimer)
    clearTimeout(this._watchdog)
    this._failActive() // flush 'failed' to the UI before we go silent
    // Silence late async callbacks (detectRoute timers, channel events) so they
    // can't resurrect a removed peer in the hook (#3).
    this.onStatus = () => {}
    this.onRoute = () => {}
    this.onTransfer = () => {}
    this._kex?.cancel()
    clearTimeout(this._kexDeadline)
    this._heartbeat?.close()
    clearInterval(this._heartbeatTimer)
    this._heartbeatState?.free()
    try { (this.channel || this._raw)?.close() } catch {}
    try { this.pc.close() } catch {}
  }
}
