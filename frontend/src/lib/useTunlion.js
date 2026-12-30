// useTunlion: the single hook the UI consumes.
//
// It owns all the networking (config fetch, signaling, a PeerLink per peer) and
// exposes a flat, render-friendly snapshot plus a handful of actions. The shape
// returned here IS the contract documented in CONTRACT.md and handed to Claude
// Design. The visual layer should depend only on this shape, never on the
// socket, the RTCPeerConnection, or anything below.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createSignaling } from './signaling.js'
import { signalGate, claimOnce, waitForSignal, pairTimeoutReason, signalUnavailable, shareEarlyCreate, createKey, setupRetryDelayMs } from './signalReady.js'
import { createSession } from './session.js'
import { PeerLink, politeRole, legacyPoliteRole } from './webrtc.js'
import { api } from './api.js'
import { tel, telPeer, installTel, flush as telFlush } from './tel.js'
import * as linkdiag from './linkdiag.js'
import { log } from './log.js'
import { devicesLoad, devicesStore, devicesStoreV2, devicesForget, devicesRenameResult, uniqueName, channelOf, proofFor } from './devices.js'
import { mintWords, mintCreatedNameplate } from './words.js'
import { loadDeviceName, saveDeviceName, loadOwnerToken, tabUid, currentGeneration, rotateGeneration } from './identity.js'
import { pakeReady, channelKexApi, PakePairing, parseSpokenCode, splitChosenCode, PAIR_V2_CAPS } from './pairing.js'
import { respondToChallenge, deviceKey } from './deviceKey.js'

/// The status line for a peer on another tunlion version (Tunlion.jsx
/// codeFeedback words it). Never a wrong-code message.
export const versionStatus = (which) => (which === 'newer'
  ? 'the other side runs a newer tunlion; update this one'
  : 'the other side runs an older tunlion; update it')
// APPLICATION/resilience-manager — pure recovery decisions (Phase 2).
import { decideStallEscalation, decideStuckRecovery, hasRelayServer, withBrowserStun, decideRoomSwitchLinks, applyRotation, shouldRebuildLink, linkIsLive, reconcileDigest, decideOnPeerLeft } from '../net/app/recovery.js'
import { shouldAutoAccept, offersCoveredNow } from '../net/app/accept.js'
import { codeStatusAfterTransfer } from '../net/app/codeStatus.js'
import { localHelperEnabled } from '../net/app/localHelper.js'
import { pakePartnerFor, versionMismatchAction } from '../net/app/pakePartner.js'
import { TemporaryGuest, terminalMustClose, unhex as unhexBytes } from '../net/app/temporaryAccess.js'
import { isSamePeerBack, PEER_LEFT_GRACE_MS, rememberClosedLink, closedLinks } from '../net/app/pairRejoin.js'
// APPLICATION/state-reducer — pure peer/transfer list transforms (Phase 2).
import pairWords from './pairWords.json'
import { pairErrorSentenceIn, pairFailureKey } from './pairWords.js'
import { addPeerToList, patchPeerInList, removePeerFromList, upsertTransferInList } from '../net/app/state.js'

// Deterministic hue so a peer keeps the same color everywhere it appears.
function hueFor(seed) {
  let h = 0
  for (const c of String(seed)) h = (h * 31 + c.charCodeAt(0)) % 360
  return h
}
const colorFor = (seed) => `hsl(${hueFor(seed)} 70% 55%)`

// What a person sees when an action of theirs could not reach the server.
const UNREACHED = "couldn't reach the tunlion server, so the code was not used. Check your connection and enter it again"
const NOT_RESPONDING = "the server isn't responding. Check your connection and try again."
const SEND_FAILED = "this page couldn't send the code, so it was not used. Reload the page and enter it again."
const SETUP_BROKEN = "this page couldn't set up its connection, so the code was not used. Reload the page and enter it again."
const SETUP_BROKEN_ACTION = "this page couldn't set up its connection. Reload the page and try again."
// The budget an early create or room switch waits for the channel.
const SIGNAL_WAIT_MS = 12000

function roomFromUrl() {
  const m = window.location.pathname.match(/^\/rooms\/([^/]+)/)
  return m ? decodeURIComponent(m[1]) : null
}

// Best-effort pagehide note to the relay, tied to THIS page-load generation.
// sendBeacon is synchronous from the page's point of view and survives unload;
// never await it. The relay ignores it when a newer generation already owns the
// device, so a late beacon cannot drop the replacement link.
function beaconSessionClose(gen, token) {
  if (!gen || !token) return
  const body = JSON.stringify({ gen, token })
  try {
    if (navigator.sendBeacon && navigator.sendBeacon(api('/api/session/close'), body)) return
  } catch {}
  try {
    fetch(api('/api/session/close'), { method: 'POST', body, keepalive: true }).catch(() => {})
  } catch {}
}

export function useTunlion() {
  const [me, setMe] = useState(null)
  const [peers, setPeers] = useState([]) // [{ id, name, color, status }]
  const [transfers, setTransfers] = useState([]) // see CONTRACT.md
  const [roomId, setRoomId] = useState(null)
  const roomIdRef = useRef(null) // current room (mirrors roomId for closures; C30 session owns repair)
  const [roomScope, setRoomScope] = useState(null) // 'auto' | 'code' | 'link' | 'pair'
  const [roomCode, setRoomCode] = useState(null) // the speakable one-time code while waiting
  const [network, setNetwork] = useState(null) // 'ipv4' | 'ipv6' | 'raw'
  const [signalingKind, setSignalingKind] = useState(null)
  const [connected, setConnected] = useState(false)
  const [localHelper, setLocalHelper] = useState({ available: false, peers: [] }) // Part C
  // The local device's human name, shown even before the socket/welcome lands.
  const [deviceName, setDeviceName] = useState(() => loadDeviceName())
  // Set when the relay says a newer session for this device has taken over
  // (a reload, bfcache restore, or a duplicated tab). No auto-reconnect: that
  // would ping-pong two tabs forever; a reload mints a fresh generation.
  const [superseded, setSuperseded] = useState(null)

  const sigRef = useRef(null)
  // Opens with the channel once its first room join is welcomed. A user action
  // that needs the channel (claim, create, room switch) waits on it; nothing
  // that a person started may find sigRef empty and silently do nothing.
  const gateRef = useRef(null)
  const setupFailuresRef = useRef(0) // failed signalling setups on this mount (bounded self-retry)
  const setupRetryTimerRef = useRef(null)
  if (!gateRef.current) gateRef.current = signalGate()
  const createWaitRef = useRef(null) // an early create in flight (one code per burst of clicks)
  // What an action that got no channel within its budget says: reload when
  // no retry can work on this page, else check the connection and try again.
  const unavailableText = () => (signalUnavailable(gateRef.current) === 'final' ? SETUP_BROKEN_ACTION : NOT_RESPONDING)
  // The page's last away/back hint, kept so one given before the channel
  // exists is sent when it opens instead of being dropped.
  const awayWantedRef = useRef(false)
  const sessionRef = useRef(null) // C30 convergent session, owns the repair loop
  // Live socket truth for non-render code paths (state in closures goes
  // stale). Set everywhere setConnected is.
  const connectedRef = useRef(false)
  const linksRef = useRef(new Map()) // peerId -> PeerLink
  const transferOwner = useRef(new Map()) // transferId -> peerId
  const cfgRef = useRef(null)
  const cfgTimerRef = useRef(null)
  const waitUpTimerRef = useRef(null)
  const waitUpResolveRef = useRef(null)
  const pairCreateTimerRef = useRef(null)
  const pairCreateResolveRef = useRef(null)
  const secondWindTimerRef = useRef(null)
  const helperTimerRef = useRef(null)
  const myNameRef = useRef(deviceName)
  const myIdRef = useRef(null) // our current socket id, for the politeness tiebreaker (#1)
  const uidRef = useRef(tabUid()) // stable per-tab identity (resume)
  // New per page load; lets the relay supersede this device's previous session
  // without a late close from that session tearing down the new link.
  const genRef = useRef(currentGeneration())
  const supersededRef = useRef(false)
  // Between this page's pagehide and its pageshow. The pagehide close beacon
  // makes the relay echo `session-superseded {reason: 'page-closed'}` to this
  // page's own socket; a page that comes back from bfcache must not read that
  // echo as another tab taking over.
  const pageHiddenRef = useRef(false)
  const closedGenRef = useRef(null) // the generation our own pagehide closed
  const rejoinFreshRef = useRef(null) // rotate the generation and rejoin (set below)
  // Resume stores, deliberately OUTLIVE individual PeerLinks (see docs/resilience.md):
  const partialsRef = useRef(new Map()) // transferId -> { received, buffers, size, mime, name }
  const outgoingRef = useRef(new Map()) // transferId -> { file, name, size, mime, peerUid }
  const transferStatusRef = useRef(new Map()) // transferId -> latest status
  const attemptsRef = useRef(new Map()) // peerId -> watchdog retry count (#8)
  const relayedRef = useRef(new Map()) // peerId -> relay-preferred rebuild count (P1: at-most-once escalation)
  const makeLinkRef = useRef(null) // lets onStuck re-create a link without closure cycles
  const rotationsRef = useRef(new Map()) // peerId -> recent rotation rebuild timestamps (budget)
  const prevScopeRef = useRef('auto') // restore the discovery bar after a code is used

  // ---- snapshot helpers (keep React state in sync with the live PeerLinks) --
  const addPeer = useCallback((p) => {
    setPeers((prev) => addPeerToList(prev, p))
  }, [])

  // Update an EXISTING peer only, never re-adds (#3). A late callback from a
  // closed PeerLink must not resurrect a tile we already removed.
  const updatePeer = useCallback((id, patch) => {
    if (patch.status) {
      telPeer(id, patch.status)
      // info = the value-prop moment a peer becomes usable; failures are warn.
      if (patch.status === 'ready') log.info('peer ready', id.slice(-6))
      else if (patch.status === 'failed') log.warn('peer failed', id.slice(-6))
      else log.debug('peer status', id.slice(-6), patch.status)
    }
    if (patch.route) {
      tel('peer-route', { peer: id.slice(-6), route: patch.route })
      // route change direct<->relay is the firehose's debug tier; the value
      // proposition itself stays in the UI (route badge / amber relay chip).
      log.debug('route', id.slice(-6), patch.route)
    }
    setPeers((prev) => patchPeerInList(prev, id, patch))
  }, [])

  const removePeer = useCallback((id) => {
    setPeers((prev) => removePeerFromList(prev, id))
  }, [])

  const upsertTransfer = useCallback((t) => {
    transferOwner.current.set(t.id, t.peerId)
    if (t.status && transferStatusRef.current.get(t.id) !== t.status) {
      // info = transfer reached a terminal/usable state; transferring chatter
      // and progress are trace.
      if (t.status === 'complete') log.info('transfer complete', t.id, t.name || '')
      else if (t.status === 'failed' || t.status === 'declined') log.debug('transfer ' + t.status, t.id)
      else log.trace('transfer', t.id, t.status)
    }
    if (t.status) transferStatusRef.current.set(t.id, t.status)
    setTransfers((prev) => upsertTransferInList(prev, t))
    // A receive by code is over once its file is in: the code box stops saying
    // it is waiting for the file.
    if (t.status === 'complete') setPairStatus((ps) => codeStatusAfterTransfer(ps, t, ephemeralAuthRef.current.has(t.peerId)))
  }, [])

  // ---- known devices (C12/C20 browser half) ---------------------------------
  // Mutual acknowledgement is structural: presence only lights up when BOTH
  // sides hold the pair secret and raise the same sha256 meeting-point
  // channel. This is the half the browser was missing: it received pair-keep
  // secrets and dropped them, leaving the CLI waving at a rendezvous nobody
  // else knew about (one-sided acknowledgement, observed live 2026-06-07).
  const [knownDevices, setKnownDevices] = useState(() => devicesLoad())
  const channelMapRef = useRef(new Map()) // channel -> {name, secret}
  const expectedSecretRef = useRef(new Map()) // peerId -> {name, secret} (matched via known-peer)
  const digestAbsentRef = useRef(new Map()) // peerId -> consecutive digests it was absent from (C30 ph2)
  // peerId -> record id this peer PROVED (C20 proof on its link) it holds the
  // secret of. The only evidence that lets a fresh pairing replace an old
  // record: same link, provably the same device.
  const provenRef = useRef(new Map())

  /// (Re)derive our known-device channels and hand them to the convergent
  /// session (C30). The session's level-triggered loop owns the repair: the
  /// old C28 belt (acked subscribe + 4s retry ×3 + 1.5s debounce + 45s
  /// reconcile) DISSOLVES into `desired.channels`: every sync re-asserts them
  /// idempotently, so a fresh sid / frozen tab / lost emit self-heals within
  /// one tick. We keep channelMapRef for known-peer matching, and kick() for
  /// the immediate-raise a freshly stored secret needs.
  const subscribeKnown = useCallback(async () => {
    const devs = devicesLoad()
    setKnownDevices(devs)
    try {
      const entries = await Promise.all(devs.map(async (d) => [await channelOf(d.secret), d]))
      channelMapRef.current = new Map(entries)
      sessionRef.current?.setChannels(entries.map(([ch]) => ch))
      sessionRef.current?.kick() // raise immediately; the loop owns the repair
    } catch {
      /* crypto.subtle unavailable (insecure origin): known devices dormant */
    }
  }, [])

  // `key` is the record id (or its unique name).
  const forgetDevice = useCallback((key) => {
    const before = devicesLoad()
    const gone = before.find((d) => d.id === key) || before.find((d) => d.name === key)
    setKnownDevices(devicesForget(key))
    if (gone) {
      setPeers((prev) => prev.map((p) => (p.knownId === gone.id ? { ...p, known: null, knownId: null, oneSided: false } : p)))
      subscribeKnown()
    }
  }, [subscribeKnown])

  // Rename a remembered device's LOCAL petname (no backend, no wire). The secret
  // is unchanged, so the meeting-point channel and every proof stay byte-stable,
  // this is purely the human-facing label. We (1) persist via devicesRename,
  // (2) re-derive channels so channelMapRef/expectedSecretRef carry the new name
  // (their `dev.name` is what lights up a tile's `known`), and (3) patch any live
  // tile whose `known`/`verified` still shows the old label so it updates at once.
  // `key` is the record id (or its unique name). Returns null on success, or
  // the reason the rename was refused (another device already has the name).
  const renameDevice = useCallback((key, newName) => {
    const next = String(newName || '').trim()
    if (!next) return 'Enter a name.'
    const { list, error, device } = devicesRenameResult(key, next)
    if (error) return error
    setKnownDevices(list)
    if (!device) return null
    for (const [pid, dev] of expectedSecretRef.current) {
      if (dev?.id === device.id) expectedSecretRef.current.set(pid, { ...dev, name: device.name })
    }
    subscribeKnown() // re-key channelMapRef → new dev.name
    setPeers((prev) =>
      prev.map((p) => (p.knownId === device.id
        ? { ...p, ...(p.known ? { known: device.name } : null), ...(p.verified ? { verified: device.name } : null) }
        : p)),
    )
    return null
  }, [subscribeKnown])

  // Rename THIS browser. The uid and session generation are untouched, so
  // peers update the name on the same signaling session: this is a relabel of
  // one device identity, never a second device/pairing. A blank or unchanged
  // value is a no-op and keeps the current (always valid) name.
  const renameSelf = useCallback((raw) => {
    const next = saveDeviceName(raw)
    if (!next) return myNameRef.current
    const changed = next !== myNameRef.current
    myNameRef.current = next
    setDeviceName(next)
    setMe((prev) => (prev ? { ...prev, name: next, color: colorFor(prev.id) } : prev))
    if (changed) {
      // Keep the reconnect cache in step too: otherwise a socket reconnect
      // would replay the old name.
      sigRef.current?.setIdentity?.({ name: next, uid: uidRef.current, gen: genRef.current })
      // Level-triggered: the next sync carries the same uid+gen with the new
      // name; the relay updates the existing session and tells the room.
      sessionRef.current?.setRoom(roomIdRef.current, next, uidRef.current, genRef.current)
      sessionRef.current?.kick()
      tel('self-renamed', {})
    }
    return next
  }, [])

  // Another tab renamed this browser or received the session token from the
  // relay. Keep every open tab's label/identity cache in step (the storage
  // event fires in the OTHER tabs, never the writer).
  useEffect(() => {
    const onStorage = (e) => {
      if (e.key === 'tunlion.ownerToken' && e.newValue) {
        // Store it for a future full reload, but NEVER lift a supersede here:
        // a superseded tab stays suspended until the user explicitly reloads.
        sigRef.current?.setToken?.(e.newValue)
        if (!supersededRef.current) sessionRef.current?.kick()
        return
      }
      if (e.key !== 'tunlion.deviceName' || !e.newValue) return
      const next = saveDeviceName(e.newValue)
      if (!next || next === myNameRef.current) return
      myNameRef.current = next
      setDeviceName(next)
      setMe((prev) => (prev ? { ...prev, name: next } : prev))
      sigRef.current?.setIdentity?.({ name: next, uid: uidRef.current, gen: genRef.current })
      sessionRef.current?.setRoom(roomIdRef.current, next, uidRef.current, genRef.current)
      sessionRef.current?.kick()
      tel('self-renamed-other-tab', {})
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  // C27: remembering is a TRUST GRANT (the holder can find and auto-connect
  // to this browser forever), so the human decides, never the protocol.
  // pair-keep offers queue here until answered; the answer goes back as
  // pair-keep-ack so a declined sender discards its half too (a kept-but-
  // unreciprocated secret is exactly the one-sided dead weight C12 cured).
  const [pendingKeeps, setPendingKeeps] = useState([]) // [{peerId, name, secret}]

  // ---- L1-a PAKE v2 pairing state -----------------------------------------
  // The pending v2 pairing config (nameplate + locally-held password) set when
  // we create/claim a code; consumed once we land in the paired room and a link
  // comes up. The active PakePairing runs SPAKE2 over the `signal` relay.
  const pakeReadyRef = useRef(false)
  const pendingPakeRef = useRef(null) // { nameplate, password } awaiting a peer
  const pakeRef = useRef(null) // active PakePairing for the current peer
  // A peer on another tunlion version: stop (fail closed) and say which side
  // to update. Nothing is kept and nothing more is sent to it.
  const versionStopRef = useRef(() => {})
  const startTemporaryRef = useRef(() => {})
  const temporaryTickRef = useRef(null)
  const pakePeerRef = useRef(null) // peer sid we run the PAKE with
  // The ceremony's partner left mid-ceremony: {id, uid, at, timer}. A prompt
  // rejoin of the same peer cancels the timer; otherwise it fails the pairing.
  const pakeLeftRef = useRef(null)
  // DTLS fingerprints of recently closed links, by peer sid and uid. A peer's
  // confirmation made for a link that a room rejoin replaced verifies against
  // these: a stale copy, not a wrong code (net/app/pakePairing.js).
  const closedLinksRef = useRef(new Map())
  // The last CONFIRMED ceremony, kept to answer its peer's re-sent
  // confirmation should ours have been lost: { peerId, pairing }.
  const pakeDoneRef = useRef(null)
  // Ticks the live ceremony so its current message is re-sent on backoff.
  const pakeTickRef = useRef(null)
  // A ceremony that never finishes must end in a clear failure, never in a
  // silent "paired" header: the CLI refuses a bad confirmation by leaving, and
  // nothing else would tell the browser.
  const pairTimerRef = useRef(null)
  const failPairingRef = useRef(null)
  // L1-a: peers authenticated by an EPHEMERAL transfer-auth ceremony
  // (receiveWithCode), secret discarded, link trusted only for this session's
  // incoming transfer. Distinct from a remembered (stored) device.
  const ephemeralAuthRef = useRef(new Set())
  const [pairStatus, setPairStatus] = useState(null) // 'pairing' | 'paired' | 'refused' | error string | { failure, text } for a refused code
  // Temporary access redeemed by code: { peerId, name, phase, reason, scope,
  // shell, lifetime } from the TemporaryGuest on that link, or null.
  const [temporaryAccess, setTemporaryAccess] = useState(null)
  const temporaryRef = useRef(null) // the live TemporaryGuest
  // L1-a consent (mirrors C27 pendingKeeps for v2): when a PAKE completes, K is
  // agreed but remembering is a separate TRUST GRANT the human decides. Queue
  // {peerId, name, secret, caps} here and prompt before any local store.
  const [pendingPakeKeep, setPendingPakeKeep] = useState([]) // [{peerId, name, secret, caps}]
  // Drive the active pairing one step (idempotent): send our element, then the
  // confirm once K + fingerprints exist; finalize on success/abort.
  const drivePakeRef = useRef(() => {})

  // What a fresh pairing with `peerId` may replace: only records this very
  // peer PROVED (C20, on this link) it holds, plus the peer's uid so a record
  // carrying the same uid is recognized as the same device. Never by name.
  const storeOptsFor = useCallback((peerId) => {
    const proven = provenRef.current.get(peerId)
    return { replaces: proven ? [proven] : [], peerUid: linksRef.current.get(peerId)?.peerUid || undefined }
  }, [])

  // The peer we just paired with is live, and the pairing itself proved it
  // holds this secret: show it as the remembered device right away. Until its
  // side raises the same channel (known-peer), it has not remembered us.
  // `theirsToo`: the peer asked to be remembered (v1 pair-keep), so it holds
  // the secret on its side as soon as our ack lands.
  const markRemembered = useCallback((peerId, rec, theirsToo = false) => {
    if (!rec) return
    setPeers((prev) => prev.map((p) => (p.id === peerId
      ? { ...p, known: rec.name, knownId: rec.id, oneSided: !theirsToo && !(p.knownId === rec.id && (p.oneSided === false || !!p.verified)) }
      : p)))
  }, [])

  // L1-a: the human chose to remember this v2-paired device. v2 keeps are
  // LOCAL-ONLY: both sides hold K independently, so there's no wire ack and no
  // half to discard (unlike v1's sendPairKeepAck). Store under the chosen name.
  const acceptPakeKeep = useCallback((peerId, chosenName) => {
    setPendingPakeKeep((prev) => {
      const k = prev.find((x) => x.peerId === peerId)
      if (k) {
        const name = (chosenName && String(chosenName).trim()) || k.name
        const list = devicesStoreV2(name, k.secret, k.caps, storeOptsFor(peerId))
        setKnownDevices(list)
        markRemembered(peerId, list.find((d) => d.secret === k.secret))
        tel('pake-paired-stored', { peer: String(peerId).slice(-6) })
        subscribeKnown()
      }
      return prev.filter((x) => x.peerId !== peerId)
    })
  }, [subscribeKnown, storeOptsFor, markRemembered])

  // L1-a: declined remembering. K stays agreed (fine, the device just isn't
  // remembered); nothing to undo locally, just drop the prompt.
  const declinePakeKeep = useCallback((peerId) => {
    setPendingPakeKeep((prev) => {
      if (prev.some((x) => x.peerId === peerId)) tel('pake-keep-declined', { peer: String(peerId).slice(-6) })
      return prev.filter((x) => x.peerId !== peerId)
    })
  }, [])

  const acceptKeep = useCallback((peerId) => {
    setPendingKeeps((prev) => {
      const k = prev.find((x) => x.peerId === peerId)
      if (k) {
        const list = devicesStore(k.name, k.secret, storeOptsFor(peerId))
        setKnownDevices(list)
        markRemembered(peerId, list.find((d) => d.secret === k.secret), true)
        tel('pair-keep-stored', { peer: peerId.slice(-6) })
        subscribeKnown()
        linksRef.current.get(peerId)?.sendPairKeepAck(true)
      }
      return prev.filter((x) => x.peerId !== peerId)
    })
  }, [subscribeKnown, storeOptsFor, markRemembered])

  const declineKeep = useCallback((peerId) => {
    setPendingKeeps((prev) => {
      if (prev.some((x) => x.peerId === peerId)) {
        tel('pair-keep-declined', { peer: peerId.slice(-6) })
        linksRef.current.get(peerId)?.sendPairKeepAck(false)
      }
      return prev.filter((x) => x.peerId !== peerId)
    })
  }, [])

  // ---- create a PeerLink for one remote peer -------------------------------
  const makeLink = useCallback(
    ({ id, name, uid, relayOnly }) => {
      if (linksRef.current.has(id)) return linksRef.current.get(id)
      // Our own uid under an older sid is the previous page-load generation
      // (or a restored bfcache page), never a peer. A reload used to try to
      // negotiate with its own stale session and could sit at "connecting";
      // the relay now retires that session, and we never dial it either.
      if (uid && uid === uidRef.current) return null
      if (uid != null && !/^[\x00-\x7F]*$/.test(uid)) {
        console.warn('peer UID is not ASCII; refusing role election', { id })
        addPeer({ id, name, uid, color: colorFor(id), status: 'peer identity is invalid; reload this page', route: null, lastSeen: 'now' })
        return null
      }
      // Supersede (#10): a tab has exactly ONE live connection. If we already
      // show a tile for this uid under an older sid (zombie registry entry, or
      // peer-joined arriving before peer-left during a reconnect), replace it,
      // never show the same device twice.
      if (uid) {
        for (const [oldId, oldLink] of [...linksRef.current]) {
          if (oldId !== id && oldLink.peerUid === uid) {
            linksRef.current.delete(oldId)
            oldLink.close('rebuild-replaces-old-link')
            removePeer(oldId)
            attemptsRef.current.delete(oldId)
            relayedRef.current.delete(oldId)
          }
        }
      }
      // Phase 1: tolerate peers without a UID while measuring the legacy path.
      // Phase 2 removes this branch once stale records and old clients are gone.
      const roleArgs = { myUid: uidRef.current, peerUid: uid, myId: myIdRef.current, peerId: id }
      let polite
      try {
        // `known-peer` can precede welcome on a relay reconnect, leaving
        // myIdRef null briefly. Handle that explicitly instead of letting
        // politeRole throw into an unhandled promise rejection.
        polite = (uid == null || myIdRef.current == null)
          ? legacyPoliteRole(roleArgs)
          : politeRole(roleArgs)
      } catch (err) {
        log.warn('politeness identity missing; deferring role election', id.slice(-6), err)
        polite = true
      }
      addPeer({ id, name, uid: uid || null, color: colorFor(id), status: 'connecting', route: null, lastSeen: 'now' })
      const link = new PeerLink({
        id,
        name,
        iceServers: withBrowserStun(cfgRef.current.iceServers),
        // P1 (GAP-4): force this link's ICE through the TURN relay when we're
        // rebuilding after a persistent stall (see onStall below).
        relayOnly: !!relayOnly,
        chunkSize: cfgRef.current.chunkSize,
        polite,
        myUid: uidRef.current,
        peerUid: uid || null,
        stores: { partials: partialsRef.current, outgoing: outgoingRef.current },
        sendSignal: (data) => sigRef.current.signal(id, data),
        loadKex: channelKexApi,
        onStatus: (status) => updatePeer(id, { status }),
        onRefused: (refusal) => updatePeer(id, { status: 'refused', refusal }),
        onTransfer: (t) => {
          upsertTransfer(t)
          // Receive with code: typing the code was the consent, as on the CLI
          // (`tunlion receive <code>` never asks). Accept the authenticated
          // sender's offer instead of leaving it waiting on a second click
          // while the sender times out.
          if (shouldAutoAccept({ ...t, byCode: ephemeralAuthRef.current.has(id), provenKnown: !!link._verified })) {
            queueMicrotask(() => link.acceptTransfer(t.id))
          }
        },
        onRoute: (route) => updatePeer(id, { route }),
        // web-shell: the peer announced whether it offers a terminal, surfaces
        // the per-device shell button only for shell-enabled devices.
        onCaps: (caps) => updatePeer(id, { shell: !!caps.shell }),
        // Said once per link, in place of a wrong-code message or a wait.
        onVersion: (which) => versionStopRef.current(id, which),
        onClose: (fps) => rememberClosedLink(closedLinksRef.current, [id, uid], fps),
        // Resume: once the channel is open, re-offer any paused sends that were
        // headed to this same device (matched by its stable uid).
        onChannelOpen: () => {
          attemptsRef.current.delete(id) // established, reset watchdog retries
          // L1-a: a v2 pairing is in flight for this peer; now that SDP (and
          // thus the DTLS fingerprints) is exchanged, run the SPAKE2 ceremony.
          if (pendingPakeRef.current) {
            // A ceremony already bound to this peer is on a fresh link now:
            // re-send at once so the peer gets a copy bound to this link.
            if (pakeRef.current && pakePeerRef.current === id) pakeRef.current.relinked()
            ensurePakePairing(id)
            drivePake()
          }
          // C20: if this peer was introduced via a known-device channel, prove
          // we hold the secret, bound to THIS link's DTLS fingerprints. Both
          // sides do this (mutual acknowledgement), each verifies the other.
          const exp = expectedSecretRef.current.get(id)
          if (exp && uid) {
            const fps = link.fingerprints()
            if (fps) {
              proofFor(exp.secret, uidRef.current, uidRef.current, uid, fps.mine, fps.theirs)
                .then((mac) => {
                  link.sendPairProof(mac)
                  tel('proof-sent', { peer: id.slice(-6) })
                })
                .catch(() => {})
            }
          }
          if (!uid) return
          for (const [tid, entry] of outgoingRef.current) {
            // 'paused' = dropped mid-transfer; 'offered' = the offer fired
            // into a dead link (#12: file picked while the tab was suspended)
            // both must re-offer on the fresh channel.
            const st = transferStatusRef.current.get(tid)
            if (entry.peerUid === uid && (st === 'paused' || st === 'offered')) {
              link.resumeSend(tid)
            }
          }
        },
        // C12/C27: the peer asked to be remembered. That's a trust grant,
        // queue it for the HUMAN; the banner answers with pair-keep-ack.
        // L1-a downgrade-refusal (spec §6.1): if WE are mid v2 pairing, a
        // pair-keep means the peer is a legacy v1 client. Refuse: secure
        // first-pairing requires v2 on both ends. We NEVER store a
        // server-readable secret on the v2 path, so a server stripping v:2
        // cannot force this downgrade.
        onPairKeep: (secret) => {
          if (pendingPakeRef.current) {
            tel('pake-refuse-v1-peer', { peer: id.slice(-6) })
            setPairStatus('the other device uses an older version and cannot pair securely. Update it. Nothing was stored.')
            link.sendPairKeepAck(false)
            return
          }
          tel('pair-keep-offered', { peer: id.slice(-6) })
          setPendingKeeps((prev) => (prev.some((k) => k.peerId === id) ? prev : [...prev, { peerId: id, name, secret }]))
        },
        // C27: our own remember offer was answered (browser-initiated
        // remembering is Phase B, handled for protocol completeness).
        onPairKeepAck: (ok) => {
          tel(ok ? 'keep-ack-ok' : 'keep-ack-declined', { peer: id.slice(-6) })
        },
        // C20: the peer claims to be a known device: verify against every
        // stored secret, bound to this link's fingerprints. C27: ANSWER
        // either way, so a stale prover learns we never met and stops trying.
        onPairProof: async (mac) => {
          const fps = link.fingerprints()
          const theirUid = link.peerUid
          if (!fps || !theirUid) return tel('proof-unverifiable', { peer: id.slice(-6) })
          for (const d of devicesLoad()) {
            try {
              if ((await proofFor(d.secret, theirUid, theirUid, uidRef.current, fps.mine, fps.theirs)) === mac) {
                updatePeer(id, { verified: d.name, knownId: d.id })
                provenRef.current.set(id, d.id)
                link.noteProof() // C30 ph3: the link's state ping carries this; also offers the heartbeat lane
                tel('proof-ok', { peer: id.slice(-6) })
                link.sendPairProofAck(true)
                // The proof is checked asynchronously and a sender's offer can
                // land first: accept the offers this proof now covers.
                for (const tid of offersCoveredNow(link.transfers.values(), { provenKnown: true })) link.acceptTransfer(tid)
                return
              }
            } catch {}
          }
          tel('proof-fail', { peer: id.slice(-6) })
          link.sendPairProofAck(false)
        },
        // C30 ph3: a state ping exposed a one-sided belief on this link.
        onPeerStateDiverged: (kind) => {
          tel('state-diverged', { kind, peer: id.slice(-6) })
          // trust divergence: they don't recognize us but we hold a secret
          // for them, re-prove ONCE per link (webrtc re-offers transfers
          // itself; trust needs the hook, which owns secrets + uids).
          if (kind === 'trust' && !link._reproved) {
            link._reproved = true
            const exp = expectedSecretRef.current.get(id)
            const fps = link.fingerprints()
            if (exp && uid && fps) {
              proofFor(exp.secret, uidRef.current, uidRef.current, uid, fps.mine, fps.theirs)
                .then((mac) => link.sendPairProof(mac))
                .catch(() => {})
            }
          }
        },
        // C27: they answered OUR proof. false = "never met a fella like you"
        // drop the expectation so we stop claiming acquaintance.
        onPairProofAck: (ok) => {
          if (!ok) {
            expectedSecretRef.current.delete(id)
            provenRef.current.delete(id)
            updatePeer(id, { verified: null, known: null, knownId: null, oneSided: false }) // drop the badge too
            tel('proof-rejected', { peer: id.slice(-6) })
          }
        },
        // Watchdog (#8): nothing connected within 15s ⇒ a signaling message was
        // lost (dead-sid relay, suspended peer, swallowed SDP error). Tear down
        // and retry with a fresh link + fresh ICE config; then fail honestly.
        watchdogMs: 15000,
        // P1 (GAP-4): the in-flight stall ladder (P0 rungs a+b) is exhausted on
        // this link, a chronically stalled direct/STUN path. Rebuild the link
        // RELAY-PREFERRED (iceTransportPolicy:'relay'), mirroring the Rust
        // client's auto-relay at ladder exhaustion. The amber RELAY UI lights
        // itself via the normal _detectRoute()→onRoute('relayed') path; the
        // hook-owned partials/outgoing stores outlive the link, so the re-offer
        // -on-channel-open path RESUMES the in-flight transfer (not restart).
        // Bounded: a peer is escalated to relay at most ONCE; a relay link that
        // itself stalls falls through to P0's terminal _failActive, never an
        // infinite relay-rebuild loop.
        onStall: ({ reason }) => {
          // Decision in net/app/recovery.js; the hook owns the relay-rebuild effect.
          const d = decideStallEscalation({ reason, relayOnly, relayedCount: relayedRef.current.get(id) || 0 })
          if (d.action === 'leave-to-p0') {
            // We're already on the relay and it stalled too; let P0's terminal
            // _failActive own it (partials preserved).
            log.debug('rtc: relay link still stalled, leaving terminal failure to P0', id.slice(-6))
            return
          }
          if (d.action === 'already-spent') {
            log.debug('rtc: persistent stall but relay-preferred already spent, not re-escalating', id.slice(-6))
            return
          }
          if (d.action !== 'escalate-relay') return // 'ignore' (non-persistent)
          relayedRef.current.set(id, (relayedRef.current.get(id) || 0) + 1)
          log.info('rtc: persistent stall, rebuilding relay-preferred (auto-relay fallback)', id.slice(-6))
          linksRef.current.delete(id)
          link.close('stall-escalate-relay')
          makeLinkRef.current?.({ id, name, uid, relayOnly: true })
        },
        // The peer rebuilt its peer connection (its answer carries a new pc
        // tag): this one can never reach the new DTLS endpoint. Replace it; the
        // hook-owned stores resume any unfinished transfer, and the PTY
        // reattaches by its session id, on the fresh link.
        // Budgeted (decideRotation): past it the peer fails.
        onRotated: () => {
          if (linksRef.current.get(id) !== link) return
          log.debug('rtc: peer answered from a rebuilt connection, replacing the link', id.slice(-6))
          tel('link-rotated', { peer: id.slice(-6) })
          linksRef.current.delete(id)
          link.close('link-rotated')
          applyRotation({
            store: rotationsRef.current,
            id,
            now: Date.now(),
            rebuild: () => makeLinkRef.current?.({ id, name, uid, relayOnly }),
            fail: () => {
              log.warn('rtc: peer keeps answering from rebuilt connections, giving up on it', id.slice(-6))
              updatePeer(id, { status: 'failed' })
            },
          })
        },
        onStuck: () => {
          log.debug('rtc: link never connected within the watchdog, rebuilding', id.slice(-6), relayOnly ? '(relay)' : '(direct)')
          linksRef.current.delete(id)
          link.close('never-connected')
          const n = (attemptsRef.current.get(id) || 0) + 1
          attemptsRef.current.set(id, n)
          // Decision in net/app/recovery.js; the hook owns the rebuild + timer.
          const d = decideStuckRecovery({
            attempts: n,
            visible: document.visibilityState === 'visible',
            secondWindUsed: !!attemptsRef.current.get(id + ':sw'),
            relayAvailable: hasRelayServer(cfgRef.current?.iceServers),
            onRelay: !!relayOnly,
          })
          if (d.action === 'retry' || d.action === 'retry-relay') {
            // A link that never connected goes direct, then relay: a retry
            // after the relay stays on it.
            const toRelay = d.action === 'retry-relay' || !!relayOnly
            if (toRelay) tel('stuck-relay', { peer: id.slice(-6), attempts: n })
            makeLinkRef.current?.({ id, name, uid, relayOnly: toRelay })
            return
          }
          updatePeer(id, { status: 'failed' })
          // #13 second wind (measured: refocus-time revival ran while the links
          // still read healthy; they decayed to failed seconds later with nothing
          // left to catch them). If we're VISIBLE when a peer finally fails, grant
          // ONE delayed fresh start — the "both tabs finally awake but budgets
          // exhausted" rendezvous.
          if (d.action === 'second-wind') {
            attemptsRef.current.set(id + ':sw', 1)
            tel('second-wind', { peer: id.slice(-6) })
            if (secondWindTimerRef.current) clearTimeout(secondWindTimerRef.current)
            secondWindTimerRef.current = setTimeout(() => {
              secondWindTimerRef.current = null
              attemptsRef.current.delete(id)
              if (!linksRef.current.has(id) && document.visibilityState === 'visible') {
                makeLinkRef.current?.({ id, name, uid })
              }
            }, 2500)
          }
        },
      })
      linksRef.current.set(id, link)
      // Link-diagnostics: a makeLink is a (re)build; relayOnly marks the P1
      // relay-preferred rebuild. Tagged with the peer uid so the timeline shows
      // exactly when a fresh link replaced a dead one.
      linkdiag.record('makeLink', { relayOnly: !!relayOnly, polite }, { uid: uid || id })
      return link
    },
    [addPeer, updatePeer, upsertTransfer, removePeer, subscribeKnown],
  )
  makeLinkRef.current = makeLink

  // ---- bootstrap -----------------------------------------------------------
  useEffect(() => {
    let cancelled = false
    // Browser gates use ?test=1 to inspect the REAL live links (a `ready`
    // label alone is not proof that the data channel opened).
    try {
      if (new URLSearchParams(window.location.search).has('test')) {
        window.__tunlionTestLinks = linksRef.current
        window.__tunlionTestReconnect = () => sigRef.current?.dropForTest?.()
        // The signaling socket's transport state, for gates that must tell a
        // stalled long-poll from a socket that is merely idle.
        window.__tunlionTestSocket = () => {
          const s = sigRef.current?.socket
          const e = s?.io?.engine
          const t = e?.transport
          return { id: s?.id, connected: !!s?.connected, suspended: !!sigRef.current?.suspended, engine: e?.readyState, transport: t?.name, tstate: t?.readyState, polling: t?._polling, writable: t?.writable, buffered: e?.writeBuffer?.length }
        }
      }
    } catch {}
    // Re-runnable: a failed setup is run again when the person retries (a
    // fresh latch per run, see signalGate), never on its own.
    const setup = async (run) => {
      // Auto room ('people near you' via shared network) unless the URL pins one.
      // Both requests go out together: the room does not depend on the config,
      // and in series they cost one extra round trip before the socket opens.
      const urlRoom = roomFromUrl()
      const autoP = urlRoom ? null : fetch(api('/api/room')).then((r) => r.json())
      autoP?.catch(() => {}) // a config failure must not leave this one unhandled
      const cfg = await fetch(api('/api/config')).then((r) => r.json())
      if (cancelled) return
      cfgRef.current = cfg
      setSignalingKind(cfg.signaling)

      let room, scope
      if (urlRoom) {
        room = urlRoom
        scope = urlRoom.startsWith('code-') ? 'code' : 'link'
        if (scope === 'code') setRoomCode(urlRoom.slice(5))
      } else {
        const auto = await autoP
        room = auto.room
        scope = 'auto'
        setNetwork(auto.network)
      }
      if (cancelled) return
      setRoomId(room)
      roomIdRef.current = room
      setRoomScope(scope)

      const sig = await createSignaling(cfg)
      if (cancelled) { sig.leave?.(); sig.suspend?.(); return } // a cleaned-up mount keeps no channel
      sigRef.current = sig
      run.built = true // from here a failure is final: a second channel would fight this one
      installTel(tabUid())
      linkdiag.installEnv() // link-diagnostics: env/network taps (vis, online, conn, pagehide)
      const myName = myNameRef.current || loadDeviceName()
      myNameRef.current = myName
      // Diagnostic marker: which page-load generation this document is. It is
      // not a secret and is never used for trust; it makes reload/bfcache
      // behavior observable in a browser without reading internal state.
      try { document.documentElement.setAttribute('data-session-generation', genRef.current) } catch {}

      // C30: the convergent session. Its level-triggered loop owns session-state
      // repair (room membership + channel subscriptions + lease), replacing the
      // rejoin belt (#14), subscribeKnown's ack-retry/45s-reconcile, and the
      // pair-create lease refresh. The explicit sig.join below stays for instant
      // welcome UX; the loop is the guarantee underneath.
      const session = createSession(sig, tel, (digestPeers) => {
        // C30 phase 2: the server's roster rode in on the sync digest, a
        // missed peer-joined/left self-corrects here. Channel-introduced
        // links are exempt (room-independent); absence must hold for TWO
        // consecutive digests (one can race a join in flight) AND the link's
        // own transport must be gone. A signaling reconnect can omit a peer
        // whose data channel is still carrying a shell (#513); dropping it on
        // presence alone would tear down exactly the live link the daemon now
        // defers. Decision is pure in net/app/recovery.js.
        const verdict = reconcileDigest({
          peers: digestPeers,
          present: new Set(digestPeers.map((p) => p.id)),
          links: [...linksRef.current].map(([id, l]) => ({ id, live: linkIsLive(l) })),
          channelPids: new Set(expectedSecretRef.current.keys()),
          misses: digestAbsentRef.current,
        })
        digestAbsentRef.current = verdict.misses
        for (const p of verdict.adopt) {
          tel('digest-adopt', { peer: String(p.id).slice(-6) })
          makeLinkRef.current?.({ id: p.id, name: p.name, uid: p.uid })
        }
        for (const pid of verdict.drops) {
          tel('digest-drop', { peer: pid.slice(-6) })
          linksRef.current.get(pid)?.close('digest-drop')
          linksRef.current.delete(pid)
          removePeer(pid)
          setPendingKeeps((prev) => prev.filter((k) => k.peerId !== pid))
        }
      })
      sessionRef.current = session

      sig.on('welcome', ({ id, peers: existing }) => {
        // Idempotent: also fires on every reconnect AND every room switch
        // (and the rejoin belt adds a second one). Tear down stale ROOM links
        // and rebuild from the fresh roster, but keep channel-introduced
        // known devices: they're in no room roster, so wiping them here made
        // the tile flash in (subscribe → known-peer) and out (next welcome),
        // observed live ("connecting and then gotcha… it disappears").
        myIdRef.current = id // set before makeLink so politeness can be computed (#1)
        session.rejoined() // a join dropped this socket's channel subscriptions
        for (const [pid, l] of [...linksRef.current]) {
          if (expectedSecretRef.current.has(pid)) continue // known device, room-independent
          // G-i: a signaling reconnect (our OWN socket blipped, welcome
          // re-fires) must NOT tear down a HEALTHY P2P link. The data channel
          // is peer-to-peer and independent of the signaling socket; nuking it
          // here interrupts an in-flight transfer for no reason (the gate-6
          // browser-churn flake; and any user's WiFi blip mid-send). Keep a
          // connected link; only rebuild dead ones. (The remote's sid is the
          // map key and is unaffected by OUR reconnect, so no re-key needed.)
          if (l.pc?.connectionState === 'connected') continue
          l.close('welcome-link-not-connected')
          linksRef.current.delete(pid)
          removePeer(pid)
        }
        setMe({ id, name: myNameRef.current || myName, color: colorFor(id) })
        setConnected(true)
        connectedRef.current = true
        // The room join is answered: a code typed before this is claimed now,
        // and an away hint given before it is sent.
        if (gateRef.current.opened(sig) && awayWantedRef.current) sig.away?.(true)
        existing.forEach((p) => makeLink({ id: p.id, name: p.name, uid: p.uid }))
        subscribeKnown() // re-introduce any known device the wipe-era logic lost
      })
      sig.on('peer-joined', ({ id, name, uid }) => {
        if (uid && uid === uidRef.current) return
        // The ceremony's partner left a moment ago and is back (a rejoin of
        // the room, possibly under a fresh sid): keep the ceremony, rebound
        // to this sid; the fresh link carries the confirmation.
        const gone = pakeLeftRef.current
        if (gone && isSamePeerBack(gone, { id, uid }) && pakeRef.current && !pakeRef.current.secret) {
          clearTimeout(gone.timer)
          pakeLeftRef.current = null
          if (pakePeerRef.current !== id) pakePeerRef.current = id
          tel('pake-peer-back', { peer: id.slice(-6), after: Date.now() - gone.at })
        }
        const existing = linksRef.current.get(id)
        if (existing) {
          // A re-announce (e.g. a name change on rejoin) must relabel the row,
          // not be swallowed because the link already exists.
          existing.name = name
          updatePeer(id, { name })
          return
        }
        makeLink({ id, name, uid })
      })
      sig.on('peer-left', ({ id }) => {
        // The CLI ends a ceremony it refuses (wrong code, failed confirmation)
        // by leaving. Without this the browser would sit on "paired" forever.
        // But a peer that leaves and promptly rejoins (a room re-join on the
        // same network) has not refused anything: wait PEER_LEFT_GRACE_MS for
        // it to come back before failing.
        if (id && id === pakePeerRef.current && pakeRef.current && !pakeRef.current.secret) {
          if (pakeLeftRef.current) clearTimeout(pakeLeftRef.current.timer)
          const gone = { id, uid: linksRef.current.get(id)?.peerUid || null, at: Date.now(), timer: null }
          gone.timer = setTimeout(() => {
            if (pakeLeftRef.current !== gone) return
            pakeLeftRef.current = null
            failPairingRef.current?.('the other device ended the pairing before it finished. Usually the code was mistyped or already used. Nothing was stored; ask for a fresh code.', 'peer-left')
          }, PEER_LEFT_GRACE_MS)
          pakeLeftRef.current = gone
          tel('pake-peer-left-grace', { peer: id.slice(-6) })
        }
        const leaver = linksRef.current.get(id)
        if (decideOnPeerLeft(leaver) === 'keep') {
          // Signalling and the data channel are independent: the link carries on
          // and ends by its own liveness if the peer is really gone.
          log.debug('rtc: signalling says the peer left but its data link is live, keeping it', id.slice(-6))
          tel('peer-left-kept', { peer: id.slice(-6) })
          return
        }
        provenRef.current.delete(id)
        leaver?.close('peer-left')
        linksRef.current.delete(id)
        removePeer(id)
        setPendingKeeps((prev) => prev.filter((k) => k.peerId !== id)) // moot now (C27)
      })
      // The relay says a newer page load/tab for THIS device has taken over.
      // Stop talking instead of fighting it: an automatic rejoin would make
      // two tabs supersede each other forever. A reload (new generation) is
      // the intentional way back, and loses no pairing (localStorage stays).
      sig.on('session-superseded', ({ reason } = {}) => {
        if (supersededRef.current) return
        if (reason === 'page-closed') {
          // Our own departure, confirmed: only this device's token at its
          // current generation can close the session, so no other tab took
          // over. Suspending here left a bfcache-restored page dead (it showed
          // "a newer tab took over" and never rejoined). Hidden: pageshow
          // rotates the generation and rejoins. Visible, and the generation
          // was not already rotated since (the echo raced a restore, or a
          // duplicated tab closed this page's shared generation): rejoin now
          // under a fresh generation.
          tel('session-closed-echo', { hidden: pageHiddenRef.current })
          if (pageHiddenRef.current) return
          if (closedGenRef.current && closedGenRef.current !== genRef.current) return
          rejoinFreshRef.current?.()
          sessionRef.current?.kick()
          return
        }
        supersededRef.current = true
        tel('session-superseded', {})
        for (const link of linksRef.current.values()) link.close('session-superseded')
        linksRef.current.clear()
        setPeers([])
        setPendingKeeps([])
        setPendingPakeKeep([])
        sessionRef.current?.stop()
        sigRef.current?.suspend?.() // never replay this retired generation
        setConnected(false)
        connectedRef.current = false
        setSuperseded(reason === 'capacity'
          ? 'The server is at capacity for new sessions right now. Try again shortly.'
          : 'A newer tab or reload for this device took over the session.')
      })
      // A live device was renamed. Keep the SAME peer/link row and just relabel
      // it (a new peer-joined would be ignored for an existing sid anyway).
      sig.on('peer-updated', ({ id, name, uid }) => {
        if (!id || !name) return
        if (uid && uid === uidRef.current) return
        const link = linksRef.current.get(id)
        if (link) link.name = name
        updatePeer(id, { name })
      })
      // C12: a known device came online (matched one of our secret-derived
      // channels): link to it regardless of rooms. Both sides receive this;
      // the polite/impolite roles sort out who offers.
      sig.on('known-peer', ({ id, name, uid, channel }) => {
        if (!id || uid === uidRef.current) return // our own other session
        const dev = channelMapRef.current.get(channel)
        if (!dev) return
        expectedSecretRef.current.set(id, dev)
        tel('known-peer', { peer: id.slice(-6) })
        if (!linksRef.current.has(id)) makeLink({ id, name: name || dev.name, uid })
        // Mark the tile as a remembered device: the UI renders it distinctly
        // (room-independent: it's here because of the pairing, not the room).
        updatePeer(id, { known: dev.name, knownId: dev.id, oneSided: false })
      })
      sig.on('known-peer-left', ({ id }) => {
        expectedSecretRef.current.delete(id)
        const l = linksRef.current.get(id)
        if (l) {
          l.close('known-peer-left')
          linksRef.current.delete(id)
          removePeer(id)
        }
      })
      sig.on('signal', ({ from, data }) => {
        // L1-a: PAKE messages ride the opaque `signal` relay. If we have a
        // pending v2 pairing, route pake-msg/pake-confirm into the PAKE machine
        // (creating the PakePairing on first contact), OUT of the WebRTC path.
        if (data?.type === 'pake-msg' || data?.type === 'pake-confirm' || data?.type === 'pake-refused') {
          // A copy from the peer we already confirmed: it re-sends until it
          // hears our confirmation, so ours was lost. Its ceremony answers.
          const done = pakeDoneRef.current
          if (done && done.peerId === from && (data.np == null || data.np === done.pairing.nameplate)) {
            done.pairing.onSignal(data)
            return
          }
          const partner = pakePartnerFor({
            bound: pakeRef.current ? pakePeerRef.current : null,
            from,
            isMsg: data.type === 'pake-msg',
            np: data.np,
            ourNp: pendingPakeRef.current?.nameplate,
            haveK: !!pakeRef.current?.haveK,
          })
          if (partner === 'ignore') return
          if (partner === 'switch') {
            // The first link was a bystander in the room: run the ceremony
            // with the peer that named our code, from a fresh element.
            log.debug('pairing: the first link was a bystander; switching to', from.slice(-6))
            pakeRef.current = null
            pakePeerRef.current = null
          }
          ensurePakePairing(from)
          if (pakeRef.current && pakePeerRef.current === from) {
            pakeRef.current.onSignal(data)
            // The host's element made this temporary access: from now on the
            // link speaks only that session's vocabulary.
            const l = pakeRef.current.temporary && linksRef.current.get(from)
            if (l) l.temporaryMode = true
            drivePake()
          }
          return
        }
        // The pairing partner asks this browser to prove its device key on
        // the link the PAKE confirmation bound (both DTLS fingerprints), so
        // the Pair and grants it records name this key. Only the partner of
        // this ceremony is answered.
        if (data?.type === 'identity-nonce-challenge') {
          const partner = pakePeerRef.current === from || pakeDoneRef.current?.peerId === from
          const fps = linksRef.current.get(from)?.fingerprints() || null
          if (partner) {
            // Without a single fingerprint pair this says so (`link`), and
            // the pairing fails with that reason rather than waiting.
            respondToChallenge(data, fps, {
              send: (frame) => sigRef.current.signal(from, frame),
              onVersion: (which) => versionStopRef.current(from, which),
            })
          }
          return
        }
        let link = linksRef.current.get(from)
        if (!link) {
          // Only an incoming offer may create a new link; ignore stray answers/
          // candidates from peers we don't know about (#7).
          if (data?.type === 'description' && data.description?.type === 'offer') {
            link = makeLink({ id: from, name: from })
          } else {
            return
          }
        }
        link.enqueueSignal(data) // ordered per-peer dispatch (#2)
      })
      // One-time pairing (#11): the server matched us with the code's other
      // party; the code is burned; move both into the private room.
      sig.on('pair-matched', ({ room }) => {
        log.debug('pair matched, joining room')
        setRoomCode(null)
        // Re-join even when `room` is the one we are in (same network): a CLI
        // creator takes the peer that JOINS after its code was claimed as the
        // claimer, so skipping this no-op move strands it. The creator side
        // instead tolerates the leave + join (PEER_LEFT_GRACE_MS).
        rejoinRef.current?.(room, 'pair')
      })
      sig.on('pair-used', () => {
        // Our code was claimed: the new person is joining OUR room (we never
        // moved). Clear the code; mint another to add another person.
        setRoomCode(null)
        setRoomScope((s) => (s === 'code' ? prevScopeRef.current || 'auto' : s))
      })
      sig.on('pair-error', ({ error, why }) => {
        log.warn('pairing failed:', error, why || '')
        // Only translate CLAIM failures (we typed a code) into user-facing
        // status. A create-side collision ('taken') is handled by generateCode's
        // own retry and must not flash an error here.
        if (error !== 'taken') setPairStatus({ failure: pairFailureKey(error, why), text: pairErrorSentenceIn(pairWords.words, error, why) })
        setRoomCode(null)
        setRoomScope((s) => (s === 'code' ? prevScopeRef.current || 'auto' : s))
      })

      // Reflect transport up/down in the UI (the rejoin itself is automatic),
      // and refresh ICE config on reconnect (TURN creds are time-limited, #9).
      sig.on('status', ({ connected: up }) => {
        tel(up ? 'socket-up' : 'socket-down', {})
        linkdiag.record('signal', { state: up ? 'connect' : 'disconnect' }) // signaling status change

        // info = socket connected (a lifecycle landmark); a drop is debug,
        // the rejoin is automatic, so it's not a user-actionable warning.
        if (up) log.info('socket connected')
        else log.debug('socket disconnected (auto-reconnecting)')
        if (!up) telFlush()
        setConnected(up)
        connectedRef.current = up
        if (up) {
          fetch(api('/api/config')).then((r) => r.json()).then((c) => { cfgRef.current = c }).catch(() => {})
          // C30: a reconnect gives us a fresh sid that the server dropped from
          // its room + subscriptions (#14 roomless ghost; C12 lost channels).
          // The convergent session re-ensures BOTH on socket-up: room and
          // channels are both in `desired`, one idempotent sync repairs them.
          // No bespoke rejoin belt, no separate re-subscribe. invalidate()
          // first: the fresh sid voids the last confirmation, so the kick emits
          // even inside the 30s staleness window (else: roomless-ghost lag).
          session.invalidate()
          session.kick()
        }
      })

      // Seed the convergent session with our room, then fire the initial join
      // for instant welcome UX. From here the session loop owns the repair.
      session.setRoom(room, myName, uidRef.current, genRef.current)
      sig.join(room, myName, uidRef.current, genRef.current)
      session.kick() // independent of subscribeKnown (which no-ops with 0 devices)
      subscribeKnown()
    }
    const runSetup = () => {
      const run = { built: false } // per run: a remount's stale sigRef must not count
      setup(run).catch((e) => {
        if (cancelled) return // a cleaned-up mount's failure is not this page's
        // /api/config or /api/room failed: no channel on this run. Anything
        // waiting for it is told so instead of waiting in silence.
        log.warn('signalling setup failed:', e?.message || e)
        tel('signalling-setup-failed', {})
        // Only a run that failed before building its channel can be re-run;
        // a second channel on this page would fight the first.
        if (run.built) gateRef.current.setSetup(null)
        gateRef.current.setupFailed(e)
        // Nobody may be acting on this page (a room URL opened and left), so a
        // failed first fetch (a network change, a server restart) is retried by
        // the page itself, bounded. A run that already built its channel is
        // final: only a reload helps.
        const wait = run.built ? null : setupRetryDelayMs(setupFailuresRef.current++)
        if (wait != null) {
          log.info('signalling setup will be retried in', wait, 'ms')
          setupRetryTimerRef.current = setTimeout(() => {
            setupRetryTimerRef.current = null
            if (!cancelled) gateRef.current.current() // a failed latch is replaced and the setup re-run
          }, wait)
        }
      })
    }
    gateRef.current.setSetup(runSetup)
    runSetup()
    return () => {
      cancelled = true
      clearTimeout(setupRetryTimerRef.current)
      setupRetryTimerRef.current = null
      setupFailuresRef.current = 0
      sessionRef.current?.stop() // clear the 5s loop (HMR/unmount leak otherwise)
      if (pakeTickRef.current) clearInterval(pakeTickRef.current)
      pakeTickRef.current = null
      sigRef.current?.leave()
      // A remount (dev StrictMode, HMR) builds a new channel: a ready or failed
      // latch is replaced; a pending one carries its queued claim over.
      gateRef.current.reset()
      linksRef.current.forEach((l) => l.close('effect-cleanup'))
      linksRef.current.clear()
    }
  }, [makeLink, removePeer, subscribeKnown])

  // ---- actions -------------------------------------------------------------
  const sendFiles = useCallback((peerId, fileList) => {
    linksRef.current.get(peerId)?.sendFiles(fileList)
  }, [])

  const acceptTransfer = useCallback((transferId) => {
    const peerId = transferOwner.current.get(transferId)
    linksRef.current.get(peerId)?.acceptTransfer(transferId)
  }, [])

  const declineTransfer = useCallback((transferId) => {
    const peerId = transferOwner.current.get(transferId)
    linksRef.current.get(peerId)?.declineTransfer(transferId)
  }, [])

  const saveTransfer = useCallback(
    (transferId) => {
      const t = transfers.find((x) => x.id === transferId)
      if (!t?.url) return
      const a = document.createElement('a')
      a.href = t.url
      a.download = t.name
      a.click()
    },
    [transfers],
  )

  const clearTransfer = useCallback((transferId) => {
    partialsRef.current.delete(transferId) // dismissing a paused transfer frees its bytes
    outgoingRef.current.delete(transferId)
    transferStatusRef.current.delete(transferId)
    setTransfers((prev) => {
      const t = prev.find((x) => x.id === transferId)
      if (t?.url) URL.revokeObjectURL(t.url)
      return prev.filter((x) => x.id !== transferId)
    })
  }, [])

  // ---- room switching (Part B: pair across networks with a code) -----------
  // (referenced from the bootstrap pair-matched handler via ref)
  // Reuses the live socket: drop the current peers, leave, and re-join. No reload.
  // Callers hold a ready channel (the pair-matched handler, useAutoRoom after
  // waiting for it), so a missing one is a bug that throws, never a no-op.
  const rejoin = useCallback((newRoomId, scope) => {
    const sig = sigRef.current
    // Room peers go; a remembered device's link does not depend on the room.
    const { close, keep } = decideRoomSwitchLinks({ linkIds: [...linksRef.current.keys()], knownIds: [...expectedSecretRef.current.keys()] })
    for (const id of close) {
      linksRef.current.get(id)?.close('room-switch')
      linksRef.current.delete(id)
    }
    setPeers((ps) => ps.filter((p) => keep.includes(p.id)))
    setConnected(false)
    sig.leave()
    setRoomId(newRoomId)
    roomIdRef.current = newRoomId
    setRoomScope(scope)
    // C30: update the convergent session's desired room BEFORE the join, else
    // the next 5s sync re-asserts the OLD room and the server moves us back.
    // setRoom + kick = the deliberate switch; the loop then keeps it.
    sessionRef.current?.setRoom(newRoomId, myNameRef.current, uidRef.current, genRef.current)
    sig.join(newRoomId, myNameRef.current, uidRef.current, genRef.current)
    sessionRef.current?.kick()
  }, [])

  // One-time pairing (#11): claim a spoken code. On success the server emits
  // pair-matched to BOTH parties and the code is burned forever.
  const rejoinRef = useRef(null)

  // Make (or load) this browser's device key up front, so a pairing's or a
  // link's challenge is answered without waiting for key generation.
  useEffect(() => { deviceKey().catch((e) => log.debug('no device key:', e?.message || e)) }, [])

  // L1-a: finalize a completed PakePairing, store the device under K-derived
  // secret with its agreed caps, or surface the refusal. Idempotent.
  const finalizePake = useCallback(() => {
    const p = pakeRef.current
    if (!p) return
    if (p.secret || p.aborted) {
      if (pairTimerRef.current) clearTimeout(pairTimerRef.current)
      pairTimerRef.current = null
    }
    if (p.secret) {
      const peerId = pakePeerRef.current
      pakeDoneRef.current = { peerId, pairing: p }
      const name = (peerId && linksRef.current.get(peerId)?.name) || 'device'
      // Temporary access: nothing is remembered. The secret only binds the
      // proofs of this session; the agreement runs on this link and ends
      // with it, at its time limit, or when either side ends it.
      if (p.temporary) {
        startTemporaryRef.current(peerId, name, p)
        tel('pake-temporary', { peer: String(peerId).slice(-6) })
        setPairStatus('temporary')
        pakeRef.current = null
        pendingPakeRef.current = null
        return
      }
      // L1-a EPHEMERAL transfer-auth (receiveWithCode): the SAME ceremony runs,
      // but the agreed secret is DISCARDED, it only authenticated the link
      // (mutual auth, MITM-detectable). NO device is remembered. The peer is now
      // trusted for THIS session's incoming transfer; mark the link verified so
      // the existing transfer UI treats it as an authenticated sender.
      if (pendingPakeRef.current?.ephemeral) {
        if (peerId) {
          const link = linksRef.current.get(peerId)
          if (link) link._verified = true
          updatePeer(peerId, { verified: name })
          ephemeralAuthRef.current.add(peerId)
          // The sender may have offered before this ceremony finished on our
          // side: accept what the code now covers instead of leaving it waiting.
          if (link) for (const tid of offersCoveredNow(link.transfers.values(), { byCode: true })) link.acceptTransfer(tid)
        }
        tel('pake-transfer-authed', { peer: String(peerId).slice(-6) })
        setPairStatus('connected') // authenticated; ready to receive (secret discarded)
        pakeRef.current = null
        pendingPakeRef.current = null
        return
      }
      // K is agreed, pairing crypto succeeded. But remembering is a separate
      // trust grant (C27): queue a consent prompt instead of storing silently.
      // Capture secret/caps/name NOW, before we null pakeRef below. Dedup by
      // peerId so the per-tick drivePake doesn't enqueue twice.
      // Suggest a name no other remembered device uses (identity is the
      // secret; two devices may share a display name).
      const proven = provenRef.current.get(peerId)
      const suggested = uniqueName(devicesLoad(), name, proven ? [proven] : [])
      setPendingPakeKeep((prev) => (prev.some((k) => k.peerId === peerId) ? prev : [...prev, { peerId, name: suggested, secret: p.secret, caps: p.caps }]))
      tel('pake-paired', { peer: String(peerId).slice(-6) })
      setPairStatus('paired')
      pakeRef.current = null
      pendingPakeRef.current = null
    } else if (p.aborted) {
      tel('pake-refused', { why: p.aborted })
      setPairStatus(`pairing refused: ${p.aborted}`)
      pakeRef.current = null
      pendingPakeRef.current = null
    }
  }, [subscribeKnown])

  // Start the guest side of temporary access on the confirmed link.
  const startTemporary = useCallback(async (peerId, name, p) => {
    const link = peerId && linksRef.current.get(peerId)
    const fail = (reason) => setTemporaryAccess({ peerId, name, phase: 'ended', reason, scope: [], shell: false, lifetime: null })
    if (!link) return fail('the other device left')
    link.temporaryMode = true
    let rec
    try { rec = await deviceKey() } catch { return fail('this browser cannot hold a device key, so it cannot prove itself') }
    const guest = new TemporaryGuest({
      binding: p.temporary.binding,
      secret: p.secret,
      localPeer: unhexBytes(rec.cert.devicePub),
      send: (m) => link.sendAccess(m),
      sign: async (bytes) => new Uint8Array(await crypto.subtle.sign('Ed25519', rec.privateKey, bytes)),
      verify: async (pub, msg, sig) => {
        const key = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify'])
        return crypto.subtle.verify('Ed25519', key, sig, msg)
      },
      onChange: (view) => {
        setTemporaryAccess({ peerId, name, ...view })
        updatePeer(peerId, { temporary: view.phase, shell: view.phase === 'active' && view.shell })
        // A terminal stays open only while the agreement is active AND its
        // scope has the shell: a narrowing that removed it, or a revision
        // under review, closes it.
        if (terminalMustClose(view)) link.closePty()
        if (view.phase === 'ended') {
          // Stop the clock. The host closes the link when its side of the
          // end exchange finishes.
          clearInterval(temporaryTickRef.current)
          temporaryTickRef.current = null
        }
      },
    })
    link.temporary = guest
    temporaryRef.current = guest
    setTemporaryAccess({ peerId, name, ...guest.view() })
    clearInterval(temporaryTickRef.current)
    temporaryTickRef.current = setInterval(() => guest.tick(), 1000)
    try { await guest.start() } catch (e) { guest.end(String(e?.message || e)) }
  }, [updatePeer])
  startTemporaryRef.current = startTemporary

  const acceptTemporary = useCallback(() => { temporaryRef.current?.accept() }, [])
  const declineTemporary = useCallback(() => { temporaryRef.current?.decline() }, [])
  const endTemporary = useCallback(() => { temporaryRef.current?.leave() }, [])

  // L1-a: lazily create the PakePairing for `peerId` from the pending config
  // (set by generateCode/pairWithCode). Binds the SPAKE2 session to THIS peer.
  const ensurePakePairing = useCallback((peerId) => {
    if (pakeRef.current && pakePeerRef.current === peerId) return pakeRef.current
    const cfg = pendingPakeRef.current
    if (!cfg || !pakeReadyRef.current) return null
    pakePeerRef.current = peerId
    pakeDoneRef.current = null
    pakeRef.current = new PakePairing({
      nameplate: cfg.nameplate,
      password: cfg.password,
      caps: PAIR_V2_CAPS,
      // A code this browser entered: the host's first element may make it
      // temporary access (pakePairing.js), never the other way round.
      claimer: !!cfg.claim,
      // Read the bound sid at call time: a partner that rejoined under a
      // fresh sid is rebound in peer-joined, and the ceremony follows it.
      sendSignal: (payload) => sigRef.current.signal(pakePeerRef.current || peerId, payload),
      getFingerprints: () => linksRef.current.get(pakePeerRef.current || peerId)?.fingerprints() || null,
      getStaleFingerprints: () => {
        const sid = pakePeerRef.current || peerId
        return closedLinks(closedLinksRef.current, [sid, linksRef.current.get(sid)?.peerUid])
      },
    })
    // C30: a lost element or confirmation is re-sent on backoff by the
    // ceremony; this tick gives it the chance. It stops with the ceremony.
    if (!pakeTickRef.current) {
      pakeTickRef.current = setInterval(() => {
        const p = pakeRef.current
        if (!p) {
          clearInterval(pakeTickRef.current)
          pakeTickRef.current = null
          return
        }
        p.tick()
        drivePakeRef.current()
      }, 100)
    }
    setPairStatus('pairing')
    if (pairTimerRef.current) clearTimeout(pairTimerRef.current)
    pairTimerRef.current = setTimeout(() => {
      pairTimerRef.current = null
      failPairingRef.current?.('the other device did not finish pairing. Nothing was stored. Check the code and ask for a fresh one if it was already used.', 'timeout')
    }, 40000)
    return pakeRef.current
  }, [])

  // L1-a: drive the active pairing one step (idempotent). Called when a link
  // comes up, on each inbound PAKE signal, and from a short poll for the
  // fingerprint-dependent confirm step.
  const drivePake = useCallback(() => {
    const p = pakeRef.current
    if (!p) return
    if (!p.aborted && !p.secret) {
      p.sendOurMessage()
      p.tryConfirm()
    }
    finalizePake()
  }, [finalizePake])
  drivePakeRef.current = drivePake

  const clearPairTimeout = useCallback(() => {
    if (pairTimerRef.current) clearTimeout(pairTimerRef.current)
    pairTimerRef.current = null
  }, [])

  // End an unfinished ceremony with `msg`. Safe to call when nothing is
  // pending: a finished ceremony has already nulled both refs.
  const failPairing = useCallback((msg, why) => {
    clearPairTimeout()
    if (!pendingPakeRef.current && !pakeRef.current) return
    if (pakeRef.current?.secret) return
    tel('pake-failed', { why })
    if (pakeLeftRef.current) clearTimeout(pakeLeftRef.current.timer)
    pakeLeftRef.current = null
    setPairStatus(msg)
    pakeRef.current = null
    pakePeerRef.current = null
    pendingPakeRef.current = null
  }, [clearPairTimeout])

  failPairingRef.current = failPairing

  versionStopRef.current = (peerId, which) => {
    // Nothing was sent to it either way; only the code partner is stopped.
    if (versionMismatchAction({ peerId, ceremonyPeer: pakePeerRef.current, finishedPeer: pakeDoneRef.current?.peerId }) !== 'stop') {
      tel('peer-version-ignored', { which })
      return
    }
    clearPairTimeout()
    tel('peer-version', { which })
    pakeRef.current = null
    pakePeerRef.current = null
    pendingPakeRef.current = null
    pakeDoneRef.current = null
    ephemeralAuthRef.current.delete(peerId)
    setPendingPakeKeep((prev) => prev.filter((k) => k.peerId !== peerId))
    const link = linksRef.current.get(peerId)
    if (link) { try { link.close('peer-version-refused') } catch {} linksRef.current.delete(peerId) }
    removePeer(peerId)
    setPairStatus(versionStatus(which))
  }

  const armPairTimeout = useCallback((ms) => {
    if (pairTimerRef.current) clearTimeout(pairTimerRef.current)
    pairTimerRef.current = setTimeout(() => {
      pairTimerRef.current = null
      // A claim still waiting for the channel never reached the server: the
      // code is unused, so say that rather than blame the other device.
      if (pairTimeoutReason(pendingPakeRef.current) === 'unreached') {
        failPairing(UNREACHED, 'no-signalling')
        return
      }
      failPairing('the other device did not finish pairing. Nothing was stored. Check the code and ask for a fresh one if it was already used.', 'timeout')
    }, ms)
  }, [failPairing])

  // Claim a typed code's nameplate exactly once, as soon as the channel is
  // ready. Until then the box says it is connecting; the pair timeout armed by
  // the caller still bounds the whole attempt. A failed channel, or a
  // superseded attempt, sends nothing; the former says why.
  const claimWhenReady = useCallback((attempt) => {
    setPairStatus('pairing')
    claimOnce(gateRef.current, attempt, {
      isCurrent: () => pendingPakeRef.current === attempt,
      onQueued: () => { setPairStatus('connecting'); tel('pair-claim-queued', {}) },
      send: (sig) => { sig.pairClaimV2(attempt.nameplate); setPairStatus('pairing') },
    }).then((outcome) => {
      if (pendingPakeRef.current !== attempt) return
      if (outcome === 'unreached') failPairing(UNREACHED, 'no-signalling')
      else if (outcome === 'final') failPairing(SETUP_BROKEN, 'setup-broken')
      else if (outcome === 'send-failed') failPairing(SEND_FAILED, 'send-failed')
    })
  }, [failPairing])

  const pairWithCode = useCallback(async (code) => {
    const clean = String(code).trim()
    if (!clean) return
    // L1-a (PAKE v2): parse the typed code CLIENT-SIDE; send ONLY the nameplate
    // to the server. The password (words) feeds SPAKE2 and never leaves here.
    setPairStatus(null) // clear any stale failure from a previous attempt
    await pakeReady()
    pakeReadyRef.current = true
    // Parse with the SHARED WASM normCode/splitCode (via parseSpokenCode) so the
    // browser's view of {nameplate, password} is byte-identical to the CLI's:
    // SPAKE2 hashes exactly this `password`, so any drift between an inline
    // validator and the real split would silently break key agreement. A valid
    // PAKE code is `words…-NNNN`: a numeric trailing nameplate (3-5 digits,
    // matching the server's _NAMEPLATE_RE) AND at least one word of password
    // before it. The error cases below are derived from the shared split, not a
    // separate regex, keeping a clear case-specific message.
    const { nameplate, password } = parseSpokenCode(clean)
    const numericNameplate = /^[0-9]{3,5}$/.test(nameplate)
    if (!numericNameplate) {
      // The shared split's trailing group isn't a numeric nameplate (no number
      // at all, or a partial/typo'd code): there is nothing for the server to
      // route on.
      setPairStatus('that code is missing its number. A full code ends in a 3-5 digit number, e.g. brave-otter-3141')
      return
    }
    if (!password) {
      // A bare number with no words before it: nothing for SPAKE2 to hash.
      setPairStatus('that does not look like a full code. Type the whole thing, e.g. brave-otter-3141')
      return
    }
    const attempt = { nameplate, password, claim: true }
    pendingPakeRef.current = attempt
    armPairTimeout(60000)
    claimWhenReady(attempt)
  }, [armPairTimeout, claimWhenReady])

  // L1-a: RECEIVE WITH CODE, claim a transfer code, run the SAME ephemeral
  // SPAKE2 ceremony as pairWithCode, but DISCARD the agreed secret (it only
  // authenticates the link; no device is remembered). After the ceremony
  // confirms, the existing transfer machinery (PeerLink file-offer → onTransfer
  // → acceptTransfer → file-data → file-end → delivery-ack) delivers the file.
  // Sibling to pairWithCode: the ONLY difference is `ephemeral:true`, which
  // makes finalizePake discard rather than queue a remember-consent.
  const receiveWithCode = useCallback(async (code) => {
    const clean = String(code).trim()
    if (!clean) return
    setPairStatus(null)
    await pakeReady()
    pakeReadyRef.current = true
    // Parse with the SHARED WASM normCode/splitCode so {nameplate, password} is
    // byte-identical to the CLI sender, SPAKE2 hashes exactly this password.
    const { nameplate, password } = parseSpokenCode(clean)
    const numericNameplate = /^[0-9]{3,5}$/.test(nameplate)
    if (!numericNameplate) {
      setPairStatus('that code is missing its number, a full code ends in a 3-5 digit number, e.g. brave-otter-3141')
      return
    }
    if (!password) {
      setPairStatus('that does not look like a full code, type the whole thing, e.g. brave-otter-3141')
      return
    }
    // `ephemeral:true` is the only difference from pairWithCode: the agreed
    // secret authenticates this transfer and is then discarded (never stored).
    const attempt = { nameplate, password, ephemeral: true, claim: true }
    pendingPakeRef.current = attempt
    armPairTimeout(60000)
    claimWhenReady(attempt)
  }, [armPairTimeout, claimWhenReady])

  // Mint a single-use speakable code (or register a chosen keyword). We STAY in
  // the current room while waiting; the big code is shown until it's claimed.
  const generateCodeNow = useCallback(async (keyword) => {
    const kw = typeof keyword === 'string' ? keyword : null // UI passes the click event
    const t0 = Date.now()
    tel('pair-create-click', { up: connectedRef.current, ready: !!gateRef.current.ready })
    // A click while the page still loads waits for the channel, within the
    // same budget a known-down socket gets below, and says so either way: a
    // create that finds no channel must not just do nothing.
    let sig = gateRef.current.ready
    if (!sig) {
      setPairStatus('connecting-server')
      sig = await waitForSignal(gateRef.current, SIGNAL_WAIT_MS)
      if (!sig) {
        tel('pair-create-blocked', { afterMs: Date.now() - t0, before: 'signalling' })
        setPairStatus(unavailableText())
        return null
      }
      setPairStatus((s) => (s === 'connecting-server' ? null : s))
    }
    // C24 zombie fix, measured live: a hidden mobile tab's socket dies ~5s
    // after hiding and takes ~4.3s to recover after refocus, exactly when
    // people tap CREATE CODE. So: if the socket is known-dead, reconnect and
    // wait for it first; and if the mint gets no answer in 5s anyway (stale
    // 'connected' flag after a freeze), reconnect and retry ONCE.
    // Relative to this call, not to the click. The retry below used to share
    // t0, so a socket that took longer than 6s made the retry return at once.
    const waitUp = (ms) =>
      new Promise((res) => {
        const start = Date.now()
        waitUpResolveRef.current = res
        const iv = setInterval(() => {
          if (connectedRef.current || Date.now() - start > ms) {
            clearInterval(iv)
            if (waitUpTimerRef.current === iv) {
              waitUpTimerRef.current = null
              waitUpResolveRef.current = null
            }
            res(connectedRef.current)
          }
        }, 150)
        waitUpTimerRef.current = iv
      })
    if (!connectedRef.current) {
      tel('pair-create-wait-reconnect', {})
      // forceRecover drops a hung websocket onto polling. reconnect() alone
      // retries the same transport and can sit there for the whole timeout.
      if (sig.forceRecover) sig.forceRecover()
      else sig.reconnect?.()
      if (!(await waitUp(12000))) {
        tel('pair-create-blocked', { afterMs: Date.now() - t0 })
        telFlush()
        setPairStatus(NOT_RESPONDING)
        return null
      }
    }
    // L1-a (PAKE v2): mint the WORDS locally; the server allocates ONLY the
    // numeric nameplate. The full code is assembled+displayed from our OWN mint
    // when pair-ok arrives (the server never echoes any words).
    try {
      await pakeReady()
    } catch (e) {
      // The secure-pairing WASM failed to load (e.g. the asset 404'd and the SPA
      // fallback served HTML). Surface it instead of hanging on a click.
      log.debug('pakeReady failed', { err: String(e) })
      setPairStatus("couldn't load the secure-pairing module. Reload the page and try again.")
      return null
    }
    pakeReadyRef.current = true
    // STEERING: a custom string the user typed ("choose your own"). Parse it with
    // the SHARED split (normCode/splitCode via parseSpokenCode) so the words feed
    // SPAKE2 byte-identically; the words are the password, the trailing number (if
    // any) is the user's chosen nameplate. Any number the user supplied is honored
    // ONCE; on collision we auto-pick a fresh nameplate (the number is never
    // load-bearing for the secret). If they supplied no number we always mint one.
    // Use the chosen-code split (trailing group is the nameplate ONLY if numeric;
    // otherwise it's part of the words) so `gigantic-element` keeps both words.
    const custom = kw ? splitChosenCode(kw) : null
    const customPassword = custom && /[a-z]{2,}/.test(custom.password) ? custom.password : null
    let chosenNameplate = custom && /^[0-9]{3,5}$/.test(custom.nameplate) ? custom.nameplate : null
    return new Promise((resolve) => {
      let retried = false
      let settled = false
      let watchdog
      pairCreateResolveRef.current = resolve
      const mintAndCreate = () => {
        // Words: the user's chosen password, else a fresh mint. Nameplate: the
        // user's chosen one (first try) else a fresh mint; subsequent retries
        // always mint fresh (the chosen one collided / timed out).
        const words = customPassword || mintWords()
        const nameplate = chosenNameplate || mintCreatedNameplate()
        chosenNameplate = null // honor a user-chosen number only on the FIRST try
        const full = `${words}-${nameplate}`
        // Stash the password so the eventual peer can run SPAKE2 with us.
        pendingPakeRef.current = { nameplate, password: words, full, askedNameplate: custom?.nameplate || null }
        sig.pairCreateV2(nameplate)
        return full
      }
      // These handlers used to be added on EVERY click and never removed (the
      // Emitter only had on()), so a later pair-error/-code fired every stale
      // handler. off() + the `settled` guard keep each create attempt isolated.
      const cleanup = () => {
        clearTimeout(watchdog)
        pairCreateTimerRef.current = null
        sig.off?.('pair-error', onError)
        sig.off?.('pair-ok', onOk)
        sig.off?.('pair-code', onDowngrade)
      }
      const finish = (val) => {
        if (settled) return
        settled = true
        cleanup()
        pairCreateResolveRef.current = null
        resolve(val)
      }
      const arm = () => {
        watchdog = setTimeout(() => {
          if (!retried) {
            retried = true
            tel('pair-create-retry', { afterMs: Date.now() - t0 })
            if (sig.forceRecover) sig.forceRecover()
            else sig.reconnect?.()
            waitUp(8000).then(() => {
              watchdog = arm()
              mintAndCreate()
            })
          } else {
            tel('pair-create-timeout', { afterMs: Date.now() - t0 })
            telFlush()
            setPairStatus(NOT_RESPONDING)
            finish(null)
          }
        }, 5000)
        pairCreateTimerRef.current = watchdog
        return watchdog
      }
      // Collision: the server says our nameplate is taken, re-mint and retry.
      // If the user had CHOSEN that number, tell them which fresh one we used.
      function onError({ error }) {
        if (error !== 'taken') return
        const asked = pendingPakeRef.current?.askedNameplate
        mintAndCreate()
        const used = pendingPakeRef.current?.nameplate
        if (asked && used && asked !== used) {
          setPairStatus(`that number (${asked}) was busy, we used ${used}`)
        }
      }
      // DOWNGRADE GUARD: a v1-only / out-of-date server answers our v2
      // pair-create with `pair-code` (it minted the whole code) instead of
      // `pair-ok`. We can't pair securely against it, say so loudly instead of
      // waiting forever (this was the silent "create code does nothing" against
      // a stale backend).
      function onDowngrade() {
        tel('pair-create-downgrade', { afterMs: Date.now() - t0 })
        setPairStatus("this server is out of date. It can't create a secure code yet. Try again shortly.")
        finish(null)
      }
      function onOk() {
        const full = pendingPakeRef.current?.full
        tel('pair-create-ok', { rttMs: Date.now() - t0, retried, v: 2 })
        log.debug('pair code ready', { rttMs: Date.now() - t0, retried })
        setRoomCode(full)
        setPairStatus('pairing')
        setRoomScope((s) => {
          if (s !== 'code') prevScopeRef.current = s
          return 'code'
        })
        finish(full)
      }
      watchdog = arm()
      sig.on('pair-error', onError)
      sig.on('pair-ok', onOk)
      sig.on('pair-code', onDowngrade)
      mintAndCreate()
    })
  }, [])

  // Clicks before the channel is ready share one create, so a burst of early
  // clicks mints one code, not one per click, once it opens.
  const generateCode = useCallback((keyword) => {
    const early = createWaitRef.current
    if (shareEarlyCreate(early, gateRef.current.ready, keyword)) return early.p
    const p = generateCodeNow(keyword)
    if (!gateRef.current.ready) {
      const entry = { key: createKey(keyword), p }
      createWaitRef.current = entry
      p.finally(() => { if (createWaitRef.current === entry) createWaitRef.current = null })
    }
    return p
  }, [generateCodeNow])

  rejoinRef.current = rejoin

  const useAutoRoom = useCallback(async () => {
    setRoomCode(null)
    // A room switch needs the channel it switches: wait for it within the
    // create budget, showing that, and say so if it does not come.
    if (!gateRef.current.ready) {
      setPairStatus('connecting-server')
      if (!(await waitForSignal(gateRef.current, SIGNAL_WAIT_MS))) { setPairStatus(unavailableText()); return }
      setPairStatus((s) => (s === 'connecting-server' ? null : s))
    }
    const auto = await fetch(api('/api/room')).then((r) => r.json())
    setNetwork(auto.network)
    rejoin(auto.room, 'auto')
  }, [rejoin])

  // ---- fresh ICE credentials (#9) ------------------------------------------
  // TURN creds in /api/config are time-limited HMACs; a tab open past their TTL
  // would hand stale creds to NEW links. Keep cfgRef fresh in the background.
  const startCfgRefresh = useCallback(() => {
    if (cfgTimerRef.current) clearInterval(cfgTimerRef.current)
    cfgTimerRef.current = setInterval(() => {
      fetch(api('/api/config')).then((r) => r.json()).then((c) => { cfgRef.current = c }).catch(() => {})
    }, 10 * 60 * 1000)
  }, [])
  useEffect(() => {
    startCfgRefresh()
    return () => {
      if (cfgTimerRef.current) clearInterval(cfgTimerRef.current)
      cfgTimerRef.current = null
    }
  }, [startCfgRefresh])

  // ---- resilience: nudge a reconnect when a suspended tab resumes ----------
  // Mobile browsers freeze background tabs and throttle timers, so socket.io's
  // auto-reconnect can stall. When the page becomes visible again, kick it.
  // C21 (brb): going hidden (opening a file picker hides the tab on mobile)
  // tells every connected peer we'll be right back, so they hold the line for
  // the declared window instead of guessing; coming back says so.
  useEffect(() => {
    // P5: a network change is the strongest "a new direct path may exist NOW"
    // signal we can read in a browser (the analog of the Rust client's iface-
    // change re-probe). Nudge every relayed link to re-probe immediately so a
    // wifi/cellular handoff upgrades off relay at once instead of waiting out the
    // backed-off cadence. Covers refocus, `online`, and Network Information API.
    const nudgeUpgradeProbes = () => {
      for (const link of linksRef.current.values()) link.probeUpgradeNow?.()
    }
    // M3/M4: the shared RECOVERY body, extracted from the visibilitychange handler
    // so the SAME repair runs on every "we may be on a new network now" trigger:
    // refocus (visibility/focus), `online`, navigator.connection 'change' (a
    // wifi<->cellular handoff), and a BFCache restore (pageshow persisted). It
    // reconnects signaling, re-ensures room + channels, re-derives known-device
    // channels, re-probes relayed links for a direct path, says we're back, then
    // rebuilds every dead link. Debounced (M3) so a burst of network events (a
    // single handoff often fires online + connection-change + visibility within
    // a few hundred ms) does not thrash the reconnect/rebuild work.
    let recoverTimer = null
    // Set by pagehide; used by pageshow even when a browser restores the same
    // document without `persisted:true`. The generation was possibly retired
    // by our close beacon, so a same-document return must rotate too.
    let pageHideSeen = false
    const runRecovery = () => {
      // A superseded tab stays quiet: rejoining would steal the session back
      // and start a supersede tug-of-war. Only a fresh generation (reload or a
      // persisted-page restore, handled in onPageShow) may take over again.
      if (supersededRef.current) return
      sigRef.current?.reconnect?.()
      sessionRef.current?.kick() // C30: re-ensure room + channels the freeze may have eaten
      subscribeKnown() // re-derive channels in case a secret was stored while hidden
      nudgeUpgradeProbes() // P5: a network change may expose a direct path, re-probe relayed links
      for (const link of linksRef.current.values()) link.sendBack?.()
      // #13 (measured live): two mobile tabs rarely negotiate while both awake,
      // links that failed while WE were frozen stay failed forever. Reset retry
      // budgets (incl. second-wind markers, they share this map) and rebuild
      // every dead link. M3: on a wifi<->cellular handoff the old ICE path is
      // black-holed, so rebuilding 'disconnected'/'failed'/'closed' links is
      // exactly the right response, not just a relay probe.
      attemptsRef.current.clear()
      for (const [id, link] of [...linksRef.current.entries()]) {
        const st = link.pc?.connectionState
        if (shouldRebuildLink(st)) {
          tel('refocus-revive', { peer: id.slice(-6), was: st })
          const { name, peerUid } = { name: link.name, peerUid: link.peerUid }
          link.close('refocus-revive')
          linksRef.current.delete(id)
          makeLinkRef.current?.({ id, name, uid: peerUid })
        }
      }
    }
    const recover = () => {
      // Debounce: collapse a burst of triggers into one repair pass.
      if (recoverTimer) return
      recoverTimer = setTimeout(() => {
        recoverTimer = null
        runRecovery()
      }, 250)
    }
    const sayAway = (on) => {
      awayWantedRef.current = on
      gateRef.current.ready?.away?.(on) // not ready yet: sent when it opens
    }
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        sayAway(false)
        recover()
      } else {
        sayAway(true)
        for (const link of linksRef.current.values()) link.sendBrb?.(120)
      }
    }
    // A file picker (Android: the system picker) backgrounds the tab, and the
    // OS may freeze it before visibilitychange's own emit can leave a
    // long-poll transport. Say so at the click, while the page is still fully
    // running. Capture phase: the file inputs stop the click's propagation.
    const onPickerClick = (e) => {
      const el = e.target
      if (el && el.tagName === 'INPUT' && el.type === 'file') sayAway(true)
    }
    document.addEventListener('click', onPickerClick, true)
    // M3: a network change is a full recovery trigger, not just a relay probe. On
    // wifi<->cellular the active interface (and our public IP) changes, so the old
    // ICE path is dead; recover() reconnects signaling AND rebuilds dead links.
    // (recover() already calls nudgeUpgradeProbes, so the P5 relay probe still
    // runs too.) These also fire `online` immediately on a handoff.
    const onNetworkChange = () => recover()
    // M4: BFCache / iOS Safari. A page can be frozen into BFCache firing ONLY
    // pagehide (not visibilitychange). pagehide is the last reliable synchronous
    // moment, so: close every local RTCPeerConnection, stop the link + session
    // timers, and beacon a generation-tagged close note. Do NOT await anything
    // and do NOT tear down on visibilitychange alone (backgrounding an iPad is a
    // normal thing, not a departure).
    const onPageHide = () => {
      pageHideSeen = true
      pageHiddenRef.current = true
      if (recoverTimer) { clearTimeout(recoverTimer); recoverTimer = null }
      for (const link of linksRef.current.values()) {
        try { link.close('pagehide') } catch {}
      }
      linksRef.current.clear()
      setPeers([]) // those links are gone; a bfcache restore repopulates from the roster
      sessionRef.current?.stop()
      if (cfgTimerRef.current) { clearInterval(cfgTimerRef.current); cfgTimerRef.current = null }
      if (pairTimerRef.current) { clearTimeout(pairTimerRef.current); pairTimerRef.current = null }
      if (pairCreateTimerRef.current) { clearTimeout(pairCreateTimerRef.current); pairCreateTimerRef.current = null }
      if (pairCreateResolveRef.current) {
        const resolveCreate = pairCreateResolveRef.current
        pairCreateResolveRef.current = null
        try { resolveCreate?.(null) } catch {}
      }
      if (secondWindTimerRef.current) { clearTimeout(secondWindTimerRef.current); secondWindTimerRef.current = null }
      if (waitUpTimerRef.current) {
        clearInterval(waitUpTimerRef.current)
        waitUpTimerRef.current = null
        const resolveWait = waitUpResolveRef.current
        waitUpResolveRef.current = null
        try { resolveWait?.(false) } catch {}
      }
      if (helperTimerRef.current) { clearInterval(helperTimerRef.current); helperTimerRef.current = null }
      closedGenRef.current = genRef.current
      beaconSessionClose(genRef.current, loadOwnerToken())
    }
    // pageshow fires on a normal load AND on a BFCache restore. Always
    // revalidate/reconnect; a restored page also rotates to a fresh generation,
    // because the relay may have retired the generation it was frozen under
    // (another load/tab owned the device meanwhile). The old close note then
    // cannot match, and the restored page legitimately takes over again.
    // A fresh generation for this page, and the session re-asserted under it:
    // the relay retired (or closed) the old one, so it can never be replayed.
    const rejoinFresh = () => {
      genRef.current = rotateGeneration()
      try { document.documentElement.setAttribute('data-session-generation', genRef.current) } catch {}
      supersededRef.current = false
      setSuperseded(null)
      // Update the reconnect cache BEFORE any socket reconnect can replay the
      // retired generation in `join`.
      sigRef.current?.setIdentity?.({ name: myNameRef.current, uid: uidRef.current, gen: genRef.current })
      sigRef.current?.resume?.()
      sessionRef.current?.setRoom(roomIdRef.current, myNameRef.current, uidRef.current, genRef.current)
      sessionRef.current?.invalidate()
    }
    rejoinFreshRef.current = rejoinFresh
    const onPageShow = (e) => {
      const persisted = !!(e && e.persisted)
      const hidden = pageHideSeen
      const restoring = persisted || hidden
      pageHideSeen = false
      pageHiddenRef.current = false
      // A superseded tab stays suspended until an explicit full reload. A
      // BFCache restore is not a reload and must not steal the session back.
      if (supersededRef.current) return
      if (restoring) {
        rejoinFresh()
        // After the fresh generation is cached, so the reconnect's join
        // carries it. The pagehide close already took the old sid off every
        // roster, so a new sid costs the other peers nothing.
        if (hidden) sigRef.current?.reviveAfterPageHide?.()
        tel('bfcache-restore', { gen: genRef.current.slice(0, 8) })
      }
      sessionRef.current?.start()
      startCfgRefresh()
      recover()
    }
    document.addEventListener('visibilitychange', onVisibility)
    window.addEventListener('focus', onVisibility)
    window.addEventListener('pagehide', onPageHide)
    window.addEventListener('pageshow', onPageShow)
    // M3: `online` and the Network Information API change now drive a FULL recovery
    // (reconnect signaling + rebuild dead links), not just the P5 relay probe.
    window.addEventListener('online', onNetworkChange)
    const conn = typeof navigator !== 'undefined' && navigator.connection
    conn?.addEventListener?.('change', onNetworkChange)
    return () => {
      if (recoverTimer) clearTimeout(recoverTimer)
      document.removeEventListener('visibilitychange', onVisibility)
      document.removeEventListener('click', onPickerClick, true)
      window.removeEventListener('focus', onVisibility)
      window.removeEventListener('pagehide', onPageHide)
      window.removeEventListener('pageshow', onPageShow)
      window.removeEventListener('online', onNetworkChange)
      conn?.removeEventListener?.('change', onNetworkChange)
    }
  }, [subscribeKnown, startCfgRefresh])

  // ---- Part C: optional native LAN-discovery helper ------------------------
  // If the Tunlion Local helper (experiments/localsend-discovery) is running,
  // it exposes peers it found on the LAN via mDNS/UDP at 127.0.0.1:53317.
  // Browsers may fetch http://localhost from a secure page, so this lights up
  // automatically when present and stays silent (available:false) when not.
  useEffect(() => {
    let stored = null
    try { stored = localStorage.getItem('tunlionLocalHelper') } catch {}
    const choice = localHelperEnabled(window.location.search, stored)
    if (choice.remember) { try { localStorage.setItem('tunlionLocalHelper', choice.remember) } catch {} }
    if (!choice.enabled) return undefined
    let alive = true
    let t = null
    const HELPER = 'http://127.0.0.1:53317/peers'
    // The helper is OPTIONAL and absent on a normal user's machine. A single
    // refused fetch floods the console (net::ERR_CONNECTION_REFUSED), so we
    // probe ONCE, and only start the steady 3s poll if that first probe SUCCEEDS
    // (helper present). On failure we go silent: no interval, no retries, no
    // console spam. Worst case the helper started after page-load and isn't
    // picked up until reload, an acceptable trade for a quiet console.
    const poll = async () => {
      try {
        const res = await fetch(HELPER, { signal: AbortSignal.timeout(800) })
        const data = await res.json()
        if (!alive) return
        setLocalHelper({ available: true, peers: data.peers || [] })
        return true
      } catch {
        if (alive) setLocalHelper({ available: false, peers: [] })
        return false
      }
    }
    const stopPoll = () => {
      if (t) clearInterval(t)
      t = null
      helperTimerRef.current = null
    }
    const startPoll = () => {
      if (t) clearInterval(t)
      t = setInterval(poll, 3000)
      helperTimerRef.current = t
    }
    // First (and possibly only) probe. Light up the steady poll iff it's there.
    poll().then((present) => {
      if (alive && present && !t) startPoll()
    })
    // pagehide clears the interval; a BFCache restore re-probes and restarts it.
    const onShow = () => {
      if (!alive) return
      poll().then((present) => { if (alive && present) startPoll() })
    }
    window.addEventListener('pageshow', onShow)
    return () => {
      alive = false
      stopPoll()
      window.removeEventListener('pageshow', onShow)
    }
  }, [])

  // Test-only timer inventory (?test=1). The browser gate triggers pagehide and
  // asserts the page-owned timers are actually gone, not just "the link closed".
  useEffect(() => {
    try {
      if (!new URLSearchParams(window.location.search).has('test')) return undefined
      window.__tunlionTimerStats = () => ({
        cfg: !!cfgTimerRef.current,
        pair: !!pairTimerRef.current,
        pairCreate: !!pairCreateTimerRef.current,
        secondWind: !!secondWindTimerRef.current,
        waitUp: !!waitUpTimerRef.current,
        helper: !!helperTimerRef.current,
      })
      // Arm every page-owned timer with a harmless callback so the gate can
      // prove each one actually transitions true -> false on pagehide.
      window.__tunlionTimersReleased = { waitUp: false, pairCreate: false }
      window.__tunlionArmTimers = () => {
        const noop = () => {}
        if (!pairTimerRef.current) pairTimerRef.current = setTimeout(noop, 60000)
        if (!pairCreateTimerRef.current) pairCreateTimerRef.current = setTimeout(noop, 60000)
        if (!secondWindTimerRef.current) secondWindTimerRef.current = setTimeout(noop, 60000)
        if (!waitUpTimerRef.current) waitUpTimerRef.current = setInterval(noop, 60000)
        if (!helperTimerRef.current) helperTimerRef.current = setInterval(noop, 60000)
        waitUpResolveRef.current = () => { window.__tunlionTimersReleased.waitUp = true }
        pairCreateResolveRef.current = () => { window.__tunlionTimersReleased.pairCreate = true }
        return window.__tunlionTimerStats()
      }
      return () => {
        try {
          delete window.__tunlionTimerStats
          delete window.__tunlionArmTimers
          delete window.__tunlionTimersReleased
        } catch {}
      }
    } catch { return undefined }
  }, [])

  const roomUrl = useMemo(
    () => (roomId ? `${window.location.origin}/rooms/${roomId}` : null),
    [roomId],
  )

  return {
    me,
    deviceName, // this browser's human name (available before/without a socket)
    superseded, // a newer tab/load took over this device (null when healthy)
    renameSelf, // change this device's name; same uid+generation, no new pairing
    peers,
    transfers,
    roomId,
    roomUrl,
    roomScope, // 'auto' | 'code' | 'link'
    roomCode, // the 6-char code when in a code room, else null
    network, // 'ipv4' | 'ipv6' | 'raw': how the auto room was grouped
    signalingKind,
    connected,
    localHelper, // { available, peers }: Part C native LAN discovery
    sendFiles,
    acceptTransfer,
    declineTransfer,
    saveTransfer,
    clearTransfer,
    pairStatus, // null | 'pairing' | 'paired' | 'temporary' | a user-facing error/refusal string
    temporaryAccess, // temporary access redeemed by code (see startTemporary), or null
    acceptTemporary, // accept the scope under review (signs the acceptance)
    declineTemporary, // decline it; nothing is opened
    endTemporary, // end it now, for both sides
    pairWithCode, // join a code room to pair across networks
    receiveWithCode, // L1-a: claim a code, ephemeral-PAKE auth, then RECEIVE a file (secret discarded)
    generateCode, // mint a fresh code and switch to it; returns the code
    useAutoRoom, // go back to the 'people near you' auto room
    knownDevices, // C12: [{name, secret, addedAt}], remembered devices
    forgetDevice, // C12: drop a remembered device by name
    renameDevice, // edit a remembered device's local petname (no backend)
    pendingKeeps, // C27: [{peerId, name}], peers asking to be remembered
    acceptKeep, // C27: store the secret + ack; auto-connect from now on
    declineKeep, // C27: refuse; the sender discards its half too
    pendingPakeKeep, // L1-a: [{peerId, name, secret, caps}], v2 pairings awaiting remember-consent
    acceptPakeKeep, // L1-a: store the v2 device under the chosen name (local-only)
    declinePakeKeep, // L1-a: don't remember (K stays agreed)
    getLink: (pid) => linksRef.current.get(pid), // web-shell: the live PeerLink for a peer
    // web-shell (#4): resolve the CURRENT link for a device by its STABLE uid. A
    // reconnect supersedes the link under a new sid (the per-tab peer id changes),
    // so a terminal session that remembers only the old id would lose its link.
    // Looking up by uid finds the fresh link, letting WebTerminal reattach.
    getLinkByUid: (uid) => {
      if (!uid) return null
      for (const l of linksRef.current.values()) {
        if (l.peerUid === uid) return l
      }
      return null
    },
  }
}
