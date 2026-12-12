# Browser race audit

Base: `origin/main` (`6572141c`), before the fixes in draft
#1260/#1261. Every site below cites current frontend code. "Race" means the
outcome depends on the ordering of two legal events: an asynchronous browser
operation, a signaling message, a timer, or callback registration. The
proposed fix changes the authority from one event to durable state, validates
order before acting, or gives the outcome a distinct type.

## Summary

| # | Site | Class | Finding |
|---|------|-------|---------|
| 1 | `frontend/src/lib/webrtc.js:764` | readiness event order | link startup treated open-before-SDP as fatal |
| 2 | `frontend/src/lib/webrtc.js:774` | early messages | async-module delay can arrive after the early-message cap |
| 3 | `frontend/src/lib/webrtc.js:883` | callback rebinding | PTY callbacks can miss an already-completed close |
| 4 | `frontend/src/lib/webrtc.js:1061` | callback rebinding | capability state can be missed by a later subscriber |
| 5 | `frontend/src/lib/useTunlion.js:501` | PAKE attribution | typed transport/refusal kinds are dropped at the hook |
| 6 | `frontend/src/lib/useTunlion.js:890` | peer departure | a same-device rejoin with fresh sid is not recognized as the code partner |
| 7 | `frontend/src/lib/useTunlion.js:956` | link identity | expected identity is deferred until `makeLink` returns |
| 8 | `frontend/src/lib/signaling.js:109` | socket lifecycle | a disconnect can be observed before the prior socket has joined |
| 9 | `frontend/src/lib/signaling.js:164` | socket sends | queued packets can reach a fresh socket before its room join |
| 10 | `frontend/src/lib/useTunlion.js:478` | role election | guessed roles can stall or glare when local identity is incomplete |
| 11 | `frontend/src/lib/useTunlion.js:565` | pending pairing | legacy keep abort is reported as an ordinary pairing failure |
| 12 | `frontend/src/net/app/pakePairing.js:56` | PAKE refusals | unauthenticated refusals and local aborts share a string |
| 13 | `frontend/src/ui/codeFeedback.js:13` | user feedback | text can turn unknown failures into code-input errors |
| 14 | `frontend/src/lib/useTunlion.js:896` | user feedback | partner departure timeout text assumes mistyped code |
| 15 | `frontend/src/lib/useTunlion.js:946` | room membership | an early rename can be lost before its peer row exists |
| 16 | `frontend/src/lib/useTunlion.js:1032` | signaling order | offers can attempt to form links before room state is recorded |
| 17 | `frontend/src/ui/WebTerminal.jsx:763` | callback rebinding | a terminal can miss an immediate PTY-ready event |

## 1. RTC channel opened before SDP in `webrtc.js:764`

**Race.** WebRTC can expose `readyState: 'open'` and fire channel open while
`remoteDescription` is still `null` or `signalingState` is not stable.

Current code checks that only the channel is open, and the KEX precondition
passes when the channel is open, forever holding that it may bind by this
point. It does not require SDP to be published. SDP publication depends on a
later signal, so a legal ordering where channel-open precedes description
publication fails despite a correct peer answer arriving on the wire.

**Failure.** The impolite side closes the link, the peer waits for a KEX
message, PAKE consent never finishes, and the pairing times out. This is
the reproduced mechanism behind the same-room field log.

**Planned fix.**
Wait for channel open, applied SDP, stable signaling state, and one DTLS
fingerprint per description before starting KEX. Retain the existing setup
deadline. At the deadline, return typed `transport`.

**Audit note.** Queued #1260 implements this boundary on its branch.

## 2. Early KEX cap in `webrtc.js:774`

**Race.** The remote endpoint starts sending the key exchange as soon as its
channel opens, but the local WASM module can take a variable time to load.
Messages arriving during the load wait in a bounded in-memory list.

**Failure.** If `loadKex()` has not resolved before four early messages
arrive, the receiving PeerLink treats the fifth message as protocol abuse
and refuses the link even though the sender is conforming.

**Planned fix.**
Buffer all pre-KEX messages until the existing setup deadline or until the
module loads, then feed them to ChannelKex in arrival order. Malformed or
oversized streams still fail at the setup deadline; no unbounded memory is
retained beyond the typed deadline.

## 3. PTY close callbacks in `webrtc.js:883`

**Race.** `WebTerminal` assigns `onPtyData`, `onPtyClose`, and `onPtyReady`
when binding a link, and restores no-op defaults on unbind. A remote close
or refusal can put the link in a terminal state while those no-ops are
installed.

**Failure.** A refusal is never rendered because the state lived only in the
callback. Rebinding to the same terminal cannot reread the close because
`_ptySid` is already null.

**Planned fix.**
Keep a durable terminal state on the PeerLink (`ready`, `refused`, `ended`)
and report it when a subscriber binds. The UI should render ready/closed
state rather than assume only one callback delivery.

## 4. Peer shell caps in `webrtc.js:1061`

**Race.** `_onControl('caps')` permanently sets `peerShell`, notifies the
hooked `onCaps` callback, and returns. A session UI that later opens and
reads `link.peerShell` can miss the notification.

**Failure.** A peer tile can show no shell action even though the peer is
already known to support a terminal, until a later state transition.

**Planned fix.**
Make capability state part of the link snapshot returned to the UI. When a
subscriber binds or a session opens, seed its view from `peerShell`; keep
one-shot notifications for changes only.

## 5. Transport refusal handling in `useTunlion.js:500`

**Race.** KEX refusal reasons are plain strings. The hook can distinguish
peer-refused protocol strings from transport strings by inspecting message
text rather than receiving the transport type from `_refuseLink`.

**Failure.** When a setup transport condition and a modern PAKE ceremony
overlap, the pairing box describes a wrong confirmation instead of a
connection setup failure.

**Planned fix.**
Carry the typed refusal category from link setup through the hook callback
into pairing status.

## 6. Ceremony partner sid rebinding in `useTunlion.js:895`

**Race.** `peer-left` records the departed partner uid from the current link.
`peer-joined` cancels the grace timer only when the joining sid matches, or
when both uids are non-empty and equal. A link created from an incoming offer
has `peerUid: null`, so a partner that first appears that way and then
rejoins under a fresh sid is not recognized.

**Failure.** The grace timer expires and pairing declares the partner left
although the partner had rejoined.

**Planned fix.**
Keep one-shot partner rebinding state in the surviving ceremony itself,
including the sid and uid it last observed. Treat a same-device signal
arrival on the rebound sid as the same partner.

## 7. Known-peer identity in `useTunlion.js:961`

**Race.** `known-peer` at line 956 does store `expectedSecretRef` before
`makeLink` today. The remaining race is created by deferring link creation
until identity is complete: the deferred peer is present in
`expectedSecretRef`, but code that only acts in `onChannelOpen` with the
`uid` captured by `makeLink` can skip proof when the link was created
without uid (for example from an incoming offer name-only path).

**Failure.** If link creation is deferred and then created from a path
without uid, the expected secret remains keyed by sid but the proof branch
requires the makeLink uid and is skipped, so a remembered device can appear
as a room guest.

**Planned fix.**
Preserve the existing expected identity before any deferred link creation.
When the link is eventually created, seed its peer uid from that record so
proof and role decisions use the known device identity.

## 8. Welcome latch in `signaling.js:109`

**Race.** `session.setRoom`, `sig.join`, and `session.kick()` happen in
one turn, then two socket events can arrive out of room order: a stale
disconnect can revoke the prior socket before the fresh join. The first
socket's `welcome` can open the latch after the socket has already been
superseded.

**Failure.** A claim queued during a page load can send before the welcome
for its current room, producing `sender-gone` or `unknown` even though the
code was valid.

**Planned fix.**
Invalidate the ready latch on disconnect and room changes. A pending claim
waits for the next welcome corresponding to its current room.

**Audit note.** Queued #1261 revokes the ready latch on disconnect and room switch.

## 9. Socket.IO queue in `signaling.js:164`

**Race.** Socket.IO can flush packets sent while disconnected after the
socket reconnects. `_emitJoin` happens before `status connected`, so a send
during the intervening period can precede the join.

**Failure.** The relay receives the send before room membership is recorded
and returns `sender-gone` or refuses the dependent message.

**Planned fix.**
The signal-latch fix ensures user-visible work sends only after the current
welcome; raw socket transport must not be treated as joined merely because
Socket.IO reports `connected`.

## 10. Role election in `useTunlion.js:478`

**Race.** When `myIdRef` is null or peer uid is absent, callback code calls
`legacyPoliteRole` and defaults to polite in one branch. For known peers,
the uid is known but the local sid may not be yet.

**Failure.** If both sides guess polite, both answer; if both guess
impolite, neither answers, stalling negotiation until the stuck watchdog
tears down and retries.

**Planned fix.**
Defer `PeerLink` creation until both uids and the local sid are known;
then use `politeRole` unconditionally. Keep expected-secret state so a
deferred known peer becomes the link once identity completes.

**Audit note.** The E lane is removing the legacy role branch; coordinate any browser deferral there.

## 11. Legacy keep scope in `useTunlion.js:565`

**Race.** `onPairKeep` refuses legacy secrets while a v2 pairing config is
pending. A same-room bystander, or a partner's stale v1 keep callback,
can arrive during the pending window.

**Failure.** A pending v2 pairing aborts because a legacy offer from a
different peer was interpreted as its partner's offer.

**Planned fix.**
Send a `local.protocol` typed result from the branch, then distinguish a
protocol refusal from a wrong-code outcome at the UI layer.

## 12. Refused PAKE messages in `pakePairing.js:56`

**Race.** `pake-refused` is unauthenticated. It is accepted only when this
side already has K. The browser can still receive a stale refusal for a
partner that has already moved to a fresh link.

**Failure.** A refusal sends a wrong-code abort even though the partner has
already confirmed on the new link.

**Planned fix.**
Carry the typed refusal outcome from the ceremony to the feedback layer.

## 13. Default code feedback in `codeFeedback.js:16`

**Race.** `String(ps)` coerces structured object statuses to
`'[object Object]'`, and user-facing copy uses substring matching to infer
causes such as `did not work`, `expired`, or `already used`. Timeout
sentences can contain those words without meaning the input failed.

**Failure.** A timeout or transport error can be displayed as a mistyped,
used, or expired code.

**Planned fix.**
Use typed statuses at every assignment site. Remove substring/regex cause
inference except for framing compatibility strings.

## 14. Partner-left copy in `useTunlion.js:901`

**Race.** After the grace timer expires, `peer-left` is the only event
available; the cause can be a rebooted partner, a suspended browser tab,
or a network change rather than a mistyped code.

**Failure.** The UI says the code was usually mistyped or already used even
though the partner never reported that the code was wrong.

**Planned fix.**
Report `partner-left` as a distinct typed outcome and avoid input blame.

## 15. Room membership state in `useTunlion.js:946`

**Race.** `peer-updated` is an event, not state. If it arrives before the
peer row exists, the name is recorded only as a one-shot event and the
row created later uses the stale name.

**Failure.** Two tabs can show the same peer under different names after a
rename.

**Planned fix.**
Store the last known peer identity on `updatePeer` and seed rows from it
when they are first created.

## 16. Signal before room in `useTunlion.js:1032`

**Race.** If `pair-matched` is received before `gate.opened(sig)` for the
new room, the pair-matched handler can rejoin and create links that were
never recorded in the current room.

**Failure.** A following `welcome` can tear those links down or restore a
stale set of peers.

**Planned fix.**
A pair match is valid only for the room named by the current welcome.
The handler must not act until the latch for that room is open.

**Audit note.** Queued #1261 checks the welcome room before handling a pair match.

## 17. Synchronous PTY state in `WebTerminal.jsx:763`

**Race.** `pty-open-ack` calls `onPtyReady` immediately. A link-binding
effect can install its callback after the remote already acknowledged the
PTY, leaving terminal status as connecting forever.

**Failure.** Raw terminal data can still arrive, but the component remains
in a connecting state and may reopen the PTY, causing duplicate streams.

**Planned fix.**
Expose durable `ptyReady` on the link. Seed the terminal status from the
link each time it binds and whenever `onPtyReady` is reassigned.
