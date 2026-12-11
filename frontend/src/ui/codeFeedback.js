// Turn the hook's pairStatus into the design's failure text (B7): what happened,
// then one next action. Anything not recognised is shown as the hook wrote it.
export function codeFeedback(ps) {
  if (!ps) return null
  if (ps.kind === 'claim') return claimFeedback(ps.outcome)
  if (ps === 'connecting') return { tone: 'wait', text: 'Connecting to the server, then checking the code…' }
  if (ps === 'connecting-server') return { tone: 'wait', text: 'Connecting to the server…' }
  if (ps === 'pairing') return { tone: 'wait', text: 'Checking the code…' }
  if (ps === 'paired') return { tone: 'ok', text: 'Code accepted. Both sides proved they hold the same code.' }
  if (ps === 'connected') return { tone: 'ok', text: 'Code accepted. Waiting for the file.' }
  if (ps === 'temporary') return { tone: 'ok', text: 'Code accepted. This code gives temporary access, shown below.' }
  if (ps === 'received') return { tone: 'ok', text: 'Received. Save the file from the list below.' }
  if (ps && typeof ps === 'object') {
    if (ps.kind === 'ceremony-refused') {
      if (ps.outcome === 'confirm-failed') return { tone: 'bad', text: "That code didn't match. Check the words and try again.", action: 'Try again' }
      if (ps.outcome === 'peer-refused') return { tone: 'bad', text: "The other device couldn't confirm the code. Check the code, or ask for a new one.", action: 'Enter another code' }
      if (ps.outcome === 'old-peer') return { tone: 'bad', text: 'The other device runs an older tunlion and cannot connect securely. Update it. Nothing was kept.' }
      return { tone: 'bad', text: "Pairing couldn't finish securely. Nothing was kept. Ask for a new code.", action: 'Enter another code' }
    }
    if (ps.kind === 'peer-left') return { tone: 'bad', text: 'The other device is no longer available. Nothing was kept. Ask for a new code.', action: 'Enter another code' }
    return { tone: 'bad', text: "The other device didn't finish pairing. Nothing was kept. Ask for a new code.", action: 'Enter another code' }
  }
  const s = String(ps)
  if (/key confirmation failed/i.test(s)) return { tone: 'bad', text: "That code didn't match. Check the words and try again.", action: 'Try again' }
  if (/did not finish/i.test(s)) return { tone: 'bad', text: "The other device didn't finish. Nothing was kept. Ask for a new code.", action: 'Enter another code' }
  if (/left before/i.test(s)) return { tone: 'bad', text: 'The other device left before you connected. Ask for a new code.', action: 'Enter another code' }
  // Try again re-sends the same code: the hook sets the connection up again first.
  if (/reach the tunlion server/i.test(s)) return { tone: 'bad', text: "Couldn't reach the server, so the code was not used. Check your connection, then try again.", action: 'Try again', resubmit: true }
  if (/reload the page/i.test(s)) return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1), action: 'Reload the page', reload: true }
  if (/too many attempts/i.test(s)) return { tone: 'bad', text: 'Too many tries. Wait a moment, then try again.', action: 'Try again' }
  if (/missing its number|full code|not valid/i.test(s)) return { tone: 'bad', text: 'That is not a full code. A code is words and a number, like brave-otter-3141.', action: 'Try again' }
  if (/runs an? (older|newer) tunlion/i.test(s)) return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1) + '. Nothing was kept.' }
  if (/older version/i.test(s)) return { tone: 'bad', text: 'The other device runs an older tunlion and cannot connect securely. Update it. Nothing was kept.' }
  return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1) }
}

function claimFeedback(outcome) {
  switch (outcome) {
    case 'bad-nameplate': return { tone: 'bad', text: 'That is not a full code. A code is words and a number, like brave-otter-ruby-3141.', action: 'Try again' }
    case 'sender-gone': return { tone: 'bad', text: 'The other device is no longer available. Ask them to open Tunlion and share a new code.', action: 'Enter another code' }
    case 'already-used': return { tone: 'bad', text: 'That code has already been claimed. Ask for a new one.', action: 'Enter another code' }
    case 'not-joined': return { tone: 'bad', text: 'Your connection changed before the code could be checked.', action: 'Try again', resubmit: true }
    case 'slow-down': return { tone: 'bad', text: 'Too many tries. Wait a moment, then try again.', action: 'Try again' }
    case 'update-required': return { tone: 'bad', text: 'This server does not support this version of secure pairing.' }
    default: return { tone: 'bad', text: 'The server could not find that code. Check the number or ask for a new code.', action: 'Enter another code' }
  }
}
