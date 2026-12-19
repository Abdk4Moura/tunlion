// Turn the hook's pairStatus into the design's failure text (B7): what happened,
// then one next action. Anything not recognised is shown as the hook wrote it.
// A refused pairing code arrives typed: the hook sets pairStatus to
// `{ failure: <key>, text: <the table's sentence> }` (pairWords.json, from
// crates/filament-pair/src/pair_words.rs). The failure KEY picks the action;
// the sentence is the table's, shown as written. Nothing reads the sentence.
// Every other status is still a string and is worded below.
const ACTION_FOR = {
  'bad-nameplate': 'Try again',
  'slow-down': 'Try again',
  'update-required': null,
}
export function codeFeedback(ps) {
  if (ps && typeof ps === 'object' && ps.failure) {
    const action = ps.failure in ACTION_FOR ? ACTION_FOR[ps.failure] : 'Enter another code'
    return action ? { tone: 'bad', text: ps.text, action } : { tone: 'bad', text: ps.text }
  }
  return statusFeedback(ps)
}

function statusFeedback(ps) {
  if (!ps) return null
  if (ps === 'connecting') return { tone: 'wait', text: 'Connecting to the server, then checking the code…' }
  if (ps === 'connecting-server') return { tone: 'wait', text: 'Connecting to the server…' }
  if (ps === 'pairing') return { tone: 'wait', text: 'Checking the code…' }
  if (ps === 'paired') return { tone: 'ok', text: 'Code accepted. Both sides proved they hold the same code.' }
  if (ps === 'connected') return { tone: 'ok', text: 'Code accepted. Waiting for the file.' }
  if (ps === 'temporary') return { tone: 'ok', text: 'Code accepted. This code gives temporary access, shown below.' }
  if (ps === 'received') return { tone: 'ok', text: 'Received. Save the file from the list below.' }
  const s = String(ps)
  if (/key confirmation failed/i.test(s)) return { tone: 'bad', text: "That code didn't match. Check the words and try again.", action: 'Try again' }
  if (/did not finish/i.test(s)) return { tone: 'bad', text: "The other device didn't finish. Nothing was kept. Ask for a new code.", action: 'Enter another code' }
  // Try again re-sends the same code: the hook sets the connection up again first.
  if (/reach the tunlion server/i.test(s)) return { tone: 'bad', text: "Couldn't reach the server, so the code was not used. Check your connection, then try again.", action: 'Try again', resubmit: true }
  if (/reload the page/i.test(s)) return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1), action: 'Reload the page', reload: true }
  if (/missing its number|full code/i.test(s)) return { tone: 'bad', text: 'That is not a full code. A code is words and a number, like brave-otter-3141.', action: 'Try again' }
  if (/runs an? (older|newer) tunlion/i.test(s)) return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1) + '. Nothing was kept.' }
  if (/older version/i.test(s)) return { tone: 'bad', text: 'The other device runs an older tunlion and cannot connect securely. Update it. Nothing was kept.' }
  return { tone: 'bad', text: s.charAt(0).toUpperCase() + s.slice(1) }
}
