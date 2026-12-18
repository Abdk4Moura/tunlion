// What a person is told when the server refuses a pairing code. The sentences
// are the Rust table (crates/filament-pair/src/pair_words.rs) through
// pairWords.json; this file only picks the key, by the same rule as Rust's
// `classify`, which pairWords.test.mjs checks against the cases Rust wrote.

export function pairFailureKey(error, why) {
  const e = error || ''
  const w = why || ''
  if (e === 'taken' || w.includes('used') || w.includes('taken')) return 'taken'
  if (w === 'bad-nameplate') return 'bad-nameplate'
  if (w === 'sender-gone') return 'sender-gone'
  if (w === 'unknown') return 'unknown'
  if (e === 'slow-down') return 'slow-down'
  if (e === 'update-required') return 'update-required'
  return 'other'
}

export const pairErrorSentenceIn = (words, error, why) => words[pairFailureKey(error, why)]
