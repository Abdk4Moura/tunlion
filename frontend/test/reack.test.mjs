// A receiver that finalized a file forgets its stream. The sender's re-probe
// (it re-sends file-end when no delivery-ack arrived) must still be answered
// with the ack, or a single lost ack fails a delivered transfer (C9, run
// 50287608968). Run with: node test/reack.test.mjs
import assert from 'node:assert/strict'
import { CompletedReceives } from '../src/net/protocol/transfer.js'

let passed = 0
const t = (name, fn) => { fn(); passed++; console.log('  ok -', name) }

t('a finished receive is remembered by its stream id', () => {
  const c = new CompletedReceives()
  c.record(7, 'file-a')
  assert.equal(c.idFor(7), 'file-a')
  assert.equal(c.idFor(8), null)
})
t('a stream that was never finished is not re-acked', () => {
  assert.equal(new CompletedReceives().idFor(1), null)
})
t('the memory is bounded: the oldest is forgotten first', () => {
  const c = new CompletedReceives(3)
  for (let i = 1; i <= 5; i++) c.record(i, 'f' + i)
  assert.equal(c.idFor(1), null)
  assert.equal(c.idFor(2), null)
  assert.equal(c.idFor(5), 'f5')
})
t('recording the same stream again keeps one entry', () => {
  const c = new CompletedReceives(2)
  c.record(1, 'a'); c.record(1, 'a'); c.record(2, 'b')
  assert.equal(c.idFor(1), 'a')
})
console.log(`${passed} passed`)
