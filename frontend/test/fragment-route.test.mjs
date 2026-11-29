import test from 'node:test'
import assert from 'node:assert/strict'
import { fragmentRoute } from '../src/dashboard/api.js'

const SECRET = 'ab'.repeat(32)

test('the secret is never part of the route', () => {
  assert.equal(fragmentRoute(`#k=${SECRET}`), '')
  assert.equal(fragmentRoute(`#asks&k=${SECRET}`), 'asks')
  assert.equal(fragmentRoute(`#k=${SECRET}&device=web-vps`), 'device=web-vps')
})

test('a fragment with no secret is the route as written', () => {
  assert.equal(fragmentRoute('#codes'), 'codes')
  assert.equal(fragmentRoute(''), '')
  assert.equal(fragmentRoute(undefined), '')
})
