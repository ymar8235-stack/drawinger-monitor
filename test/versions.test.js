import test from 'node:test'
import assert from 'node:assert/strict'
import { compareVersions, killFor, setKill, getKill, parseVer } from '../server.js'

test('version compare is numeric, not string', () => {
  assert.equal(compareVersions('1.0.10', '1.0.2'), 1)
  assert.equal(compareVersions('1.0.2', '1.0.10'), -1)
  assert.equal(compareVersions('1.0.1', '1.0.2'), -1)
  assert.equal(compareVersions('1.0.2', '1.0.2'), 0)
  assert.equal(compareVersions('2.0.0', '1.99.99'), 1)
  assert.equal(compareVersions('1.2.3', '1.2.3'), 0)
  assert.equal(compareVersions('1.0.2-beta', '1.0.2'), -1)
  assert.equal(compareVersions('1.0.2', '1.0.2-beta'), 1)
  assert.equal(compareVersions(undefined, '1.0.2'), null)
  assert.equal(compareVersions('', '1.0.2'), null)
  assert.equal(compareVersions('abc', '1.0.2'), null)
  assert.equal(compareVersions('1.0', '1.0.2'), null)
  assert.equal(parseVer(' 1.0.2 ').n.join('.'), '1.0.2')
})

test('kill off: nobody blocked, scope or not', () => {
  setKill(false, 'block', 'msg', '1.0.2')
  assert.equal(killFor('1.0.1'), null)
  assert.equal(killFor('1.0.2'), null)
  setKill(false, 'block', 'msg', null)
  assert.equal(killFor('1.0.1'), null)
})

test('kill on, no scope: exactly today\'s behaviour, everyone blocked', () => {
  setKill(true, 'block', 'msg', null)
  assert.deepEqual(killFor('1.0.1'), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor('1.0.2'), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor('1.0.10'), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor(undefined), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor('garbage'), { mode: 'block', message: 'msg' })
})

test('kill on, scoped below 1.0.2: only older installs blocked', () => {
  setKill(true, 'block', 'msg', '1.0.2')
  assert.deepEqual(killFor('1.0.1'), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor('1.0.0'), { mode: 'block', message: 'msg' })
  assert.equal(killFor('1.0.2'), null)
  assert.equal(killFor('1.0.10'), null)
  assert.equal(killFor('1.1.0'), null)
  assert.equal(killFor('2.0.0'), null)
  assert.deepEqual(killFor(undefined), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor(''), { mode: 'block', message: 'msg' })
  assert.deepEqual(killFor('not-a-version'), { mode: 'block', message: 'msg' })
})

test('omitting only_below keeps the stored scope; empty clears it', () => {
  setKill(false, 'block', 'msg', '1.0.2')
  setKill(true, 'block', 'msg2', undefined)
  assert.equal(getKill().only_below, '1.0.2')
  assert.equal(getKill().message, 'msg2')
  setKill(true, 'block', 'msg3', '')
  assert.equal(getKill().only_below, null)
  assert.deepEqual(killFor('1.0.2'), { mode: 'block', message: 'msg3' })
})

test('bad scope is refused instead of silently widening', () => {
  assert.throws(() => setKill(true, 'block', 'msg', 'latest'))
})
