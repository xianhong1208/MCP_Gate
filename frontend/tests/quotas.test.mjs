import assert from 'node:assert/strict'
import { quotaBody, quotaForm, quotaFormError } from '../src/utils/quotas.js'

const form = (patch) => ({ ...quotaForm(), perDay: '5', ...patch })

assert.deepEqual(quotaBody(form({})), { subject: { kind: 'everyone' }, tools: ['*'], per_minute: null, per_day: 5, note: null })
const stored = { subject: { kind: 'user', id: 'u1' }, tools: ['a', 'b'], per_minute: 3, per_day: null, note: 'n' }
assert.deepEqual(quotaBody(quotaForm(stored)), stored, 'an edit without a change sends the same quota')
// an id left from another choice is not sent for "everyone"
assert.deepEqual(quotaBody(form({ kind: 'everyone', subjectId: 'x' })).subject, { kind: 'everyone' })

assert.equal(quotaFormError(form({})), null)
assert.equal(quotaFormError(form({ perDay: '' })), 'noLimit')
assert.equal(quotaFormError(form({ perDay: ' ' })), 'noLimit')
assert.equal(quotaFormError(form({ kind: 'pat' })), 'subject')
assert.equal(quotaFormError(form({ tools: [] })), 'noTools')
for (const bad of ['0', '-1', '1.5', '1e3', 'x', '1000000001']) {
  assert.equal(quotaFormError(form({ perDay: bad })), 'perDay', bad)
  assert.equal(quotaFormError(form({ perMinute: bad })), 'perMinute', bad)
}
console.log('quotas.test.mjs ALL PASS')
