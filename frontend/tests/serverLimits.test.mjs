import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { DEFAULT_LIMITS, LIMIT_RANGES, limitsBody, limitsForm } from '../src/utils/serverLimits.js'

const read = (p) => readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8')

assert.deepEqual(limitsBody(limitsForm(DEFAULT_LIMITS)), { body: DEFAULT_LIMITS }, 'an edit without a change sends the same')
assert.deepEqual(limitsBody({ memory_mb: ' 4096 ', cpus: '0.5', pids: '32' }), { body: { memory_mb: 4096, cpus: 0.5, pids: 32 } })
assert.deepEqual(limitsBody({ memory_mb: '63', cpus: '0', pids: '1.5' }), { invalid: ['memory_mb', 'cpus', 'pids'] })
for (const bad of ['', '-1', '1e3', 'x', '2g']) assert.deepEqual(limitsBody({ ...limitsForm(DEFAULT_LIMITS), memory_mb: bad }), { invalid: ['memory_mb'] }, bad)
assert.deepEqual(limitsBody({ memory_mb: '1048577', cpus: '1025', pids: '1000001' }).invalid, ['memory_mb', 'cpus', 'pids'])

// the same numbers as the backend
const d = read('src/orchestrator/limits.py').match(/DEFAULTS = Limits\(memory_mb=(\d+), cpus=([\d.]+), pids=(\d+)\)/).slice(1).map(Number)
assert.deepEqual(d, Object.values(DEFAULT_LIMITS))
const schema = read('src/api/schemas.py')
for (const [field, range] of Object.entries(LIMIT_RANGES)) {
  const m = schema.match(new RegExp(`${field}: \\w+ = Field\\(ge=([\\d.]+), le=([\\d_]+)\\)`))
  assert.deepEqual([Number(m[1]), Number(m[2].replaceAll('_', ''))], range, field)
}
console.log('serverLimits.test.mjs ALL PASS')
