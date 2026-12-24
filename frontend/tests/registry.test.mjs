import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { SAFE_VALUE, canDeploy, isAdded, registryArgs, registryForm, registryProblems, registryRequests } from '../src/utils/registry.js'

const arg = (p) => ({ flag: null, value: null, default: null, help: null, required: false, choices: [], ...p })
const env = (p) => ({ name: 'A', help: null, default: null, required: false, secret: false, choices: [], ...p })
const entry = {
  name: 'io.github.x/some-server', description: 'd', command: 'npx', args: ['-y', 'p@1.0.0'], package_type: 'npm', package_name: 'p',
  arguments: [arg({ value: 'mcp' }), arg({ flag: '--tier', default: 'low' }), arg({ flag: '--log' }), arg({ flag: '--db', required: true })],
  env: [env({ name: 'KEY', required: true, secret: true, help: 'h' }), env({ name: 'URL', default: 'http://a' }), env({ name: 'OPT' })],
}
const form = registryForm(entry)
assert.deepEqual(form, { name: 'some-server', arguments: ['mcp', 'low', '', ''], env: { KEY: '', URL: 'http://a', OPT: '' } })
assert.deepEqual(registryArgs(entry, form), ['-y', 'p@1.0.0', 'mcp', '--tier', 'low', '--db', '<?>'])

let p = registryProblems(entry, form)
assert.deepEqual([p.name, [...p.arguments], [...p.env]], [false, [3], ['KEY']])
assert.equal(canDeploy(p), false)
const filled = { name: ' my ', arguments: ['mcp', '', '', ' /tmp/a.db '], env: { KEY: 's3', URL: '', OPT: ' ' } }
p = registryProblems(entry, filled)
assert.equal(canDeploy(p), true)
assert.equal(canDeploy(registryProblems(entry, { ...filled, env: { ...filled.env, KEY: ' ' } })), false)
for (const bad of ['a b', 'a;b', '$(x)', '"q"']) assert.deepEqual([...registryProblems(entry, { ...filled, arguments: ['mcp', bad, '', 'x'] }).arguments], [1], bad)
assert.equal(registryProblems(entry, { ...filled, name: ' ' }).name, true)

assert.deepEqual(registryRequests(entry, filled), {
  definition: {
    name: 'my', command: 'npx', args: ['-y', 'p@1.0.0', 'mcp', '--db', '/tmp/a.db'], container_port: 8000, description: 'd',
    env_schema: [{ name: 'KEY', secret: true, required: true, help: 'h' }, { name: 'URL', secret: false, required: false, help: null }, { name: 'OPT', secret: false, required: false, help: null }],
  },
  deploy: { env_vars: { KEY: 's3' }, auto_start: true },
})

assert.equal(registryForm({ ...entry, name: 'a/' + 'x'.repeat(90) }).name.length, 64)
assert.equal(isAdded(entry, [{ pinned: null }, { pinned: { package_type: 'pypi', package_name: 'p' } }]), false)
assert.equal(isAdded(entry, [{ pinned: { package_type: 'npm', package_name: 'p' } }]), true)

const policy = readFileSync(new URL('../../src/marketplace/argv_policy.py', import.meta.url), 'utf8')
assert.equal(SAFE_VALUE.source.replaceAll('\\/', '/'), `^${policy.match(/_SAFE_TOKEN_RE = re\.compile\(r"(.+)"\)/)[1]}$`)
console.log('registry.test.mjs ALL PASS')
