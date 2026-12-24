import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { versionState, versionUrl } from '../src/utils/serverVersion.js'

const v = { package_type: 'npm', package_name: '@scope/server', version: '1.0.0' }
assert.equal(versionState({ pinned: v, pin_blocked: null }), 'pinned')
assert.equal(versionState({ pinned: null, pin_blocked: null }), 'unpinned')
assert.equal(versionState({ pinned: null, pin_blocked: 'no_package' }), 'blocked')
// an image or a stored pin outlives a rule change: what is pinned stays shown
assert.equal(versionState({ pinned: v, pin_blocked: 'no_package' }), 'pinned')

assert.equal(versionUrl(v), 'https://www.npmjs.com/package/@scope/server/v/1.0.0')
assert.equal(versionUrl({ ...v, package_name: 'plain' }), 'https://www.npmjs.com/package/plain/v/1.0.0')
assert.equal(versionUrl({ package_type: 'pypi', package_name: 'mcp-server-time', version: '2026.1.26+x' }), 'https://pypi.org/project/mcp-server-time/2026.1.26%2Bx/')
assert.equal(versionUrl({ ...v, package_type: 'oci' }), null)

// Every reason the backend gives has a text in both languages
const spec = readFileSync(new URL('../../src/marketplace/package_spec.py', import.meta.url), 'utf8')
const reasons = [...spec.matchAll(/^[A-Z_]+ = "([a-z_]+)"/gm)].map((m) => m[1]).filter((r) => !['npm', 'pypi'].includes(r))
assert.ok(reasons.length >= 4, `reason codes not found: ${reasons}`)
for (const lang of ['en', 'zh-TW']) {
  const dict = JSON.parse(readFileSync(new URL(`../src/i18n/locales/${lang}.json`, import.meta.url), 'utf8'))
  for (const r of reasons) assert.ok(dict.marketplace.version.blocked[r], `${lang}: no text for ${r}`)
}
console.log('serverVersion.test.mjs ALL PASS')
