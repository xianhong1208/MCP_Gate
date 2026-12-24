import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  CHANNEL_TYPES, alertLink, channelBody, channelFormError, defaultForm, limitOk, ruleBody, ruleForm, sameForm,
} from '../src/utils/alerts.js'

const link = (rule, details = {}) => alertLink({ rule, details: { service_id: 's 1', ...details } })
assert.equal(link('server_offline'), '/services/s%201')
assert.equal(link('tool_errors', { tool: 'a&b' }), '/tool-calls?service_id=s%201&tool=a%26b&outcome=error')
assert.equal(link('calls_refused'), '/tool-calls?service_id=s%201&outcome=denied')
assert.equal(link('tool_pending'), '/services/s%201')
assert.equal(link('quota_near'), '/services/s%201?tab=access')
assert.equal(link('quota_reached'), '/services/s%201?tab=access')
assert.equal(alertLink({ rule: 'signin_failures', details: { count: 12 } }), '/audit')
assert.equal(alertLink({ rule: 'token_replay', details: { caller: 'x' } }), null)
assert.equal(alertLink({ rule: 'calls_dropped', details: { service_id: null, server: 'gone' } }), null)

const rule = { enabled: false, settings: [{ name: 'percent', value: 30, default: 20, min: 1, max: 100 }] }
assert.deepEqual(ruleBody(ruleForm(rule)), { enabled: false, settings: { percent: 30 } }, 'saving without a change changes nothing')
assert.deepEqual(ruleBody(defaultForm(rule)), { enabled: true, settings: { percent: 20 } })
assert.ok(sameForm(ruleForm(rule), { enabled: false, limits: { percent: ' 30 ' } }))
assert.ok(!sameForm(ruleForm(rule), { enabled: true, limits: { percent: '30' } }))
assert.ok(!sameForm(ruleForm(rule), { enabled: false, limits: { percent: '31' } }))
for (const good of ['1', '100', ' 7 ']) assert.ok(limitOk(rule.settings[0], good), good)
for (const bad of ['', '0', '101', '1.5', '-3', '1e1', 'x']) assert.ok(!limitOk(rule.settings[0], bad), bad)

const form = (patch) => ({ type: 'slack', name: ' ops ', url: ' https://hooks.example.com/x ', enabled: true, ...patch })
assert.deepEqual(channelBody(form({})), { type: 'slack', name: 'ops', url: 'https://hooks.example.com/x', enabled: true })
assert.deepEqual(channelBody(form({ url: ' ' }), true), { name: 'ops', enabled: true }, 'an empty URL keeps the stored one')
assert.equal(channelFormError(form({})), null)
assert.equal(channelFormError(form({ name: ' ' })), 'name')
assert.equal(channelFormError(form({ url: '' })), 'url')
assert.equal(channelFormError(form({ url: '' }), true), null)
assert.equal(channelFormError(form({ url: 'http://hooks.example.com/x' })), 'url')
assert.equal(channelFormError(form({ url: 'http://hooks.example.com/x' }), true), 'url')
assert.equal(channelFormError(form({ type: 'webhook', url: 'http://10.0.0.5/x' })), null)
assert.equal(channelFormError(form({ type: 'webhook', url: '10.0.0.5/x' })), 'webhookUrl')

// Every rule, limit, channel type and delivery error the server knows has a text in both languages
const source = (path) => readFileSync(new URL(`../../src/${path}`, import.meta.url), 'utf8')
const rulesSource = source('alerts/rules.py').split('\nRULES = {')[1]
const rules = [...rulesSource.matchAll(/^ {4}"(\w+)": Rule\(/gm)].map((m) => m[1])
const limits = new Set([...rulesSource.matchAll(/"(\w+)": (?:Limit|MINUTES)/g)].map((m) => m[1]))
const errors = [...source('alerts/deliver.py').matchAll(/(?:return |error = |Outcome\(delivered, )"([a-z_]+)"/g)].map((m) => m[1])
assert.equal(rules.length, 10)
assert.deepEqual([...limits].sort(), ['count', 'min_calls', 'minutes', 'percent'])
assert.ok(new Set(errors).size >= 5, String(errors))
for (const lang of ['en', 'zh-TW']) {
  const { alerts } = JSON.parse(readFileSync(new URL(`../src/i18n/locales/${lang}.json`, import.meta.url), 'utf8'))
  for (const name of rules) assert.ok(alerts.text[name] && alerts.rules.name[name] && alerts.rules.about[name], `${lang} ${name}`)
  for (const name of limits) assert.ok(alerts.rules.limit[name], `${lang} ${name}`)
  for (const name of errors) assert.ok(alerts.channels.deliveryError[name], `${lang} ${name}`)
  for (const type of CHANNEL_TYPES) assert.ok(alerts.channels.type[type] && alerts.channels.urlHelp[type], `${lang} ${type}`)
}
console.log('alerts.test.mjs ALL PASS')
