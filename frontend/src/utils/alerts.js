/** Alerts (#45) helpers for the console, pure so they can be tested without React. */
export const CHANNEL_TYPES = ['discord', 'slack', 'teams', 'webhook']

/** Where to look into an alert, or null */
export function alertLink({ rule, details }) {
  const service = details.service_id && encodeURIComponent(details.service_id)
  if (rule === 'signin_failures') return '/audit'
  if (!service) return null
  if (rule === 'tool_errors') return `/tool-calls?service_id=${service}&tool=${encodeURIComponent(details.tool)}&outcome=error`
  if (rule === 'calls_refused') return `/tool-calls?service_id=${service}&outcome=denied`
  if (rule === 'quota_near' || rule === 'quota_reached') return `/services/${service}?tab=access`
  return `/services/${service}`
}

/** The form of a rule: its limits as text, by name */
export function ruleForm(rule) {
  return { enabled: rule.enabled, limits: Object.fromEntries(rule.settings.map((s) => [s.name, String(s.value)])) }
}

export function defaultForm(rule) {
  return { enabled: true, limits: Object.fromEntries(rule.settings.map((s) => [s.name, String(s.default)])) }
}

export const sameForm = (a, b) => a.enabled === b.enabled && Object.keys(a.limits).every((k) => a.limits[k].trim() === b.limits[k].trim())

export function limitOk(setting, text) {
  const value = text.trim()
  return /^\d+$/.test(value) && Number(value) >= setting.min && Number(value) <= setting.max
}

/** PUT body from a form whose limits all pass limitOk */
export function ruleBody(form) {
  return { enabled: form.enabled, settings: Object.fromEntries(Object.entries(form.limits).map(([k, v]) => [k, Number(v)])) }
}

/** What is wrong with a channel's form, as an i18n key under `alerts.channels.errors`, or null. The API checks more. */
export function channelFormError(form, editing) {
  if (!form.name.trim()) return 'name'
  if (editing && !form.url.trim()) return null  // the stored URL stays
  const schemes = form.type === 'webhook' ? /^https?:\/\/[^\s]+$/ : /^https:\/\/[^\s]+$/
  if (!schemes.test(form.url.trim())) return form.type === 'webhook' ? 'webhookUrl' : 'url'
  return null
}

/** POST body, or PUT body when editing (the type never changes; an empty URL keeps the stored one) */
export function channelBody(form, editing) {
  const body = { name: form.name.trim(), enabled: form.enabled }
  if (form.url.trim()) body.url = form.url.trim()
  return editing ? body : { ...body, type: form.type }
}
