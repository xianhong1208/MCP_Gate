/** Quota (#43) form helpers for the console, pure so they can be tested without React. */
import { ALL_TOOLS } from './access.js'

export const QUOTA_SUBJECT_KINDS = ['everyone', 'pat', 'client', 'user', 'group']
export const MAX_QUOTA_LIMIT = 1_000_000_000

/** The dialog's state for a new quota (every caller, every tool) or an existing one */
export function quotaForm(quota = null) {
  return {
    kind: quota?.subject.kind || 'everyone',
    subjectId: quota?.subject.id || '',
    tools: quota ? [...quota.tools] : [ALL_TOOLS],
    perMinute: quota?.per_minute == null ? '' : String(quota.per_minute),
    perDay: quota?.per_day == null ? '' : String(quota.per_day),
    note: quota?.note || '',
  }
}

function limitOk(text) {
  const value = text.trim()
  return value === '' || (/^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= MAX_QUOTA_LIMIT)
}

/** What is wrong with the form, as an i18n key under `quotas.errors`, or null. The API checks the same and more. */
export function quotaFormError(form) {
  if (form.kind !== 'everyone' && !form.subjectId) return 'subject'
  if (!form.tools.length) return 'noTools'
  if (!limitOk(form.perMinute)) return 'perMinute'
  if (!limitOk(form.perDay)) return 'perDay'
  if (!form.perMinute.trim() && !form.perDay.trim()) return 'noLimit'
  return null
}

/** POST/PUT body from a form that passed quotaFormError */
export function quotaBody(form) {
  const limit = (text) => (text.trim() ? Number(text) : null)
  return {
    subject: form.kind === 'everyone' ? { kind: 'everyone' } : { kind: form.kind, id: form.subjectId },
    tools: form.tools.includes(ALL_TOOLS) ? [ALL_TOOLS] : [...form.tools],
    per_minute: limit(form.perMinute),
    per_day: limit(form.perDay),
    note: form.note.trim() || null,
  }
}
