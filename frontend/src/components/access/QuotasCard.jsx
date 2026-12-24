import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Gauge, Pencil, Plus, Trash2 } from 'lucide-react'
import clsx from 'clsx'
import { quotasApi } from '../../services/api'
import { useConfirm } from '../../contexts/ConfirmContext'
import { useToast } from '../../contexts/ToastContext'
import { ALL_TOOLS, subjectLabel } from '../../utils/access'
import { QUOTA_SUBJECT_KINDS, quotaBody, quotaForm, quotaFormError } from '../../utils/quotas'
import {
  Alert, Badge, Button, Card, CardHeader, Checkbox, Dialog, DialogBody, DialogFooter, EmptyState, Field, IconButton, Input, Select,
} from '../ui'

function QuotaDialog({ serviceId, quota, tools, subjects, onClose, onSaved }) {
  const { t } = useTranslation()
  const [form, setForm] = useState(() => quotaForm(quota))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [touched, setTouched] = useState(false)
  // A subject the lists no longer hold (a revoked token) or a removed tool is kept, so an edit does not drop it
  const options = useMemo(() => {
    const list = subjects[form.kind] || []
    if (!form.subjectId || list.some((o) => o.id === form.subjectId)) return list
    return [{ id: form.subjectId, label: quota?.subject.label || form.subjectId, hint: '' }, ...list]
  }, [subjects, form.kind, form.subjectId, quota])
  const names = [...new Set([...tools, ...form.tools.filter((n) => n !== ALL_TOOLS)])]
  const all = form.tools.includes(ALL_TOOLS)
  const problem = quotaFormError(form)
  const problemText = (...keys) => (touched && keys.includes(problem) ? t(`quotas.errors.${problem}`) : null)

  const set = (patch) => setForm((f) => ({ ...f, ...patch }))
  const toggleTool = (name) => set({ tools: form.tools.includes(name) ? form.tools.filter((n) => n !== name) : [...form.tools, name] })

  const save = async () => {
    setTouched(true)
    if (problem) return
    setSaving(true)
    setError('')
    try {
      if (quota) await quotasApi.update(serviceId, quota.id, quotaBody(form))
      else await quotasApi.create(serviceId, quotaBody(form))
      onSaved()
      onClose()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog onClose={onClose} size="lg" title={t(quota ? 'quotas.editTitle' : 'quotas.addTitle')} description={t('quotas.dialogSubtitle')}>
      <DialogBody className="space-y-5">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-[12rem_1fr]">
          <Field label={t('access.rules.subjectKindLabel')} help={form.kind === 'everyone' ? t('quotas.subjectHelp.everyone') : null}>
            <Select value={form.kind} onChange={(e) => set({ kind: e.target.value, subjectId: '' })} data-testid="quota-subject-kind">
              {QUOTA_SUBJECT_KINDS.map((k) => <option key={k} value={k}>{k === 'everyone' ? t('quotas.everyone') : t(`access.subject.${k}`)}</option>)}
            </Select>
          </Field>
          {form.kind !== 'everyone' && (
            <Field label={t('access.rules.subjectLabel')} help={t(`quotas.subjectHelp.${form.kind}`)} error={problemText('subject')}>
              <Select value={form.subjectId} onChange={(e) => set({ subjectId: e.target.value })} invalid={!!problemText('subject')} data-testid="quota-subject">
                <option value="">{options.length ? t('access.rules.chooseSubject') : t(`access.rules.noSubjects.${form.kind}`)}</option>
                {options.map((o) => <option key={o.id} value={o.id}>{o.hint && o.hint !== o.label ? `${o.label} (${o.hint})` : o.label}</option>)}
              </Select>
            </Field>
          )}
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label={t('quotas.perDayLabel')} help={t('quotas.perDayHelp')} error={problemText('perDay', 'noLimit')}>
            <Input inputMode="numeric" value={form.perDay} onChange={(e) => set({ perDay: e.target.value })} placeholder={t('quotas.noLimit')} invalid={!!problemText('perDay', 'noLimit')} data-testid="quota-per-day" />
          </Field>
          <Field label={t('quotas.perMinuteLabel')} help={t('quotas.perMinuteHelp')} error={problemText('perMinute')}>
            <Input inputMode="numeric" value={form.perMinute} onChange={(e) => set({ perMinute: e.target.value })} placeholder={t('quotas.noLimit')} invalid={!!problemText('perMinute')} data-testid="quota-per-minute" />
          </Field>
        </div>
        <Field label={t('access.rules.toolsLabel')} help={t('quotas.toolsHelp')} error={problemText('noTools')}>
          <div className="divide-y divide-border rounded-md border border-border">
            <label className="flex cursor-pointer items-center gap-3 px-3 py-2 hover:bg-muted/60">
              <Checkbox checked={all} onChange={() => set({ tools: all ? [] : [ALL_TOOLS] })} data-testid="quota-all-tools" />
              <span className="text-sm font-medium text-foreground">{t('access.rules.allTools')}</span>
            </label>
            {names.map((name) => (
              <label key={name} className={clsx('flex items-center gap-3 px-3 py-2', all ? 'opacity-50' : 'cursor-pointer hover:bg-muted/60')}>
                <Checkbox checked={!all && form.tools.includes(name)} disabled={all} onChange={() => toggleTool(name)} data-testid={`quota-tool-${name}`} />
                <span className="min-w-0 break-all font-mono text-xs text-foreground">{name}</span>
              </label>
            ))}
          </div>
        </Field>
        <Field label={t('access.rules.noteLabel')}>
          <Input value={form.note} maxLength={256} onChange={(e) => set({ note: e.target.value })} placeholder={t('quotas.notePlaceholder')} />
        </Field>
      </DialogBody>
      <DialogFooter>
        <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="primary" size="sm" icon={Check} loading={saving} onClick={save} data-testid="quota-save">{t('common.save')}</Button>
      </DialogFooter>
    </Dialog>
  )
}

/** Today's use of a daily limit: the callers that used it most, each against the whole limit. */
function Usage({ quota }) {
  const { t } = useTranslation()
  const { callers, top } = quota.usage_today
  if (callers === 0) return <p className="text-xs text-muted-foreground">{t('quotas.unused')}</p>
  return (
    <div className="space-y-1.5">
      {top.map((caller) => {
        const share = Math.min(1, caller.calls / quota.per_day)
        return (
          <div key={caller.id} className="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 text-xs sm:grid-cols-[12rem_1fr_minmax(7rem,auto)]" data-testid="quota-usage">
            <span className="min-w-0 truncate text-muted-foreground" title={caller.label || caller.id}>{caller.label || caller.id}</span>
            <span className="order-last col-span-2 h-1.5 overflow-hidden rounded-full bg-muted sm:order-none sm:col-span-1" aria-hidden="true">
              <span className={clsx('block h-full rounded-full', share >= 1 ? 'bg-destructive' : share >= 0.8 ? 'bg-warning' : 'bg-success')} style={{ width: `${share * 100}%` }} />
            </span>
            <span className={clsx('text-right tabular-nums', share >= 1 ? 'font-medium text-destructive' : 'text-foreground')}>
              {caller.calls.toLocaleString()} / {quota.per_day.toLocaleString()}
            </span>
          </div>
        )
      })}
      {callers > top.length && <p className="text-xs text-muted-foreground">{t('quotas.moreCallers', { n: callers - top.length })}</p>}
    </div>
  )
}

/** A server's quotas (#43) on its Access tab, with today's use. */
export default function QuotasCard({ serviceId, tools, subjects, policyStatus }) {
  const { t } = useTranslation()
  const toast = useToast()
  const { confirmDelete } = useConfirm()
  const [quotas, setQuotas] = useState(null)
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState(null)  // {} = new, quota = edit

  const load = useCallback(async () => {
    try {
      setQuotas((await quotasApi.list(serviceId)).quotas)
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [serviceId])
  useEffect(() => { load() }, [load])

  const name = (quota) => (quota.subject.kind === 'everyone' ? t('quotas.everyone') : subjectLabel(quota.subject))

  const remove = async (quota) => {
    if (!await confirmDelete(t('quotas.deleteTarget', { subject: name(quota) }))) return
    try {
      await quotasApi.delete(serviceId, quota.id)
      toast.success(t('quotas.deleted'))
      load()
    } catch (err) {
      toast.error(err.message)
    }
  }

  return (
    <Card data-testid="quotas-card">
      <CardHeader
        title={t('quotas.title')}
        description={t('quotas.subtitle')}
        action={<Button variant="secondary" size="sm" icon={Plus} onClick={() => setDialog({})} data-testid="add-quota">{t('quotas.add')}</Button>}
      />
      {error && <Alert tone="danger">{error}</Alert>}
      {quotas?.length > 0 && policyStatus?.quotas_enforced === false && (
        <Alert tone="warning" className="mb-3" title={t('quotas.notEnforcedTitle')}>{t('quotas.notEnforcedBody')}</Alert>
      )}
      {quotas?.length === 0 && <EmptyState compact icon={Gauge} title={t('quotas.empty')} description={t('quotas.emptyHint')} />}
      {quotas?.length > 0 && (
        <div className="divide-y divide-border">
          {quotas.map((quota) => (
            <div key={quota.id} className="flex items-start gap-3 py-3" data-testid="quota">
              <div className="min-w-0 flex-1 space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {quota.subject.kind !== 'everyone' && <Badge tone="neutral">{t(`access.subject.${quota.subject.kind}`)}</Badge>}
                  <span className="min-w-0 break-all text-sm font-medium text-foreground" title={quota.subject.id || undefined}>{name(quota)}</span>
                  {quota.per_day != null && <Badge tone="info">{t('quotas.perDay', { n: quota.per_day.toLocaleString() })}</Badge>}
                  {quota.per_minute != null && <Badge tone="info">{t('quotas.perMinute', { n: quota.per_minute.toLocaleString() })}</Badge>}
                </div>
                <div className="flex flex-wrap gap-1">
                  {quota.tools.includes(ALL_TOOLS)
                    ? <Badge tone="neutral">{t('access.rules.allTools')}</Badge>
                    : quota.tools.map((n) => <Badge key={n} tone="neutral" mono>{n}</Badge>)}
                </div>
                {quota.usage_today && <Usage quota={quota} />}
                {quota.note && <p className="text-xs text-muted-foreground">{quota.note}</p>}
              </div>
              <div className="flex shrink-0 items-center gap-0.5">
                <IconButton icon={Pencil} title={t('common.edit')} onClick={() => setDialog(quota)} />
                <IconButton variant="destructive" icon={Trash2} title={t('common.delete')} onClick={() => remove(quota)} />
              </div>
            </div>
          ))}
        </div>
      )}
      <p className="mt-3 border-t border-border pt-3 text-xs text-muted-foreground">{t('quotas.footnote')}</p>
      {dialog && (
        <QuotaDialog serviceId={serviceId} quota={dialog.id ? dialog : null} tools={tools.map((tl) => tl.name)} subjects={subjects}
          onClose={() => setDialog(null)} onSaved={() => { toast.success(t('quotas.saved')); load() }} />
      )}
    </Card>
  )
}
