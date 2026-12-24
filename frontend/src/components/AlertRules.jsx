import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, RotateCcw } from 'lucide-react'
import { alertsApi } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { defaultForm, limitOk, ruleBody, ruleForm, sameForm } from '../utils/alerts'
import { Alert, Button, Card, CardHeader, CheckRow, Input, LoadingBlock } from './ui'

function Rule({ rule, onSaved }) {
  const { t } = useTranslation()
  const toast = useToast()
  const [form, setForm] = useState(() => ruleForm(rule))
  const [saving, setSaving] = useState(false)
  const changed = !sameForm(form, ruleForm(rule))
  const wrong = rule.settings.filter((s) => !limitOk(s, form.limits[s.name]))

  const save = async () => {
    setSaving(true)
    try {
      const saved = await alertsApi.setRule(rule.rule, ruleBody(form))
      setForm(ruleForm(saved))
      onSaved(saved)
      toast.success(t('alerts.rules.saved'))
    } catch (err) {
      toast.error(err.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-3 py-4" data-testid={`rule-${rule.rule}`}>
      <CheckRow
        label={t(`alerts.rules.name.${rule.rule}`)} description={t(`alerts.rules.about.${rule.rule}`)}
        checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
      />
      {(rule.settings.length > 0 || changed) && (
        <div className="flex flex-wrap items-end gap-x-4 gap-y-3 pl-7">
          {rule.settings.map((s) => (
            <label key={s.name} className="block">
              <span className="mb-1 block text-xs text-muted-foreground">{t(`alerts.rules.limit.${s.name}`)}</span>
              <Input
                size="sm" inputMode="numeric" className="!w-28 tabular-nums" value={form.limits[s.name]} disabled={!form.enabled}
                invalid={wrong.includes(s)} onChange={(e) => setForm({ ...form, limits: { ...form.limits, [s.name]: e.target.value } })}
                data-testid={`limit-${s.name}`}
              />
            </label>
          ))}
          {!sameForm(form, defaultForm(rule)) && (
            <Button variant="ghost" size="sm" icon={RotateCcw} onClick={() => setForm(defaultForm(rule))} data-testid="rule-defaults">{t('alerts.rules.defaults')}</Button>
          )}
          {changed && (
            <Button variant="primary" size="sm" icon={Check} loading={saving} disabled={wrong.length > 0} onClick={save} data-testid="rule-save">{t('common.save')}</Button>
          )}
        </div>
      )}
      {wrong.map((s) => (
        <p key={s.name} className="pl-7 text-xs text-danger">
          {t('alerts.rules.range', { name: t(`alerts.rules.limit.${s.name}`), min: s.min.toLocaleString(), max: s.max.toLocaleString() })}
        </p>
      ))}
    </div>
  )
}

/** The built-in rules (#45): on or off, and their limits, for every server. */
export default function AlertRules() {
  const { t } = useTranslation()
  const [rules, setRules] = useState(null)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    try {
      setRules((await alertsApi.listRules()).rules)
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [])
  useEffect(() => { load() }, [load])

  return (
    <Card>
      <CardHeader title={t('alerts.rules.title')} description={t('alerts.rules.subtitle')} />
      {error && <Alert tone="danger">{error}</Alert>}
      {!rules && !error && <LoadingBlock />}
      {rules && (
        <div className="divide-y divide-border">
          {rules.map((rule) => (
            <Rule key={rule.rule} rule={rule} onSaved={(saved) => setRules((all) => all.map((r) => (r.rule === saved.rule ? saved : r)))} />
          ))}
        </div>
      )}
    </Card>
  )
}
