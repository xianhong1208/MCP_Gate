import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { managedApi } from '../services/api'
import { DEFAULT_LIMITS, LIMIT_RANGES, limitsBody, limitsForm } from '../utils/serverLimits'
import { Alert, Button, Dialog, DialogBody, DialogFooter, Field, Input } from './ui'

/** Memory, CPU and process limits of one managed container. onSaved(process) after the server accepted them. */
export default function ServerLimitsModal({ process, onClose, onSaved, onFailed }) {
  const { t } = useTranslation()
  const [form, setForm] = useState(() => limitsForm(process.limits))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const { body, invalid = [] } = limitsBody(form)
  const running = process.actual_state === 'running'

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const result = await managedApi.setLimits(process.id, body)
      onSaved(result.process)
    } catch (err) {
      setError(err.message || t('marketplace.limits.failed'))
      setSaving(false)
      onFailed()
    }
  }

  return (
    <Dialog open onClose={onClose} size="md" title={t('marketplace.limits.title', { name: process.name })} description={t('marketplace.limits.hint')}>
      <DialogBody className="space-y-4">
        {Object.entries(LIMIT_RANGES).map(([field, [min, max]]) => (
          <Field key={field} label={t(`marketplace.limits.${field}`)} help={t('marketplace.limits.range', { min, max })}>
            <Input
              value={form[field]}
              onChange={(e) => setForm((f) => ({ ...f, [field]: e.target.value }))}
              inputMode={field === 'cpus' ? 'decimal' : 'numeric'}
              invalid={invalid.includes(field)}
              aria-label={t(`marketplace.limits.${field}`)}
              mono
            />
          </Field>
        ))}
        {running && <p className="text-xs text-muted-foreground">{t('marketplace.limits.restarts')}</p>}
        {error && <Alert tone="danger"><p className="max-h-60 overflow-y-auto whitespace-pre-wrap [overflow-wrap:anywhere]">{error}</p></Alert>}
      </DialogBody>
      <DialogFooter between>
        <Button variant="ghost" onClick={() => setForm(limitsForm(DEFAULT_LIMITS))} disabled={saving}>
          {t('marketplace.limits.defaults')}
        </Button>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" onClick={save} loading={saving} disabled={!body}>
            {running ? t('marketplace.limits.saveRestart') : t('marketplace.limits.save')}
          </Button>
        </div>
      </DialogFooter>
    </Dialog>
  )
}
