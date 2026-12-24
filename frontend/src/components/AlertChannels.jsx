import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { BellRing, Check, Pencil, Plus, Send, Trash2 } from 'lucide-react'
import { alertsApi } from '../services/api'
import { useConfirm } from '../contexts/ConfirmContext'
import { useToast } from '../contexts/ToastContext'
import { CHANNEL_TYPES, channelBody, channelFormError } from '../utils/alerts'
import { formatDateTime } from '../utils/format'
import CodeBlock from './CodeBlock'
import {
  Alert, Badge, Button, Card, CardHeader, CheckRow, Dialog, DialogBody, DialogFooter, EmptyState, Field, IconButton, Input,
  LoadingBlock, Select,
} from './ui'

function ChannelDialog({ channel, onClose, onSaved }) {
  const { t } = useTranslation()
  const [form, setForm] = useState({
    type: channel?.type || 'discord', name: channel?.name || '', url: '', enabled: channel?.enabled ?? true,
  })
  const [saving, setSaving] = useState(false)
  const [touched, setTouched] = useState(false)
  const [error, setError] = useState('')
  const problem = channelFormError(form, !!channel)
  const problemText = (...keys) => (touched && keys.includes(problem) ? t(`alerts.channels.errors.${problem}`) : null)
  const set = (patch) => setForm((f) => ({ ...f, ...patch }))

  const save = async () => {
    setTouched(true)
    if (problem) return
    setSaving(true)
    setError('')
    try {
      const body = channelBody(form, !!channel)
      onSaved(channel ? await alertsApi.updateChannel(channel.id, body) : await alertsApi.addChannel(body))
      onClose()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog onClose={onClose} size="lg" title={t(channel ? 'alerts.channels.editTitle' : 'alerts.channels.addTitle')}>
      <DialogBody className="space-y-5">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-[12rem_1fr]">
          <Field label={t('alerts.channels.typeLabel')}>
            <Select value={form.type} disabled={!!channel} onChange={(e) => set({ type: e.target.value })} data-testid="channel-type">
              {CHANNEL_TYPES.map((type) => <option key={type} value={type}>{t(`alerts.channels.type.${type}`)}</option>)}
            </Select>
          </Field>
          <Field label={t('alerts.channels.nameLabel')} error={problemText('name')}>
            <Input value={form.name} maxLength={64} onChange={(e) => set({ name: e.target.value })} placeholder={t('alerts.channels.namePlaceholder')} invalid={!!problemText('name')} data-testid="channel-name" />
          </Field>
        </div>
        <Field label="URL" help={t(`alerts.channels.urlHelp.${form.type}`)} error={problemText('url', 'webhookUrl')}>
          <Input value={form.url} mono autoComplete="off" spellCheck={false} onChange={(e) => set({ url: e.target.value })}
            placeholder={channel ? t('alerts.channels.urlKeep', { url: channel.url }) : 'https://'} invalid={!!problemText('url', 'webhookUrl')} data-testid="channel-url" />
        </Field>
        <CheckRow label={t('alerts.channels.enabledLabel')} description={t('alerts.channels.enabledHelp')} checked={form.enabled} onChange={(e) => set({ enabled: e.target.checked })} data-testid="channel-enabled" />
      </DialogBody>
      <DialogFooter>
        <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="primary" size="sm" icon={Check} loading={saving} onClick={save} data-testid="channel-save">{t('common.save')}</Button>
      </DialogFooter>
    </Dialog>
  )
}

/** Where alerts are sent (#45). The API never gives a URL back, only its host and last characters. */
export default function AlertChannels() {
  const { t, i18n } = useTranslation()
  const toast = useToast()
  const { confirmDelete } = useConfirm()
  const [channels, setChannels] = useState(null)
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState(null)  // {} = new, channel = edit
  const [secret, setSecret] = useState('')
  const [testing, setTesting] = useState('')

  const load = useCallback(async () => {
    try {
      setChannels((await alertsApi.listChannels()).channels)
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [])
  useEffect(() => { load() }, [load])

  const errorText = (code) => (i18n.exists(`alerts.channels.deliveryError.${code}`)
    ? t(`alerts.channels.deliveryError.${code}`)
    : t('alerts.channels.httpError', { status: code.replace('http_', '') }))

  const saved = (channel) => {
    toast.success(t('alerts.channels.saved'))
    if (channel.secret) setSecret(channel.secret)
    load()
  }
  const test = async (channel) => {
    setTesting(channel.id)
    try {
      const { error: code } = await alertsApi.testChannel(channel.id)
      if (code) toast.error(t('alerts.channels.testFailed', { reason: errorText(code) }))
      else toast.success(t('alerts.channels.testSent'))
      await load()
    } catch (err) {
      toast.error(err.message)
    } finally {
      setTesting('')
    }
  }
  const remove = async (channel) => {
    if (!await confirmDelete(t('alerts.channels.deleteTarget', { name: channel.name }))) return
    try {
      await alertsApi.deleteChannel(channel.id)
      toast.success(t('alerts.channels.deleted'))
      load()
    } catch (err) {
      toast.error(err.message)
    }
  }

  return (
    <Card>
      <CardHeader
        title={t('alerts.channels.title')}
        description={t('alerts.channels.subtitle')}
        action={<Button variant="secondary" size="sm" icon={Plus} onClick={() => setDialog({})} data-testid="add-channel">{t('alerts.channels.add')}</Button>}
      />
      {error && <Alert tone="danger">{error}</Alert>}
      {!channels && !error && <LoadingBlock />}
      {channels?.length === 0 && <EmptyState compact icon={BellRing} title={t('alerts.channels.empty')} description={t('alerts.channels.emptyHint')} />}
      {channels?.length > 0 && (
        <div className="divide-y divide-border">
          {channels.map((channel) => (
            <div key={channel.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-start sm:gap-3" data-testid="channel">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="min-w-0 break-all text-sm font-medium text-foreground">{channel.name}</span>
                  <Badge tone="neutral">{t(`alerts.channels.type.${channel.type}`)}</Badge>
                  {!channel.enabled && <Badge tone="warning">{t('alerts.off')}</Badge>}
                </div>
                <p className="break-all font-mono text-xs text-muted-foreground">{channel.url}</p>
                {channel.last_error && (
                  <p className="text-xs text-danger" data-testid="channel-error">
                    {t('alerts.channels.failed', { time: formatDateTime(channel.last_error_at), reason: errorText(channel.last_error) })}
                  </p>
                )}
                <p className="text-xs text-muted-foreground">
                  {channel.last_sent_at ? t('alerts.channels.lastSent', { time: formatDateTime(channel.last_sent_at) }) : t('alerts.channels.neverSent')}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-0.5">
                <Button variant="secondary" size="xs" icon={Send} loading={testing === channel.id} disabled={!!testing} onClick={() => test(channel)} className="mr-1" data-testid="channel-test">{t('alerts.channels.test')}</Button>
                <IconButton icon={Pencil} title={t('common.edit')} onClick={() => setDialog(channel)} />
                <IconButton variant="destructive" icon={Trash2} title={t('common.delete')} onClick={() => remove(channel)} />
              </div>
            </div>
          ))}
        </div>
      )}
      <p className="mt-3 border-t border-border pt-3 text-xs text-muted-foreground">{t('alerts.channels.footnote')}</p>
      {dialog && <ChannelDialog channel={dialog.id ? dialog : null} onClose={() => setDialog(null)} onSaved={saved} />}
      {secret && (
        // No onClose: a click beside the dialog must not lose what is shown only once
        <Dialog size="lg" title={t('alerts.channels.secretTitle')}>
          <DialogBody className="space-y-4">
            <Alert tone="warning">{t('alerts.channels.secretNote')}</Alert>
            <CodeBlock value={secret} sensitive />
          </DialogBody>
          <DialogFooter>
            <Button variant="primary" size="sm" onClick={() => setSecret('')} data-testid="secret-done">{t('common.close')}</Button>
          </DialogFooter>
        </Dialog>
      )}
    </Card>
  )
}
