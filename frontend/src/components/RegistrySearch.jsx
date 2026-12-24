import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ExternalLink, Play, Search } from 'lucide-react'
import { byoApi, registryApi } from '../services/api'
import { relativeTimeParts } from '../utils/format'
import { canDeploy, isAdded, registryArgs, registryForm, registryProblems, registryRequests } from '../utils/registry'
import {
  Alert, Badge, Button, Card, Dialog, DialogBody, DialogFooter, Field, Input, SearchInput, Select,
} from './ui'

function ResultCard({ entry, added, onDeploy }) {
  const { t } = useTranslation()
  const ago = relativeTimeParts(entry.published_at)
  return (
    <Card className="flex flex-col">
      <div className="mb-2 flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-medium text-foreground [overflow-wrap:anywhere]">{entry.title}</h3>
          <p className="mt-0.5 font-mono text-2xs text-subtle-foreground [overflow-wrap:anywhere]">{entry.name}</p>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          {entry.deprecated && <Badge tone="warning">{t('marketplace.registry.deprecated')}</Badge>}
          {added && <Badge tone="success">{t('marketplace.registry.added')}</Badge>}
        </div>
      </div>
      <p className="mb-3 line-clamp-4 text-xs text-muted-foreground [overflow-wrap:anywhere]">{entry.description}</p>
      <p className="mb-3 text-xs text-muted-foreground [overflow-wrap:anywhere]">
        <span className="font-mono text-foreground">{entry.package_name} {entry.version}</span>
        {ago && <> · {t('marketplace.registry.updated', { ago: t(`common.relative.${ago.key}`, { n: ago.n }) })}</>}
      </p>
      <div className="mt-auto flex items-center gap-3 border-t border-border pt-3">
        <Button size="sm" icon={Play} onClick={onDeploy}>{t('marketplace.registry.deploy')}</Button>
        {entry.url && (
          <a href={entry.url} target="_blank" rel="noopener noreferrer" className="ml-auto inline-flex items-center gap-1 text-xs text-muted-foreground underline underline-offset-2 hover:text-foreground">
            {t('marketplace.registry.source')}
            <ExternalLink className="h-3 w-3" aria-hidden="true" />
          </a>
        )}
      </div>
    </Card>
  )
}

function ValueInput({ choices, optional, label, ...props }) {
  const { t } = useTranslation()
  if (!choices.length) return <Input aria-label={label} mono autoComplete="off" {...props} />
  return (
    <Select aria-label={label} {...props}>
      {(optional || !props.value) && <option value="">{t('marketplace.registry.notSet')}</option>}
      {choices.map((c) => <option key={c} value={c}>{c}</option>)}
    </Select>
  )
}

function DeployModal({ entry, stageText, onClose, onDeploying, onDeployed }) {
  const { t } = useTranslation()
  const [form, setForm] = useState(() => registryForm(entry))
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const problems = registryProblems(entry, form)
  const asked = entry.arguments.map((a, i) => ({ ...a, i })).filter((a) => a.value === null)

  const deploy = async () => {
    setSubmitting(true)
    setError('')
    onDeploying(true)
    const requests = registryRequests(entry, form)
    try {
      const definition = await byoApi.create(requests.definition)
      // From here on the definition exists: a failed start is shown on its card, not here
      const result = await byoApi.deploy(definition.id, requests.deploy)
        .catch((err) => ({ success: false, message: err.message }))
      onDeployed(result)
    } catch (err) {
      setError(err.message || t('marketplace.byo.deployFailed'))
      setSubmitting(false)
    } finally {
      onDeploying(false)
    }
  }

  return (
    <Dialog
      open onClose={onClose} size="xl"
      title={t('marketplace.registry.deployTitle', { title: entry.title })}
      description={t('marketplace.registry.deployHint', { package: entry.package_name, version: entry.version })}
    >
      <DialogBody className="space-y-5">
        <Field label={t('marketplace.registry.name')} required>
          <Input value={form.name} maxLength={64} invalid={problems.name} aria-label={t('marketplace.registry.name')}
            onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} />
        </Field>

        {asked.length > 0 && (
          <section className="space-y-4">
            <h3 className="text-sm font-medium text-foreground">{t('marketplace.registry.arguments')}</h3>
            {asked.map((a) => {
              const label = a.flag || t('marketplace.registry.argument', { n: a.i + 1 })
              const value = form.arguments[a.i]
              const invalid = problems.arguments.has(a.i)
              return (
                <Field key={a.i} required={a.required} label={<span className="font-mono">{label}</span>}
                  help={invalid && value.trim() ? t('marketplace.registry.invalidValue') : a.help}>
                  <ValueInput label={label} choices={a.choices} optional={!a.required} value={value} invalid={invalid && !!value.trim()}
                    onChange={(e) => setForm((f) => ({ ...f, arguments: f.arguments.with(a.i, e.target.value) }))} />
                </Field>
              )
            })}
          </section>
        )}

        {entry.env.length > 0 && (
          <section className="space-y-4">
            <h3 className="text-sm font-medium text-foreground">{t('marketplace.registry.env')}</h3>
            {entry.env.map((v) => (
              <Field key={v.name} required={v.required} help={v.help} label={<span className="font-mono [overflow-wrap:anywhere]">{v.name}</span>}>
                <ValueInput label={v.name} choices={v.choices} optional={!v.required} value={form.env[v.name]}
                  {...(v.secret && !v.choices.length ? { type: 'password', autoComplete: 'new-password' } : {})}
                  onChange={(e) => setForm((f) => ({ ...f, env: { ...f.env, [v.name]: e.target.value } }))} />
              </Field>
            ))}
          </section>
        )}

        <div>
          <p className="mb-1.5 text-sm font-medium text-foreground">{t('marketplace.registry.command')}</p>
          <code className="block rounded-md border border-border bg-muted/50 px-3 py-2 font-mono text-xs text-foreground [overflow-wrap:anywhere]">
            {[entry.command, ...registryArgs(entry, form)].join(' ')}
          </code>
        </div>
        {error && <Alert tone="danger">{error}</Alert>}
      </DialogBody>
      <DialogFooter>
        <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="primary" onClick={deploy} loading={submitting} disabled={!canDeploy(problems)}>
          {submitting ? (stageText || t('marketplace.byo.deploying')) : t('marketplace.registry.deploy')}
        </Button>
      </DialogFooter>
    </Dialog>
  )
}

/** Search the official MCP registry and deploy a result as a custom server. Asks only when the person presses Search. */
export default function RegistrySearch({ definitions, stageText, onDeploying, onDeployed }) {
  const { t } = useTranslation()
  const [text, setText] = useState('')
  const [found, setFound] = useState(null)      // { text, servers, notRunnable, cursor }
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [target, setTarget] = useState(null)
  const latest = useRef(0)

  const ask = async (query, before) => {
    const mine = ++latest.current               // an older, slower answer must not replace a newer one
    setLoading(true)
    setError('')
    try {
      const r = await registryApi.search(query, before?.cursor)
      if (mine !== latest.current) return
      setFound({
        text: query,
        servers: [...(before?.servers || []), ...r.servers],
        notRunnable: (before?.notRunnable || 0) + r.not_runnable,
        cursor: r.next_cursor,
      })
    } catch (err) {
      if (mine === latest.current) setError(err.message || t('marketplace.registry.failed'))
    } finally {
      if (mine === latest.current) setLoading(false)
    }
  }

  const submit = (e) => {
    e.preventDefault()
    if (!text.trim()) return
    setFound(null)
    ask(text.trim())
  }

  return (
    <div className="space-y-6">
      <Alert tone="warning">{t('marketplace.registry.notice')}</Alert>
      <form onSubmit={submit} className="flex max-w-xl gap-2">
        <SearchInput icon={Search} value={text} onChange={(e) => setText(e.target.value)} maxLength={100}
          placeholder={t('marketplace.registry.placeholder')} aria-label={t('marketplace.registry.placeholder')} className="min-w-0 flex-1" />
        <Button type="submit" variant="primary" loading={loading && !found} disabled={!text.trim()}>{t('marketplace.registry.search')}</Button>
      </form>

      {error && <Alert tone="danger">{error}</Alert>}

      {found && (
        <>
          {found.servers.length > 0 && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {found.servers.map((entry) => (
                <ResultCard key={entry.name} entry={entry} added={isAdded(entry, definitions)} onDeploy={() => setTarget(entry)} />
              ))}
            </div>
          )}
          <div className="space-y-3 text-sm text-muted-foreground">
            {found.servers.length === 0 && !found.cursor && <p>{t('marketplace.registry.empty')}</p>}
            {found.notRunnable > 0 && <p>{t('marketplace.registry.notRunnable', { n: found.notRunnable })}</p>}
            {found.cursor && <Button onClick={() => ask(found.text, found)} loading={loading}>{t('marketplace.registry.more')}</Button>}
          </div>
        </>
      )}

      {target && (
        <DeployModal entry={target} stageText={stageText} onClose={() => setTarget(null)} onDeploying={onDeploying} onDeployed={onDeployed} />
      )}
    </div>
  )
}
