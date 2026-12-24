import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ArrowUpCircle, ExternalLink, Pin, RefreshCw, Undo2 } from 'lucide-react'
import { relativeTimeParts, formatDateTime } from '../utils/format'
import { versionState, versionUrl } from '../utils/serverVersion'
import { Alert, Button, IconButton } from './ui'

function Published({ version }) {
  const { t } = useTranslation()
  const parts = relativeTimeParts(version.published_at)
  if (!parts) return <span>{t('marketplace.version.publishedUnknown')}</span>
  return (
    <span title={formatDateTime(version.published_at)}>
      {t('marketplace.version.published', { ago: t(`common.relative.${parts.key}`, { n: parts.n }) })}
    </span>
  )
}

/**
 * The version block of a custom server's card: what it is pinned to, what is newer, one step back.
 * notice: { tone, text, serviceId? } of the last version change of this server, kept until the next one.
 */
export default function ServerVersion({ definition, disabled, notice, onPin, onCheck, onUpgrade, onRollback }) {
  const { t } = useTranslation()
  const state = versionState(definition)
  const { pinned, available, previous } = definition
  const url = available && versionUrl(available)

  return (
    <div className="mb-3 mt-2 space-y-2 text-xs text-muted-foreground">
      {state === 'pinned' && (
        <div className="flex items-center gap-2">
          <Pin className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
            <span className="font-mono text-foreground">{pinned.version}</span>
            {' · '}
            <Published version={pinned} />
          </span>
          <IconButton size="sm" icon={RefreshCw} title={t('marketplace.version.check')} onClick={onCheck} disabled={disabled} />
        </div>
      )}
      {state === 'unpinned' && (
        <div className="flex items-center justify-between gap-2">
          <span>{t('marketplace.version.unpinned')}</span>
          <Button size="xs" icon={Pin} onClick={onPin} disabled={disabled} className="shrink-0">
            {t('marketplace.version.pin')}
          </Button>
        </div>
      )}
      {state === 'blocked' && (
        <p>
          {t('marketplace.version.cannotPin')}{' '}
          {t(`marketplace.version.blocked.${definition.pin_blocked}`, { defaultValue: definition.pin_blocked })}
        </p>
      )}

      {available && (
        <Alert tone="info" className="text-xs">
          <p className="[overflow-wrap:anywhere]">
            {t('marketplace.version.available', { version: available.version })}
            {' · '}
            <Published version={available} />
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2">
            <Button size="xs" icon={ArrowUpCircle} onClick={onUpgrade} disabled={disabled}>
              {t('marketplace.version.upgrade')}
            </Button>
            {url && (
              <a href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 underline underline-offset-2">
                {t('marketplace.version.packagePage')}
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            )}
          </div>
        </Alert>
      )}
      {previous && (
        <Button size="xs" variant="ghost" icon={Undo2} onClick={onRollback} disabled={disabled} className="-ml-2.5">
          {t('marketplace.version.rollback', { version: previous.version })}
        </Button>
      )}

      {notice && (
        <Alert tone={notice.tone} className="text-xs">
          <p className="max-h-60 overflow-y-auto whitespace-pre-wrap [overflow-wrap:anywhere]">{notice.text}</p>
          {notice.serviceId && (
            <Link to={`/services/${notice.serviceId}`} className="mt-1 inline-block underline underline-offset-2">
              {t('marketplace.version.reviewTools')}
            </Link>
          )}
        </Alert>
      )}
    </div>
  )
}
