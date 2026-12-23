import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Bell, BellRing, CheckCircle2, ChevronLeft, ChevronRight, RefreshCw, SlidersHorizontal } from 'lucide-react'
import clsx from 'clsx'
import { alertsApi } from '../services/api'
import AlertChannels from '../components/AlertChannels'
import AlertRules from '../components/AlertRules'
import { alertLink } from '../utils/alerts'
import { formatDateTime } from '../utils/format'
import { Alert, Button, Card, EmptyState, IconButton, LoadingBlock, PageHeader, SegmentedControl, StatusPill, Tabs } from '../components/ui'

const PAGE_SIZE = 50
const VIEWS = ['alerts', 'channels', 'rules']

function AlertRow({ alert }) {
  const { t } = useTranslation()
  const open = !alert.closed_at
  const link = alertLink(alert)
  const { calls, errors, limit, count, server, tool, caller } = alert.details
  const n = (value) => value?.toLocaleString()
  return (
    <li className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-start sm:gap-4" data-testid="alert">
      <StatusPill tone={open ? 'danger' : 'neutral'} className="mt-0.5 sm:w-24">{t(open ? 'alerts.open' : 'alerts.closed')}</StatusPill>
      <div className="min-w-0 flex-1">
        <p className="break-words text-sm text-foreground">
          {t(`alerts.text.${alert.rule}`, { server, tool, caller, calls: n(calls), errors: n(errors), limit: n(limit), n: n(count) })}
        </p>
        <p className="mt-0.5 text-xs text-muted-foreground tabular-nums">
          {open
            ? t('alerts.since', { time: formatDateTime(alert.opened_at) })
            : t('alerts.between', { from: formatDateTime(alert.opened_at), to: formatDateTime(alert.closed_at) })}
        </p>
      </div>
      {link && <Link to={link} className="shrink-0 text-xs font-medium text-link hover:underline">{t('alerts.view')}</Link>}
    </li>
  )
}

function AlertList() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const state = params.get('state') === 'closed' ? 'closed' : 'open'
  const page = Math.max(1, parseInt(params.get('page'), 10) || 1)
  const [data, setData] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState('')
  const requestId = useRef(0)  // an answer to an older choice is not shown

  const load = useCallback(async () => {
    const id = ++requestId.current
    setIsLoading(true)
    try {
      const res = await alertsApi.list({ state, page, pageSize: PAGE_SIZE })
      if (id !== requestId.current) return
      setData(res)
      setError('')
    } catch (err) {
      if (id !== requestId.current) return
      setData(null)
      setError(err.message)
    } finally {
      if (id === requestId.current) setIsLoading(false)
    }
  }, [state, page])
  useEffect(() => { load() }, [load])

  const go = (next) => setParams(Object.fromEntries(Object.entries(next).filter(([, v]) => v)))
  const totalPages = Math.ceil((data?.total_count || 0) / PAGE_SIZE)
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <SegmentedControl value={state} onChange={(key) => go({ state: key === 'closed' && key })}
          items={[{ key: 'open', label: t('alerts.filterOpen') }, { key: 'closed', label: t('alerts.filterClosed') }]} />
        <IconButton variant="secondary" icon={RefreshCw} title={t('alerts.refresh')} onClick={load} disabled={isLoading} className={clsx(isLoading && 'animate-spin')} />
      </div>
      {error && <Alert tone="danger">{error}</Alert>}
      {!data && !error && <LoadingBlock />}
      {data && (
        <Card padding="none">
          {data.alerts.length === 0
            ? <EmptyState icon={CheckCircle2} title={t(state === 'open' ? 'alerts.noneOpen' : 'alerts.noneClosed')} description={t('alerts.noneHint')} />
            : <ul className="divide-y divide-border">{data.alerts.map((alert) => <AlertRow key={alert.id} alert={alert} />)}</ul>}
        </Card>
      )}
      {totalPages > 1 && (
        <div className="flex items-center justify-end gap-2">
          <Button variant="secondary" size="sm" icon={ChevronLeft} disabled={page === 1} onClick={() => go({ state: params.get('state'), page: page > 2 && String(page - 1) })} aria-label={t('common.pagination.previous')} />
          <span className="px-1 text-xs text-muted-foreground tabular-nums">{t('audit.list.pageOf', { page, total: totalPages })}</span>
          <Button variant="secondary" size="sm" icon={ChevronRight} disabled={page >= totalPages} onClick={() => go({ state: params.get('state'), page: String(page + 1) })} aria-label={t('common.pagination.next')} />
        </div>
      )}
    </div>
  )
}

/** Alerts (#45): what is wrong now and was before, where messages go, and the rules. */
export default function AlertsPage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const view = VIEWS.includes(params.get('view')) ? params.get('view') : 'alerts'
  return (
    <div className="space-y-8">
      <PageHeader title={t('alerts.title')} description={t('alerts.subtitle')} />
      <Tabs
        value={view} onChange={(key) => setParams(key === 'alerts' ? {} : { view: key })} className="-mt-4"
        items={[
          { key: 'alerts', label: t('alerts.views.alerts'), icon: Bell },
          { key: 'channels', label: t('alerts.views.channels'), icon: BellRing },
          { key: 'rules', label: t('alerts.views.rules'), icon: SlidersHorizontal },
        ]}
      />
      {view === 'alerts' && <AlertList />}
      {view === 'channels' && <AlertChannels />}
      {view === 'rules' && <AlertRules />}
    </div>
  )
}
