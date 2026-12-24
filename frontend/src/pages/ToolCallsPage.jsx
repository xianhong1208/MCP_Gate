import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Activity, ArrowDown, ChevronLeft, ChevronRight, Download, Gauge, RefreshCw } from 'lucide-react'
import clsx from 'clsx'
import { servicesApi, toolCallsApi } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { exportToolCallsToCSV } from '../utils/export'
import { formatDateTime, formatMs } from '../utils/format'
import {
  PageHeader, Button, IconButton, StatusPill, Card, EmptyState, Alert, LoadingBlock,
  Field, Input, Select, Tabs, Table, THead, TBody, TR, TH, TD,
} from '../components/ui'

const PAGE_SIZE = 50
const NOTHING = { calls: [], tools: [], total_count: 0 }
const EXPORT_LIMIT = 10000
const PERIODS = ['1', '24', '168', '720', 'all']
const DEFAULT_PERIOD = '168'
const OUTCOME_TONES = {
  ok: 'success',
  error: 'danger',
  invalid_arguments: 'warning',
  not_found: 'warning',
  cancelled: 'neutral',
  denied: 'danger',
}
/** 0.034 -> "3.4%"; a rate that is not zero never reads as 0% */
const formatRate = (rate) => (rate < 0.001 ? '<0.1%' : `${Number((rate * 100).toFixed(1))}%`)
const REASONS = ['not_approved', 'denied_by_rule', 'outside_only_rule', 'unscoped_tool_requires_scope', 'missing_scope', 'quota_exceeded']

/** A text filter that applies shortly after typing stops, so each letter is not a request of its own */
function TextFilter({ value, onApply, ...rest }) {
  const [text, setText] = useState(value)
  const applied = useRef(value)
  const apply = useRef(onApply)
  useEffect(() => { apply.current = onApply })

  useEffect(() => {
    if (value !== applied.current) {  // changed from outside: a link, the back button, "Clear filters"
      applied.current = value
      setText(value)
    }
  }, [value])

  useEffect(() => {
    if (text === applied.current) return undefined
    const timer = setTimeout(() => {
      applied.current = text
      apply.current(text)
    }, 300)
    return () => clearTimeout(timer)
  }, [text])

  return <Input size="sm" type="text" value={text} onChange={(e) => setText(e.target.value)} {...rest} />
}

function Caller({ call }) {
  const { t } = useTranslation()
  const client = call.token_kind === 'pat'
    ? t('toolCalls.pat', { label: call.token_label || call.jti.slice(0, 8) })
    : call.client_name || call.client_id
  // A client's own token (client_credentials) has no user behind it
  const main = call.user_email || client || call.sub
  return (
    <>
      <span className="block truncate" title={main}>{main}</span>
      {client && client !== main && (
        <span className="block truncate text-xs text-muted-foreground" title={client}>{client}</span>
      )}
    </>
  )
}

/** Error rate and latency per tool (#42). `linkTo` gives the address of the calls behind a number. */
function ToolStatsTable({ tools, linkTo }) {
  const { t } = useTranslation()
  const [sort, setSort] = useState('calls')
  // The biggest first; a tool without the value goes last
  const sorted = [...tools].sort((a, b) => (b[sort] ?? -1) - (a[sort] ?? -1))
  const sortable = (key, label, title) => (
    <TH align="right" aria-sort={sort === key ? 'descending' : undefined}>
      <button
        type="button" title={title} onClick={() => setSort(key)}
        className={clsx('inline-flex cursor-pointer items-center gap-1 uppercase tracking-wide hover:text-foreground', sort === key && 'text-foreground')}
      >
        {sort === key && <ArrowDown className="h-3 w-3" aria-hidden="true" />}
        {label}
      </button>
    </TH>
  )
  const count = (row, outcome) => (row[outcome]
    ? <Link to={linkTo(row, outcome)} className="hover:text-link hover:underline">{row[outcome].toLocaleString()}</Link>
    : <span className="text-muted-foreground">0</span>)
  return (
    <Table className="min-w-[900px]">
      <THead>
        <TR hover={false} group={false}>
          <TH>{t('toolCalls.columnTool')}</TH>
          <TH>{t('toolCalls.columnServer')}</TH>
          {sortable('calls', t('toolCalls.stats.calls'))}
          {sortable('error_rate', t('toolCalls.stats.errorRate'), t('toolCalls.stats.errorRateNote'))}
          {sortable('p50_ms', t('toolCalls.stats.median'), t('toolCalls.stats.latencyNote'))}
          {sortable('p95_ms', t('toolCalls.stats.p95'), t('toolCalls.stats.latencyNote'))}
          {sortable('cancelled', t('toolCalls.outcome.cancelled'))}
          {sortable('invalid_arguments', t('toolCalls.outcome.invalid_arguments'))}
          {sortable('denied', t('toolCalls.outcome.denied'))}
        </TR>
      </THead>
      <TBody>
        {sorted.map((row) => (
          <TR key={`${row.service_id || row.audience} ${row.tool_name}`}>
            <TD focal className="max-w-[16rem]">
              <Link to={linkTo(row)} className="block truncate hover:text-link" title={row.tool_name}>{row.tool_name}</Link>
            </TD>
            <TD className="max-w-[12rem]">
              {row.service_id ? (
                <Link to={`/services/${encodeURIComponent(row.service_id)}`} className="block truncate hover:text-link">{row.service_name}</Link>
              ) : (
                <span className="block truncate text-muted-foreground" title={row.audience}>{t('toolCalls.deletedServer')}</span>
              )}
            </TD>
            <TD align="right" className="tabular-nums">{row.calls.toLocaleString()}</TD>
            <TD align="right" className="whitespace-nowrap tabular-nums">
              {row.error_rate == null ? '-' : row.error === 0 ? '0%' : (
                <Link to={linkTo(row, 'error')} className="hover:text-link hover:underline" title={t('toolCalls.stats.errors', { n: row.error })}>
                  {formatRate(row.error_rate)}
                </Link>
              )}
            </TD>
            <TD align="right" className="whitespace-nowrap tabular-nums">{formatMs(row.p50_ms) || '-'}</TD>
            <TD align="right" className="whitespace-nowrap tabular-nums">{formatMs(row.p95_ms) || '-'}</TD>
            <TD align="right" className="tabular-nums">{count(row, 'cancelled')}</TD>
            <TD align="right" className="tabular-nums">{count(row, 'invalid_arguments')}</TD>
            <TD align="right" className="tabular-nums">{count(row, 'denied')}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  )
}

/** Tool calls reported by servers (#41). The filters live in the URL, so a server's page can link to its own calls. */
export default function ToolCallsPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const [params, setParams] = useSearchParams()
  const byTool = params.get('view') === 'tools'
  const serviceId = params.get('service_id') || ''
  const tool = params.get('tool') || ''
  const caller = params.get('caller') || ''
  const outcome = byTool ? '' : params.get('outcome') || ''
  const period = PERIODS.includes(params.get('period')) ? params.get('period') : DEFAULT_PERIOD
  const page = Math.max(1, parseInt(params.get('page'), 10) || 1)
  const filtered = !!(serviceId || tool || caller || outcome || period !== DEFAULT_PERIOD)

  const [services, setServices] = useState([])
  const [data, setData] = useState(NOTHING)
  const [isLoading, setIsLoading] = useState(true)
  const [isExporting, setIsExporting] = useState(false)
  const [error, setError] = useState(null)

  const setFilter = (name, value) => setParams((previous) => {
    const next = new URLSearchParams(previous)
    if (value) next.set(name, value)
    else next.delete(name)
    if (name !== 'page') next.delete('page')
    return next
  }, { replace: name !== 'page' })

  // The same server, caller and period, in the other view
  const viewParams = (changes) => {
    const next = new URLSearchParams(params)
    for (const name of ['view', 'page', 'outcome']) next.delete(name)
    for (const [name, value] of Object.entries(changes)) if (value) next.set(name, value)
    return next
  }
  const callsOf = (row, rowOutcome) => `/tool-calls?${viewParams({
    service_id: row.service_id, tool: row.tool_name, outcome: rowOutcome,
  })}`

  const query = useCallback((paging) => {
    const filters = {
      serviceId: serviceId || undefined,
      tool: tool || undefined,
      caller: caller || undefined,
      hours: period === 'all' ? undefined : period,
    }
    return byTool ? toolCallsApi.stats(filters) : toolCallsApi.list({ ...filters, outcome: outcome || undefined, ...paging })
  }, [byTool, serviceId, tool, caller, outcome, period])

  // `requestId` guards against out-of-order responses when filters change quickly
  const requestId = useRef(0)
  const load = useCallback(async () => {
    const id = ++requestId.current
    setIsLoading(true)
    setError(null)
    try {
      const res = await query({ page, pageSize: PAGE_SIZE })
      if (id === requestId.current) setData({ ...NOTHING, ...res })
    } catch (err) {
      if (id !== requestId.current) return
      setData(NOTHING)
      setError(err.message || t('toolCalls.loadFailed'))
    } finally {
      if (id === requestId.current) setIsLoading(false)
    }
  }, [query, page, t])

  useEffect(() => { load() }, [load])
  useEffect(() => {
    // Without the list the filter only offers "All servers"; the calls themselves still load
    servicesApi.getAll({ includeInactive: true }).then((res) => setServices(Array.isArray(res) ? res : res.services || [])).catch(() => {})
  }, [])

  const handleExport = async () => {
    setIsExporting(true)
    try {
      const { calls } = await query({ page: 1, pageSize: EXPORT_LIMIT })
      exportToolCallsToCSV(calls)
      toast.success(t('toolCalls.exported', { n: calls.length }))
    } catch {
      toast.error(t('toolCalls.exportFailed'))
    } finally {
      setIsExporting(false)
    }
  }

  const { calls, tools, total_count: total } = data
  const totalPages = byTool ? 1 : Math.ceil(total / PAGE_SIZE)

  return (
    <div className="space-y-8">
      <PageHeader
        title={t('toolCalls.title')}
        description={t('toolCalls.subtitle')}
        actions={
          <>
            <IconButton
              variant="secondary"
              icon={RefreshCw}
              title={t('toolCalls.refresh')}
              onClick={load}
              disabled={isLoading}
              className={clsx(isLoading && 'animate-spin')}
            />
            {!byTool && <Button
              variant="secondary"
              icon={isExporting ? RefreshCw : Download}
              onClick={handleExport}
              disabled={isExporting || isLoading || total === 0}
              title={t('toolCalls.exportNote')}
              className={clsx(isExporting && '[&>svg]:animate-spin')}
            >
              {t('toolCalls.export')}
            </Button>}
          </>
        }
      />

      <Tabs
        value={byTool ? 'tools' : 'calls'}
        onChange={(view) => setParams(viewParams({ view: view === 'tools' && view }))}
        className="-mt-4"
        items={[
          { key: 'calls', label: t('toolCalls.views.calls'), icon: Activity },
          { key: 'tools', label: t('toolCalls.views.tools'), icon: Gauge },
        ]}
      />

      <Card padding="sm">
        <div className={clsx('grid grid-cols-1 gap-4 sm:grid-cols-2', byTool ? 'lg:grid-cols-4' : 'lg:grid-cols-5')}>
          <Field label={t('toolCalls.server')}>
            <Select size="sm" value={serviceId} onChange={(e) => setFilter('service_id', e.target.value)}>
              <option value="">{t('toolCalls.allServers')}</option>
              {services.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </Select>
          </Field>
          <Field label={t('toolCalls.tool')}>
            <TextFilter value={tool} onApply={(v) => setFilter('tool', v)} placeholder={t('toolCalls.toolPlaceholder')} />
          </Field>
          <Field label={t('toolCalls.caller')}>
            <TextFilter value={caller} onApply={(v) => setFilter('caller', v)} placeholder={t('toolCalls.callerPlaceholder')} />
          </Field>
          {!byTool && <Field label={t('toolCalls.outcomeLabel')}>
            <Select size="sm" value={outcome} onChange={(e) => setFilter('outcome', e.target.value)}>
              <option value="">{t('toolCalls.allOutcomes')}</option>
              {Object.keys(OUTCOME_TONES).map((o) => <option key={o} value={o}>{t(`toolCalls.outcome.${o}`)}</option>)}
            </Select>
          </Field>}
          <Field label={t('toolCalls.period')}>
            <Select size="sm" value={period} onChange={(e) => setFilter('period', e.target.value)}>
              {PERIODS.map((p) => <option key={p} value={p}>{t(`toolCalls.periods.${p}`)}</option>)}
            </Select>
          </Field>
        </div>
        {filtered && (
          <div className="mt-3 flex justify-end">
            <Button variant="ghost" size="sm" onClick={() => setParams(byTool ? { view: 'tools' } : {})}>{t('toolCalls.clear')}</Button>
          </div>
        )}
      </Card>

      {error && <Alert tone="danger">{error}</Alert>}

      {isLoading ? (
        <LoadingBlock />
      ) : calls.length + tools.length === 0 ? (
        !error && (
          <Card padding="none">
            <EmptyState
              icon={Activity}
              title={t('toolCalls.empty')}
              description={filtered ? t('toolCalls.emptyFiltered') : t('toolCalls.emptyHint')}
            />
          </Card>
        )
      ) : byTool ? (
        <div className="space-y-3">
          <ToolStatsTable tools={tools} linkTo={callsOf} />
          <p className="text-xs text-muted-foreground">
            {t('toolCalls.stats.note')}
            {total > tools.length && ` ${t('toolCalls.stats.truncated', { shown: tools.length, total })}`}
          </p>
        </div>
      ) : (
        <Table className="min-w-[900px]">
          <THead>
            <TR hover={false} group={false}>
              <TH>{t('toolCalls.columnTime')}</TH>
              <TH>{t('toolCalls.columnTool')}</TH>
              <TH>{t('toolCalls.columnServer')}</TH>
              <TH>{t('toolCalls.columnCaller')}</TH>
              <TH>{t('toolCalls.columnOutcome')}</TH>
              <TH align="right">{t('toolCalls.columnDuration')}</TH>
            </TR>
          </THead>
          <TBody>
            {calls.map((call) => (
              <TR key={call.id}>
                <TD className="whitespace-nowrap font-mono text-xs tabular-nums" muted>
                  {formatDateTime(call.started_at, { withSeconds: true })}
                </TD>
                <TD focal className="max-w-[16rem]">
                  <span className="block truncate" title={call.tool_name}>{call.tool_name}</span>
                </TD>
                <TD className="max-w-[14rem]">
                  {call.service_id ? (
                    <Link to={`/services/${encodeURIComponent(call.service_id)}`} className="block truncate hover:text-link" title={call.audience}>
                      {call.service_name}
                    </Link>
                  ) : (
                    <span className="block truncate text-muted-foreground" title={call.audience}>{t('toolCalls.deletedServer')}</span>
                  )}
                </TD>
                <TD className="max-w-[16rem]"><Caller call={call} /></TD>
                <TD>
                  <StatusPill tone={OUTCOME_TONES[call.outcome] || 'neutral'}>{t(`toolCalls.outcome.${call.outcome}`)}</StatusPill>
                  {call.reason && (
                    <span className="mt-0.5 block text-xs text-muted-foreground">
                      {REASONS.includes(call.reason) ? t(`toolCalls.reason.${call.reason}`) : call.reason}
                    </span>
                  )}
                </TD>
                <TD align="right" muted className="whitespace-nowrap tabular-nums">{formatMs(call.duration_ms) || '-'}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted-foreground tabular-nums">
            {t('audit.list.pageSummary', {
              from: ((page - 1) * PAGE_SIZE) + 1, to: Math.min(page * PAGE_SIZE, total), total,
            })}
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary" size="sm" icon={ChevronLeft} disabled={page === 1}
              onClick={() => setFilter('page', String(page - 1))} aria-label={t('common.pagination.previous')}
            />
            <span className="px-1 text-xs text-muted-foreground tabular-nums">
              {t('audit.list.pageOf', { page, total: totalPages })}
            </span>
            <Button
              variant="secondary" size="sm" icon={ChevronRight} disabled={page >= totalPages}
              onClick={() => setFilter('page', String(page + 1))} aria-label={t('common.pagination.next')}
            />
          </div>
        </div>
      )}
    </div>
  )
}
