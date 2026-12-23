import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Activity, ChevronLeft, ChevronRight, Download, RefreshCw } from 'lucide-react'
import clsx from 'clsx'
import { servicesApi, toolCallsApi } from '../services/api'
import { useToast } from '../contexts/ToastContext'
import { exportToolCallsToCSV } from '../utils/export'
import { formatDateTime, formatMs } from '../utils/format'
import {
  PageHeader, Button, IconButton, StatusPill, Card, EmptyState, Alert, LoadingBlock,
  Field, Input, Select, Table, THead, TBody, TR, TH, TD,
} from '../components/ui'

const PAGE_SIZE = 50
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
const REASONS = ['not_approved', 'denied_by_rule', 'outside_only_rule', 'unscoped_tool_requires_scope', 'missing_scope']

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

/** Tool calls reported by servers (#41). The filters live in the URL, so a server's page can link to its own calls. */
export default function ToolCallsPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const [params, setParams] = useSearchParams()
  const serviceId = params.get('service_id') || ''
  const tool = params.get('tool') || ''
  const caller = params.get('caller') || ''
  const outcome = params.get('outcome') || ''
  const period = PERIODS.includes(params.get('period')) ? params.get('period') : DEFAULT_PERIOD
  const page = Math.max(1, parseInt(params.get('page'), 10) || 1)
  const filtered = !!(serviceId || tool || caller || outcome || period !== DEFAULT_PERIOD)

  const [services, setServices] = useState([])
  const [data, setData] = useState({ calls: [], total_count: 0 })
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

  const query = useCallback((paging) => toolCallsApi.list({
    serviceId: serviceId || undefined,
    tool: tool || undefined,
    caller: caller || undefined,
    outcome: outcome || undefined,
    hours: period === 'all' ? undefined : period,
    ...paging,
  }), [serviceId, tool, caller, outcome, period])

  // `requestId` guards against out-of-order responses when filters change quickly
  const requestId = useRef(0)
  const load = useCallback(async () => {
    const id = ++requestId.current
    setIsLoading(true)
    setError(null)
    try {
      const res = await query({ page, pageSize: PAGE_SIZE })
      if (id === requestId.current) setData(res)
    } catch (err) {
      if (id !== requestId.current) return
      setData({ calls: [], total_count: 0 })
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

  const { calls, total_count: total } = data
  const totalPages = Math.ceil(total / PAGE_SIZE)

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
            <Button
              variant="secondary"
              icon={isExporting ? RefreshCw : Download}
              onClick={handleExport}
              disabled={isExporting || isLoading || total === 0}
              title={t('toolCalls.exportNote')}
              className={clsx(isExporting && '[&>svg]:animate-spin')}
            >
              {t('toolCalls.export')}
            </Button>
          </>
        }
      />

      <Card padding="sm">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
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
          <Field label={t('toolCalls.outcomeLabel')}>
            <Select size="sm" value={outcome} onChange={(e) => setFilter('outcome', e.target.value)}>
              <option value="">{t('toolCalls.allOutcomes')}</option>
              {Object.keys(OUTCOME_TONES).map((o) => <option key={o} value={o}>{t(`toolCalls.outcome.${o}`)}</option>)}
            </Select>
          </Field>
          <Field label={t('toolCalls.period')}>
            <Select size="sm" value={period} onChange={(e) => setFilter('period', e.target.value)}>
              {PERIODS.map((p) => <option key={p} value={p}>{t(`toolCalls.periods.${p}`)}</option>)}
            </Select>
          </Field>
        </div>
        {filtered && (
          <div className="mt-3 flex justify-end">
            <Button variant="ghost" size="sm" onClick={() => setParams({})}>{t('toolCalls.clear')}</Button>
          </div>
        )}
      </Card>

      {error && <Alert tone="danger">{error}</Alert>}

      {isLoading ? (
        <LoadingBlock />
      ) : calls.length === 0 ? (
        !error && (
          <Card padding="none">
            <EmptyState
              icon={Activity}
              title={t('toolCalls.empty')}
              description={filtered ? t('toolCalls.emptyFiltered') : t('toolCalls.emptyHint')}
            />
          </Card>
        )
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
