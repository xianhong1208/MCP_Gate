/**
 * MCP Gate API client.
 *
 * Login state is an httpOnly cookie (mcp_session) plus the session binding (utils/sessionBinding.js): the cookie
 * is never visible to the frontend, the binding is kept in localStorage and sent as X-Session-Binding on every
 * request. A response that carries `session_binding` (login, setup, password change) replaces it.
 *
 * Error envelope (backend is i18n-aware):
 *   1. HTTPException: detail is a dict {error: "code", params: {...}, fallback: "english"}
 *   2. session routes / OAuth endpoints: top-level {error: "code", message?, params?, error_description?}
 *   3. plain string detail / message
 * The handler auto-detects the shape, prefers the i18n lookup by code (errors.<code>), else uses the fallback.
 */
import i18n from '../i18n'
import { BINDING_HEADER, clearBinding, getBinding, setBinding } from '../utils/sessionBinding'

const API_BASE = ''  // same origin

class ApiError extends Error {
  constructor(message, status, data, code) {
    super(message)
    this.status = status
    this.data = data
    this.code = code  // backend error code (if any), for callers to branch on
  }
}

/**
 * Extract the message the user should see from the response body.
 * Priority: i18n (errors.<code>) -> fallback string -> default message
 */
function extractErrorMessage(data) {
  let code = null
  let params = {}
  let fallback = null

  if (data && typeof data.detail === 'object' && data.detail !== null) {
    code = data.detail.error || null
    params = data.detail.params || {}
    fallback = data.detail.fallback || data.detail.message || null
  } else if (data && typeof data.error === 'string') {
    code = data.error
    params = data.params || {}
    fallback = data.message || data.error_description || data.detail || null
  } else {
    fallback = data?.detail || data?.message || null
  }

  if (code && i18n.exists && i18n.exists(`errors.${code}`)) {
    return { code, message: i18n.t(`errors.${code}`, params) }
  }
  return { code, message: fallback || code || i18n.t('errors.generic.requestFailed') }
}

async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`
  const binding = getBinding()
  const config = {
    credentials: 'include',
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(binding ? { [BINDING_HEADER]: binding } : {}),
      ...options.headers,
    },
  }

  try {
    const response = await fetch(url, config)
    const data = await response.json().catch(() => ({}))
    if (response.ok && typeof data?.session_binding === 'string') setBinding(data.session_binding)

    if (!response.ok) {
      if (response.status === 401) {
        window.dispatchEvent(new CustomEvent('auth-expired', { detail: { reason: 'session_expired' } }))
      }
      const { code, message } = extractErrorMessage(data)
      throw new ApiError(message, response.status, data, code)
    }
    return data
  } catch (error) {
    if (error instanceof ApiError) throw error
    throw new ApiError(i18n.t('errors.generic.networkError'), 0, null, null)
  }
}

const qs = (params) => {
  const p = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') p.append(k, v)
  })
  const s = p.toString()
  return s ? `?${s}` : ''
}

// ==================== Tool access (#37): bundles, rules, groups ====================

const svc = (id) => `/api/services/${encodeURIComponent(id)}`

export const accessApi = {
  /** Everything that decides who may call a server's tools: tools with their scopes, rules, assignable scopes */
  async get(serviceId) {
    return request(`${svc(serviceId)}/access`)
  },
  /** `allow` (a tool in no bundle is callable) or `require` (hidden until it is in one) */
  async setUnscopedTools(serviceId, value) {
    return request(`${svc(serviceId)}/access`, { method: 'PUT', body: JSON.stringify({ unscoped_tools: value }) })
  },
  /** Replace a tool's scopes; `challenge` null = the narrowest of them */
  async setToolScopes(serviceId, toolId, { scopes, challenge }) {
    return request(`${svc(serviceId)}/tools/${encodeURIComponent(toolId)}/scopes`, {
      method: 'PUT',
      body: JSON.stringify({ scopes, challenge: challenge || null }),
    })
  },
  async createRule(serviceId, body) {
    return request(`${svc(serviceId)}/access-rules`, { method: 'POST', body: JSON.stringify(body) })
  },
  async updateRule(serviceId, ruleId, body) {
    return request(`${svc(serviceId)}/access-rules/${encodeURIComponent(ruleId)}`, { method: 'PUT', body: JSON.stringify(body) })
  },
  async deleteRule(serviceId, ruleId) {
    return request(`${svc(serviceId)}/access-rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' })
  },
  /** MCP Gate's verdict per tool for a token (`{ jti }`) or a what-if subject (`client_id`, `user_id`, `group_id`, `scope`) */
  async check(serviceId, params) {
    return request(`${svc(serviceId)}/access/check${qs(params)}`)
  },
}

/** Calls per minute and per day for a server's tools (#43) */
export const quotasApi = {
  async list(serviceId) {
    return request(`${svc(serviceId)}/quotas`)
  },
  async create(serviceId, body) {
    return request(`${svc(serviceId)}/quotas`, { method: 'POST', body: JSON.stringify(body) })
  },
  async update(serviceId, quotaId, body) {
    return request(`${svc(serviceId)}/quotas/${encodeURIComponent(quotaId)}`, { method: 'PUT', body: JSON.stringify(body) })
  },
  async delete(serviceId, quotaId) {
    return request(`${svc(serviceId)}/quotas/${encodeURIComponent(quotaId)}`, { method: 'DELETE' })
  },
}

export const groupsApi = {
  async list() {
    return request('/api/groups')
  },
  async get(groupId) {
    return request(`/api/groups/${encodeURIComponent(groupId)}`)
  },
  async create({ name, description }) {
    return request('/api/groups', { method: 'POST', body: JSON.stringify({ name, description: description || null }) })
  },
  async update(groupId, { name, description }) {
    return request(`/api/groups/${encodeURIComponent(groupId)}`, {
      method: 'PUT',
      body: JSON.stringify({ name, description: description || null }),
    })
  },
  async delete(groupId) {
    return request(`/api/groups/${encodeURIComponent(groupId)}`, { method: 'DELETE' })
  },
  async addMember(groupId, userId) {
    return request(`/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`, { method: 'PUT' })
  },
  async removeMember(groupId, userId) {
    return request(`/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`, { method: 'DELETE' })
  },
}

export const usersApi = {
  /** Console accounts (group members, rule subjects); a token's `sub` is the account id */
  async list() {
    return request('/api/users')
  },
}

// ==================== Session (admin console login) ====================

export const sessionApi = {
  /** Login page info: whether first-run setup is needed, available login methods, idle timeout */
  async status() {
    return request('/api/session/status')
  },

  /** First run: create the owner account and log in directly */
  async setup(email, password, username, setupToken) {
    return request('/api/session/setup', {
      method: 'POST',
      body: JSON.stringify({ email, password, username: username || null, setup_token: setupToken }),
    })
  },

  async login(email, password) {
    return request('/api/session/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    })
  },

  async logout() {
    try {
      return await request('/api/session/logout', { method: 'POST' })
    } finally {
      clearBinding()
    }
  },

  /** Current user (cookie is sent automatically) */
  async me() {
    return request('/api/session/me')
  },

  async updateProfile(username) {
    return request('/api/session/me/profile', {
      method: 'PUT',
      body: JSON.stringify({ username }),
    })
  },

  /** currentPassword may be null (third-party login, accounts without a password) */
  async changePassword(currentPassword, newPassword) {
    return request('/api/session/me/password', {
      method: 'PUT',
      body: JSON.stringify({ current_password: currentPassword || null, new_password: newPassword }),
    })
  },

  /** Third-party login entry point (full-page redirect, not XHR) */
  oauthStartUrl(provider, next) {
    const base = `/api/session/oauth/${encodeURIComponent(provider)}/start`
    return next ? `${base}?next=${encodeURIComponent(next)}` : base
  },
}

// ==================== Services ====================

function serviceBody({
  name, description, host, port, protocol, mcpPath, tags, requiresAuth, authToken, oauthAudience, oauthScopes, isActive,
}) {
  const body = {}
  if (name !== undefined) body.name = name
  if (description !== undefined) body.description = description
  if (host !== undefined) body.host = host
  if (port !== undefined) body.port = port
  if (protocol !== undefined) body.protocol = protocol
  if (mcpPath !== undefined) body.mcp_path = mcpPath
  if (tags !== undefined) body.tags = tags
  if (requiresAuth !== undefined) body.requires_auth = requiresAuth
  if (authToken !== undefined) body.auth_token = authToken   // '' = clear (update)
  if (oauthAudience !== undefined) body.oauth_audience = oauthAudience   // '' = clear, use the MCP URL
  if (oauthScopes !== undefined) body.oauth_scopes = oauthScopes         // [] = unrestricted
  if (isActive !== undefined) body.is_active = isActive
  return body
}

export const servicesApi = {
  async getAll({ healthStatus, source, tag, requiresAuth, includeInactive } = {}) {
    return request(`/api/services${qs({
      health_status: healthStatus, source, tag, requires_auth: requiresAuth,
      include_inactive: includeInactive ? 'true' : undefined,
    })}`)
  },

  async getById(id, includeTools = false) {
    return request(`/api/services/${encodeURIComponent(id)}?include_tools=${includeTools}`)
  },

  async create(fields) {
    return request('/api/services', { method: 'POST', body: JSON.stringify(serviceBody(fields)) })
  },

  async update(id, fields) {
    return request(`/api/services/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(serviceBody(fields)),
    })
  },

  async delete(id) {
    return request(`/api/services/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getTools(id) {
    return request(`/api/services/${encodeURIComponent(id)}/tools`)
  },

  /** Connect to the service and fetch tools; for MCP Gate protected services the backend self-signs a token */
  /** identity: 'scanner' (anonymous scanner token, default) | 'token' (one of this server's issued tokens, by jti)
   *  -- for servers that show different tools per caller */
  async refreshTools(id, { identity = 'scanner', jti = null } = {}) {
    return request(`/api/services/${encodeURIComponent(id)}/refresh-tools`, {
      method: 'POST',
      body: JSON.stringify({ identity, jti }),
    })
  },

  /** Tool pinning (#32): approve / reject the version of a tool with this hash (the one the admin was shown) */
  async approveTool(id, toolId, hash) {
    return request(`/api/services/${encodeURIComponent(id)}/tools/${encodeURIComponent(toolId)}/approve`, {
      method: 'POST', body: JSON.stringify({ hash }),
    })
  },

  async rejectTool(id, toolId, hash) {
    return request(`/api/services/${encodeURIComponent(id)}/tools/${encodeURIComponent(toolId)}/reject`, {
      method: 'POST', body: JSON.stringify({ hash }),
    })
  },

  /** Approve all, for a service's first tool list only: the pending hashes shown */
  async approveAllTools(id, hashes) {
    return request(`/api/services/${encodeURIComponent(id)}/tools/approve-all`, {
      method: 'POST', body: JSON.stringify({ hashes }),
    })
  },

  async checkHealth(id) {
    return request(`/api/services/${encodeURIComponent(id)}/health-check`, { method: 'POST' })
  },

  /** Check all services at once (same path as the scheduler) */
  async checkAllHealth() {
    return request('/api/services/health-check-all', { method: 'POST' })
  },
}

// ==================== Discovery ====================

export const discoveryApi = {
  async scan({ hosts, ports, portRangeStart, portRangeEnd, autoRegister, authToken, serviceName }) {
    return request('/api/discovery/scan', {
      method: 'POST',
      body: JSON.stringify({
        hosts, ports,
        port_range_start: portRangeStart,
        port_range_end: portRangeEnd,
        auto_register: autoRegister,
        auth_token: authToken,
        service_name: serviceName,
      }),
    })
  },
}

// ==================== Stats ====================

export const statsApi = {
  /** Daily token event stats; returns {stats: [{date,total,success,failed}], total, days} */
  async daily(days = 7, serviceId = null, event = null) {
    return request(`/api/stats/daily${qs({ days, service_id: serviceId, event })}`)
  },

  async services(days = 7) {
    return request(`/api/stats/services?days=${days}`)
  },

  async summary() {
    return request('/api/stats/summary')
  },
}

// ==================== Audit ====================

export const auditApi = {
  async getLogs({ action, resourceType, actorName, status, page = 1, pageSize = 50 } = {}) {
    return request(`/api/audit/logs${qs({
      action, resource_type: resourceType, actor_name: actorName, status, page, page_size: pageSize,
    })}`)
  },
}

/** Tool calls reported by servers (#41) */
export const toolCallsApi = {
  async list({ serviceId, tool, outcome, caller, hours, page = 1, pageSize = 50 } = {}) {
    return request(`/api/tool-calls${qs({
      service_id: serviceId, tool, outcome, caller, hours, page, page_size: pageSize,
    })}`)
  },
  /** Error rate and latency per tool */
  async stats({ serviceId, tool, caller, hours } = {}) {
    return request(`/api/tool-calls/stats${qs({ service_id: serviceId, tool, caller, hours })}`)
  },
}

/** Alerts, the channels they are sent to and the built-in rules (#45) */
export const alertsApi = {
  async list({ state, page = 1, pageSize = 50 } = {}) {
    return request(`/api/alerts${qs({ state, page, page_size: pageSize })}`)
  },
  async listRules() {
    return request('/api/alerts/rules')
  },
  async setRule(rule, body) {
    return request(`/api/alerts/rules/${encodeURIComponent(rule)}`, { method: 'PUT', body: JSON.stringify(body) })
  },
  async listChannels() {
    return request('/api/alerts/channels')
  },
  async addChannel(body) {
    return request('/api/alerts/channels', { method: 'POST', body: JSON.stringify(body) })
  },
  async updateChannel(id, body) {
    return request(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(body) })
  },
  async deleteChannel(id) {
    return request(`/api/alerts/channels/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },
  async testChannel(id) {
    return request(`/api/alerts/channels/${encodeURIComponent(id)}/test`, { method: 'POST' })
  },
}

// ==================== System ====================

export const systemApi = {
  async getVersion() {
    return request('/api/system/version')
  },

  async getDashboardOverview() {
    return request('/api/system/dashboard')
  },
}

// ==================== OAuth 2.1 management ====================

/** Client configuration export (#36): Claude Code / Cursor / VS Code / Codex snippets. `serviceId` null = all servers */
export const clientConfigApi = {
  async get(serviceId, client, variant = 'oauth') {
    const path = serviceId ? `/api/services/${encodeURIComponent(serviceId)}/client-config` : '/api/client-config'
    return request(`${path}${qs({ client, variant })}`)
  },
}

function scopeBody({ description, isDefault, title }) {
  const body = { description: description || null, is_default: !!isDefault }
  if (title !== undefined) body.title = title || null
  return body
}

export const oauthApi = {
  clients: {
    /** status: all | approved | pending | revoked */
    async list(status = 'all') {
      return request(`/api/oauth/clients${qs({ status })}`)
    },
    /** Manually register a trusted client from the admin console (approved directly); secret is returned once */
    async create({ clientName, redirectUris, grantTypes, tokenEndpointAuthMethod, scope, clientUri, requirePkce, defaultResource, jwksUri, jwks, resourceServiceId }) {
      return request('/api/oauth/clients', {
        method: 'POST',
        body: JSON.stringify({
          client_name: clientName,
          redirect_uris: redirectUris || [],
          grant_types: grantTypes || ['authorization_code', 'refresh_token'],
          token_endpoint_auth_method: tokenEndpointAuthMethod || 'none',
          scope: scope || null,
          client_uri: clientUri || null,
          require_pkce: requirePkce !== false,
          jwks_uri: jwksUri || null,
          jwks: jwks || null,
          default_resource: defaultResource || null,
          resource_service_id: resourceServiceId || null,
        }),
      })
    },
    /** Bind a console-registered confidential client to the MCP server it speaks for (null = unbind) */
    async bindResourceServer(clientId, serviceId) {
      return request(`/api/oauth/clients/${encodeURIComponent(clientId)}/resource-server`, {
        method: 'PUT',
        body: JSON.stringify({ service_id: serviceId || null }),
      })
    },
    async get(clientId) {
      return request(`/api/oauth/clients/${encodeURIComponent(clientId)}`)
    },
    async approve(clientId) {
      return request(`/api/oauth/clients/${encodeURIComponent(clientId)}/approve`, { method: 'POST' })
    },
    async revoke(clientId) {
      return request(`/api/oauth/clients/${encodeURIComponent(clientId)}/revoke`, { method: 'POST' })
    },
    async delete(clientId) {
      return request(`/api/oauth/clients/${encodeURIComponent(clientId)}`, { method: 'DELETE' })
    },
  },

  scopes: {
    async list() {
      return request('/api/oauth/scopes')
    },
    /** `title` (a bundle's display name, #37) is sent only when given; null / '' clears it */
    async upsert(name, { description, isDefault, title }) {
      return request(`/api/oauth/scopes/${encodeURIComponent(name)}`, {
        method: 'PUT',
        body: JSON.stringify(scopeBody({ description, isDefault, title })),
      })
    },
    async delete(name) {
      return request(`/api/oauth/scopes/${encodeURIComponent(name)}`, { method: 'DELETE' })
    },
  },
  /** Scopes one server declares for itself; `effective` is everything a token for that server may carry */
  serviceScopes: {
    async list(serviceId) {
      return request(`/api/oauth/services/${encodeURIComponent(serviceId)}/scopes`)
    },
    async upsert(serviceId, name, { description, isDefault, title }) {
      return request(`/api/oauth/services/${encodeURIComponent(serviceId)}/scopes/${encodeURIComponent(name)}`, {
        method: 'PUT',
        body: JSON.stringify(scopeBody({ description, isDefault, title })),
      })
    },
    async delete(serviceId, name) {
      return request(`/api/oauth/services/${encodeURIComponent(serviceId)}/scopes/${encodeURIComponent(name)}`, { method: 'DELETE' })
    },
  },

  tokens: {
    /** kind: pat | access | refresh; lists only active ones by default */
    async list({ kind, serviceId, clientId, includeInactive, limit } = {}) {
      return request(`/api/oauth/tokens${qs({
        kind, service_id: serviceId, client_id: clientId,
        include_inactive: includeInactive ? 'true' : undefined, limit,
      })}`)
    },
    /** Issue a Personal Access Token; the plaintext access_token is returned once */
    async createPersonal({ serviceId, scopes, expiresDays, label }) {
      return request('/api/oauth/tokens/personal', {
        method: 'POST',
        body: JSON.stringify({
          service_id: serviceId,
          scopes: scopes && scopes.length ? scopes : null,
          expires_days: expiresDays || 30,
          label: label || null,
        }),
      })
    },
    async get(jti) {
      return request(`/api/oauth/tokens/${encodeURIComponent(jti)}`)
    },
    async revoke(jti) {
      return request(`/api/oauth/tokens/${encodeURIComponent(jti)}/revoke`, { method: 'POST' })
    },
  },

  /** Does a revocation reach a server before the token expires (its resource servers' feed polls) */
  revocationFeed: {
    async forService(serviceId) {
      return request(`/api/oauth/services/${encodeURIComponent(serviceId)}/revocation-feed`)
    },
    async forAudience(audience) {
      return request(`/api/oauth/revocation-feed${qs({ audience })}`)
    },
  },

  /** Does the server enforce tool approvals (its pinning middleware's polls of the tool policy feed, #33) */
  policyFeed: {
    async forService(serviceId) {
      return request(`/api/oauth/services/${encodeURIComponent(serviceId)}/policy-feed`)
    },
  },

  consents: {
    async list() {
      return request('/api/oauth/consents')
    },
    async delete(consentId) {
      return request(`/api/oauth/consents/${encodeURIComponent(consentId)}`, { method: 'DELETE' })
    },
  },

  keys: {
    async list() {
      return request('/api/oauth/keys')
    },
    async rotate() {
      return request('/api/oauth/keys/rotate', { method: 'POST' })
    },
    async revoke(kid) {
      return request(`/api/oauth/keys/${encodeURIComponent(kid)}/revoke`, { method: 'POST' })
    },
  },

  /** Recent token events (issued / introspect / revoked) */
  async activity(limit = 50) {
    return request(`/api/oauth/activity?limit=${limit}`)
  },

  async overview() {
    return request('/api/oauth/overview')
  },

  /** Integration examples (FastMCP server / Claude Code / mcp.json) */
  async snippets(serviceId) {
    return request(`/api/oauth/snippets/${encodeURIComponent(serviceId)}`)
  },

  /** Consent page: the authorization request redirected from /oauth/authorize */
  authorizeRequest: {
    async get(rid) {
      return request(`/oauth/authorize/requests/${encodeURIComponent(rid)}`)
    },
    async decide(rid, { approve, scopes, remember }) {
      return request(`/oauth/authorize/requests/${encodeURIComponent(rid)}/decision`, {
        method: 'POST',
        body: JSON.stringify({ approve: !!approve, scopes: scopes ?? null, remember: !!remember }),
      })
    },
  },
}

// ==================== Marketplace / Managed MCP ====================

export const marketplaceApi = {
  async list() {
    return request('/api/marketplace')
  },

  async get(catalogId) {
    return request(`/api/marketplace/${encodeURIComponent(catalogId)}`)
  },

  /** "Install": backend loads the docker image from catalog/images/<tar> (first of the two offline steps) */
  async installImage(catalogId) {
    return request(`/api/marketplace/${encodeURIComponent(catalogId)}/install`, { method: 'POST' })
  },
}

export const registryApi = {
  /** Search the official MCP registry by name -> { servers, not_runnable, next_cursor } */
  async search(text, cursor = null) {
    const params = new URLSearchParams({ search: text, ...(cursor ? { cursor } : {}) })
    return request(`/api/registry/servers?${params}`)
  },
}

// BYO (bring-your-own command) MCP: paste standard {command, args, env} -> run in a container -> expose 127.0.0.1:port
export const byoApi = {
  async list() {
    return request('/api/byo-mcp')
  },

  /** body: { name, command, args, container_port?, env_schema?, description? } */
  async create(body) {
    return request('/api/byo-mcp', { method: 'POST', body: JSON.stringify(body) })
  },

  async remove(definitionId) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}`, { method: 'DELETE' })
  },

  /** Fix the version of a definition that has none; a running server uses it from its next start */
  async pin(definitionId) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}/pin`, { method: 'POST' })
  },

  /** Look for a newer version now; the answer is the definition, with `available` when there is one */
  async check(definitionId) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}/check`, { method: 'POST' })
  },

  /** version: the one the person saw (409 when another one is on offer by now) */
  async upgrade(definitionId, version) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}/upgrade`, {
      method: 'POST',
      body: JSON.stringify({ version }),
    })
  },

  async rollback(definitionId) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}/rollback`, { method: 'POST' })
  },

  /** body: { name?, env_vars?, port?, auto_start? } */
  async deploy(definitionId, body = {}) {
    return request(`/api/byo-mcp/${encodeURIComponent(definitionId)}/deploy`, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },
}

export const managedApi = {
  /** { runtime: 'docker' | 'process', available, detail } */
  async runtime() {
    return request('/api/managed/runtime')
  },

  /** limits: { memory_mb, cpus, pids }; a running server restarts */
  async setLimits(processId, limits) {
    return request(`/api/managed/${encodeURIComponent(processId)}/limits`, { method: 'PUT', body: JSON.stringify(limits) })
  },

  /** Current stage of in-flight long operations (deploy / start-stop / image load); in-memory, safe to poll often */
  async progress() {
    return request('/api/managed/progress')
  },

  async list() {
    return request('/api/managed')
  },

  async get(processId) {
    return request(`/api/managed/${encodeURIComponent(processId)}`)
  },

  async install({ catalogId, name, envVars, port, autoStart = true }) {
    return request('/api/managed', {
      method: 'POST',
      body: JSON.stringify({
        catalog_id: catalogId, name, env_vars: envVars, port: port || null, auto_start: autoStart,
      }),
    })
  },

  async start(processId) {
    return request(`/api/managed/${encodeURIComponent(processId)}/start`, { method: 'POST' })
  },

  /** Fetch container output (including exited containers) */
  async logs(processId, tail = 200) {
    return request(`/api/managed/${encodeURIComponent(processId)}/logs?tail=${tail}`)
  },

  async stop(processId) {
    return request(`/api/managed/${encodeURIComponent(processId)}/stop`, { method: 'POST' })
  },

  async uninstall(processId) {
    return request(`/api/managed/${encodeURIComponent(processId)}`, { method: 'DELETE' })
  },
}

export { ApiError }
