"""API request / response models."""

from typing import Annotated, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


# ==================== Service ====================

class ServiceCreateRequest(BaseModel):
    name: str
    description: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    protocol: str = "http"
    mcp_path: str = "/mcp"
    tags: Optional[List[str]] = None
    requires_auth: bool = True
    # The external service's own static Bearer token (optional; not needed for services protected by MCP Gate OAuth)
    auth_token: Optional[str] = None
    # OAuth audience (RFC 8707 resource); falls back to the MCP URL when empty
    oauth_audience: Optional[str] = None
    oauth_scopes: Optional[List[str]] = None


class ServiceUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None
    host: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    mcp_path: Optional[str] = None
    tags: Optional[List[str]] = None
    requires_auth: Optional[bool] = None
    auth_token: Optional[str] = None  # empty string = clear
    oauth_audience: Optional[str] = None
    oauth_scopes: Optional[List[str]] = None


class ServiceHealthInfo(BaseModel):
    status: str
    last_checked: Optional[str] = None
    response_time_ms: Optional[float] = None
    error_message: Optional[str] = None
    fail_count: int = 0
    # How MCP Gate last talked to the server since it started (kept in memory, not stored): the protocol revision
    # and era -- "modern" = server/discover, stateless (MCP 2026-07-28+); "legacy" = the initialize handshake
    protocol_version: Optional[str] = None
    protocol_era: Optional[str] = None
    protocol_seen_at: Optional[str] = None


ToolHash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class ToolFindingInfo(BaseModel):
    """Something the poisoning scan flagged in a tool definition (#34). `path` points into the canonical definition
    (e.g. `inputSchema.properties.url.default`); `start`/`end` are code-point offsets in that string; `excerpt` has
    invisible characters written as <U+XXXX>."""
    rule: str
    severity: Literal["info", "warning", "high"]
    path: str
    start: int
    end: int
    match: str
    excerpt: str
    detail: Optional[str] = None


class MCPToolVersionInfo(BaseModel):
    """One pinned definition of a tool (#32). `definition` is the canonical object the hash covers (MCP names)."""
    id: str
    hash: str
    state: Literal["approved", "pending", "rejected"]
    definition: dict
    first_seen_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    decided_at: Optional[str] = None
    decided_by: Optional[str] = None
    baseline: bool = False                  # approved as the baseline when upgrading to pinning
    source: Literal["scan", "reported"] = "scan"  # first seen by a refresh / scan, or reported by the server (#33)
    findings: List[ToolFindingInfo] = []    # the poisoning scan of this definition (#34), computed when read


class MCPToolInfo(BaseModel):
    id: str
    name: str
    title: Optional[str] = None
    description: Optional[str] = None
    input_schema: Optional[dict] = None
    output_schema: Optional[dict] = None
    annotations: Optional[dict] = None
    created_at: Optional[str] = None
    # Pinning (#32): the current definition's hash and approval state; removed = no longer listed by the server
    hash: Optional[str] = None
    state: Literal["approved", "pending", "rejected"] = "pending"
    removed_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    # The most recently approved version, when the current one is not it (what a pending change is compared with)
    approved_version: Optional[MCPToolVersionInfo] = None
    versions: List[MCPToolVersionInfo] = []
    # The poisoning scan of the current definition (#34); flagged = any warning or high finding
    findings: List[ToolFindingInfo] = []
    flagged: bool = False


class ToolDecisionRequest(BaseModel):
    """Approve or reject the version of a tool with this hash: the one the admin was shown."""
    hash: ToolHash


class ApproveAllToolsRequest(BaseModel):
    """Approve all, for a service's first tool list: the hashes of the pending versions the admin was shown."""
    hashes: List[ToolHash] = Field(min_length=1, max_length=1000)


class ToolDecisionResponse(BaseModel):
    tool: MCPToolInfo
    previous_state: str


class ApproveAllToolsResponse(BaseModel):
    approved: int
    tools: List[MCPToolInfo] = []


class ServiceInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: Optional[str] = None
    is_active: bool = True
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    protocol: str = "http"
    mcp_path: str = "/mcp"
    mcp_url: Optional[str] = None
    tags: List[str] = []
    source: str = "manual"
    requires_auth: bool = True
    has_static_token: bool = False
    oauth_audience: Optional[str] = None
    effective_audience: Optional[str] = None
    oauth_scopes: List[str] = []
    unscoped_tools: str = "allow"           # tools in no scope: allow | require (#37)
    health: Optional[ServiceHealthInfo] = None
    tools: Optional[List[MCPToolInfo]] = None
    tools_count: int = 0                    # tools the server still lists
    tools_pending: int = 0                  # of those, how many wait for an admin's approval (#32)
    tools_flagged: int = 0                  # of the pending ones, how many the poisoning scan flagged (#34)


class ServiceListResponse(BaseModel):
    services: List[ServiceInfo]
    total_count: int


class HealthResponse(BaseModel):
    status: str
    service: str


# ==================== Audit ====================

class AuditLogInfo(BaseModel):
    id: str
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    actor_type: str
    actor_id: Optional[str] = None
    actor_name: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    request_path: Optional[str] = None
    request_method: Optional[str] = None
    status: str
    status_code: Optional[str] = None
    error_message: Optional[str] = None
    details: Optional[dict] = None
    created_at: str


class AuditLogListResponse(BaseModel):
    logs: List[AuditLogInfo]
    total_count: int
    page: int
    page_size: int


class AuditLogStatsResponse(BaseModel):
    period_days: int
    total: int
    success: int
    failure: int
    success_rate: float
    by_action: dict


# ==================== Discovery ====================

class ScanRequest(BaseModel):
    # Port values, ranges and the hosts x ports budget are checked by the scan route (so the console
    # gets a readable error); these caps only stop absurd payloads before they are even parsed.
    hosts: List[Annotated[str, Field(max_length=253)]] = Field(["localhost"], max_length=1024)
    ports: List[int] = Field([3000, 8000, 8080], max_length=65535)
    port_range_start: Optional[int] = None
    port_range_end: Optional[int] = None
    auto_register: bool = True
    auth_token: Optional[str] = None
    service_name: Optional[str] = None


class DiscoveredServiceInfo(BaseModel):
    host: str
    port: int
    protocol: str
    mcp_path: str
    server_name: Optional[str] = None
    server_version: Optional[str] = None
    server_description: Optional[str] = None
    protocol_version: Optional[str] = None
    protocol_era: Optional[str] = None
    tools_count: int = 0
    requires_auth: bool = False
    registered: bool = False
    service_name: Optional[str] = None
    service_id: Optional[str] = None
    # Set when auto-register failed for this server: {error, params, fallback} (the scan itself succeeds)
    register_error: Optional[dict] = None


class ScanHostError(BaseModel):
    """A host the scan skipped, e.g. because it resolves to a blocked address."""
    host: str
    error: str
    params: dict = {}
    fallback: str = ""


class ScanResponse(BaseModel):
    success: bool
    message: str
    scanned_hosts: int
    scanned_ports: int
    discovered: List[DiscoveredServiceInfo]
    registered_count: int = 0
    skipped_hosts: List[ScanHostError] = []


class VerifyRequest(BaseModel):
    host: str
    port: int
    protocol: str = "http"
    mcp_path: str = "/mcp"
    auth_token: Optional[str] = None


class VerifyResponse(BaseModel):
    success: bool
    protocol_version: Optional[str] = None
    protocol_era: Optional[str] = None
    server_name: Optional[str] = None
    server_version: Optional[str] = None
    capabilities: Optional[dict] = None
    error: Optional[str] = None
    response_time_ms: float = 0.0


class ServiceHealthCheckResponse(BaseModel):
    service_name: str
    status: str
    response_time_ms: Optional[float] = None
    error_message: Optional[str] = None
    protocol_version: Optional[str] = None
    protocol_era: Optional[str] = None
    previous_status: Optional[str] = None
    status_changed: bool = False


class BulkHealthCheckResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    checked: int = 0
    online: int = 0
    offline: int = 0
    error: int = 0


class RefreshToolsRequest(BaseModel):
    """Who the tools/list request should look like to the server. Servers that show different tools per
    caller (by subject or scope) need a real identity rather than the anonymous scanner token."""
    identity: Literal["scanner", "token"] = "scanner"
    jti: Optional[str] = None               # token: an issued PAT / OAuth access token of this server to present as


class RefreshToolsResponse(BaseModel):
    success: bool
    message: str
    tools_count: int
    tools_pending: int = 0
    tools_flagged: int = 0
    tools: List[MCPToolInfo] = []


# ==================== Marketplace / Managed MCP ====================

class MarketplaceEnvVarInfo(BaseModel):
    name: str
    label: str
    help: Optional[str] = None
    required: bool = True
    secret: bool = False
    default: Optional[str] = None
    pattern: Optional[str] = None
    error_message: Optional[str] = None


class MarketplaceDockerInfo(BaseModel):
    image: str
    tag: str = "latest"
    args: List[str] = []


class MarketplaceCatalogInfo(BaseModel):
    id: str
    name: str
    description: str
    category: str = "general"
    icon: Optional[str] = None
    docker: MarketplaceDockerInfo
    env_vars: List[MarketplaceEnvVarInfo] = []
    docs_url: Optional[str] = None
    installed: bool = False
    installed_process_id: Optional[str] = None
    image_installed: bool = False
    image_tar_present: bool = False
    image_tar_name: Optional[str] = None


class MarketplaceListResponse(BaseModel):
    catalog: List[MarketplaceCatalogInfo]
    total_count: int


class MarketplaceImageInstallResponse(BaseModel):
    success: bool
    message: str
    image_installed: bool = False
    loaded_tags: List[str] = []


class ManagedInstallRequest(BaseModel):
    catalog_id: str
    name: Optional[str] = None
    env_vars: dict = {}
    port: Optional[int] = None
    auto_start: bool = True


class ByoEnvVarSchema(BaseModel):
    name: str
    label: Optional[str] = None
    help: Optional[str] = None
    secret: bool = False
    required: bool = True


class ByoCreateRequest(BaseModel):
    name: str
    command: str
    args: List[str] = []
    container_port: int = 8000
    env_schema: List[ByoEnvVarSchema] = []
    description: Optional[str] = None


class ServerVersionInfo(BaseModel):
    package_type: str
    package_name: str
    version: str
    as_of: Optional[str] = None
    published_at: Optional[str] = None
    found_at: Optional[str] = None
    applied_at: Optional[str] = None
    applied_by: Optional[str] = None


class ByoDefinitionInfo(BaseModel):
    id: str
    name: str
    command: str
    args: List[str] = []
    container_port: int = 8000
    env_schema: List[dict] = []
    description: Optional[str] = None
    created_by_id: Optional[str] = None
    created_at: Optional[str] = None
    # The version it starts with. None: not pinned, every start may run something newer
    pinned: Optional[ServerVersionInfo] = None
    # Why it cannot be pinned (no_package, unknown_option, several_packages, not_in_index). None: it can
    pin_blocked: Optional[str] = None
    available: Optional[ServerVersionInfo] = None   # newer than `pinned`; POST .../upgrade applies it
    previous: Optional[ServerVersionInfo] = None    # what ran before the last upgrade; POST .../rollback goes back to it


class ByoUpgradeRequest(BaseModel):
    version: str        # the version the person saw: refused when something else is on offer by now


class ByoVersionChangeResponse(BaseModel):
    definition: ByoDefinitionInfo
    restarted: bool
    # Tools that wait for approval after the restart. None: not restarted, or its tool list could not be read
    tools_pending: Optional[int] = None


class ByoListResponse(BaseModel):
    definitions: List[ByoDefinitionInfo]
    total_count: int


class ByoDeployRequest(BaseModel):
    name: Optional[str] = None
    env_vars: dict = {}
    port: Optional[int] = None
    auto_start: bool = True


class RegistryArgumentInfo(BaseModel):
    flag: Optional[str] = None
    value: Optional[str] = None     # None: the person fills it in
    default: Optional[str] = None
    help: Optional[str] = None
    required: bool = False
    choices: List[str] = []


class RegistryEnvInfo(BaseModel):
    name: str
    help: Optional[str] = None
    default: Optional[str] = None
    required: bool = False
    secret: bool = False
    choices: List[str] = []


class RegistryServerInfo(BaseModel):
    """A server from the official MCP registry. Its texts are the publisher's and not checked by anyone."""
    name: str
    title: str
    description: str
    deprecated: bool
    published_at: Optional[str] = None
    url: Optional[str] = None
    package_type: str
    package_name: str
    version: str
    command: str
    args: List[str]
    arguments: List[RegistryArgumentInfo]
    env: List[RegistryEnvInfo]


class RegistrySearchResponse(BaseModel):
    servers: List[RegistryServerInfo]
    not_runnable: int                   # also found, but MCP Gate cannot run them
    next_cursor: Optional[str] = None


class ServerLimits(BaseModel):
    """What the server's container may use at most. Docker only: the process runtime cannot limit anything."""
    memory_mb: int = Field(ge=64, le=1_048_576)
    cpus: float = Field(ge=0.1, le=1024)
    pids: int = Field(ge=32, le=1_000_000)      # processes and threads


class ManagedProcessInfo(BaseModel):
    id: str
    name: str
    catalog_id: str
    catalog_name: Optional[str] = None
    service_id: Optional[str] = None
    docker_image: str
    image_args: Optional[str] = None
    env_var_names: List[str] = []
    bridge_type: str
    port: Optional[int] = None
    auto_port: bool = True
    desired_state: str
    actual_state: str
    container_id: Optional[str] = None
    last_error: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    connection_url: Optional[str] = None
    limits: dict                        # as ServerLimits; a catalog entry's own may be outside its ranges


class ManagedProgressItem(BaseModel):
    key: str
    kind: str
    stage: str
    detail: Optional[str] = None
    started_at: float
    updated_at: float
    elapsed_seconds: float


class ManagedProgressResponse(BaseModel):
    items: List[ManagedProgressItem]


class ManagedListResponse(BaseModel):
    processes: List[ManagedProcessInfo]
    total_count: int


class ManagedUpdateEnvRequest(BaseModel):
    env_vars: dict


class ManagedActionResponse(BaseModel):
    success: bool
    message: str
    process: Optional[ManagedProcessInfo] = None
