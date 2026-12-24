"""Data access layer (pure CRUD, no HTTP / business rules). Only src/adapters may import this module."""

from __future__ import annotations

import json
import uuid
from array import array
from datetime import datetime, timedelta
from typing import Callable, List, Optional

from sqlalchemy import String, case, func, or_, type_coerce
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload, selectinload

from db.models import (
    SERVER_VERSION_AVAILABLE, SERVER_VERSION_CURRENT,
    TOOL_BASELINE_ACTOR, TOOL_SOURCE_SCAN, TOOL_STATE_APPROVED, TOOL_STATE_PENDING, AdminSession, AdminUser, Alert,
    AlertChannel, AlertDelivery, AlertRule, AuditLog,
    ManagedMcpProcess, McpServerVersion, MCPTool, MCPToolVersion, OAuthAuthorizationCode, OAuthAuthorizationRequest, OAuthClient,
    OAuthConsent, OAuthScope, OAuthSigningKey, OAuthToken, Service, ServiceScope, TokenUsage, ToolAccessRule, ToolQuota,
    ToolCall, ToolScope, UserGroup, UserGroupMember, UserMcpDefinition, local_now, utc_now,
)
from src.tool_pinning.hashing import canonical_json, tool_hash
from src.utils.field_limits import clip, column_limit

# Loopback aliases -> always stored / looked up as 127.0.0.1
_LOOPBACK_ALIASES = {"localhost", "0.0.0.0", "127.0.0.1", "::1", "[::1]"}


def normalize_service_host(host):
    if not host:
        return host
    return "127.0.0.1" if host.strip().lower() in _LOOPBACK_ALIASES else host


def normalize_audience(value: Optional[str]) -> Optional[str]:
    """Normalize a resource / audience: lowercase scheme+host, strip trailing slash, drop fragment."""
    if not value:
        return value
    from urllib.parse import urlsplit, urlunsplit
    try:
        parts = urlsplit(value.strip())
    except Exception:
        return value.strip()
    if not parts.scheme or not parts.netloc:
        return value.strip().rstrip("/")
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


# "not given" for optional updates where None means "clear"
_UNSET = object()


def _uuid(value) -> Optional[uuid.UUID]:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


# ==================== Service ====================

class ServiceCRUD:

    @staticmethod
    def create(
        db: Session, name: str, description: Optional[str] = None,
        host: Optional[str] = None, port: Optional[int] = None, protocol: str = "http",
        mcp_path: str = "/mcp", auth_token_encrypted: Optional[str] = None,
        tags: Optional[List[str]] = None, source: str = "manual", requires_auth: bool = True,
        oauth_audience: Optional[str] = None, oauth_scopes: Optional[List[str]] = None,
    ) -> Service:
        service = Service(
            name=name, description=description, host=normalize_service_host(host), port=port,
            protocol=protocol, mcp_path=mcp_path, auth_token_encrypted=auth_token_encrypted,
            tags=",".join(tags) if tags else None, source=source, requires_auth=requires_auth,
            oauth_audience=normalize_audience(oauth_audience) or None,
            oauth_scopes=" ".join(oauth_scopes) if oauth_scopes else None,
        )
        db.add(service)
        db.commit()
        db.refresh(service)
        return service

    @staticmethod
    def get_by_host_port(db: Session, host: str, port: int) -> Optional[Service]:
        return db.query(Service).filter(
            Service.host == normalize_service_host(host), Service.port == port,
        ).first()

    @staticmethod
    def get_by_name(db: Session, name: str) -> Optional[Service]:
        return db.query(Service).filter(Service.name == name).first()

    @staticmethod
    def get_by_name_and_host_port(db: Session, name: str, host: str, port: int) -> Optional[Service]:
        return db.query(Service).filter(
            Service.name == name, Service.host == normalize_service_host(host), Service.port == port,
        ).first()

    @staticmethod
    def get_by_id(db: Session, service_id: str) -> Optional[Service]:
        sid = _uuid(service_id)
        if sid is None:
            return None
        return db.query(Service).filter(Service.id == sid).first()

    @staticmethod
    def get_by_audience(db: Session, audience: str) -> Optional[Service]:
        """Find a service by its effective audience (oauth_audience or MCP URL)."""
        target = normalize_audience(audience)
        if not target:
            return None
        # (1) An explicitly configured oauth_audience was normalized on write -> look it up directly via the index
        svc = db.query(Service).filter(Service.is_active.is_(True), Service.oauth_audience == target).first()
        if svc:
            return svc
        # (2) Services without oauth_audience use the MCP URL as audience: split host/port out of the URL, then compare
        from urllib.parse import urlsplit
        parts = urlsplit(target)
        if not parts.hostname or not parts.port:
            return None
        candidates = db.query(Service).filter(
            Service.is_active.is_(True), Service.oauth_audience.is_(None),
            Service.host == normalize_service_host(parts.hostname), Service.port == parts.port,
        ).all()
        for svc in candidates:
            if normalize_audience(svc.effective_audience) == target:
                return svc
        return None

    @staticmethod
    def get_all(
        db: Session, include_inactive: bool = False, health_status: Optional[str] = None,
        source: Optional[str] = None, tag: Optional[str] = None, requires_auth: Optional[bool] = None,
    ) -> List[Service]:
        # Eager-load tools: the list page shows the tool count, so avoid one query per row (N+1)
        query = db.query(Service).options(selectinload(Service.tools).selectinload(MCPTool.versions))
        if not include_inactive:
            query = query.filter(Service.is_active.is_(True))
        if health_status:
            query = query.filter(Service.health_status == health_status)
        if source:
            query = query.filter(Service.source == source)
        if tag:
            query = query.filter(Service.tags.contains(tag))
        if requires_auth is not None:
            query = query.filter(Service.requires_auth == requires_auth)
        return query.order_by(Service.name).all()

    @staticmethod
    def delete(db: Session, service_id: str) -> bool:
        service = ServiceCRUD.get_by_id(db, service_id)
        if not service:
            return False
        TokenUsageCRUD.delete_by_service_id(db, str(service.id))
        db.delete(service)
        db.commit()
        return True

    @staticmethod
    def update(
        db: Session, service_id: str, name: Optional[str] = None, description: Optional[str] = None,
        is_active: Optional[bool] = None, host: Optional[str] = None, port: Optional[int] = None,
        protocol: Optional[str] = None, mcp_path: Optional[str] = None,
        auth_token_encrypted: Optional[str] = None, tags: Optional[List[str]] = None,
        requires_auth: Optional[bool] = None, oauth_audience: Optional[str] = None,
        oauth_scopes: Optional[List[str]] = None,
    ) -> Optional[Service]:
        service = ServiceCRUD.get_by_id(db, service_id)
        if not service:
            return None
        if name is not None:
            service.name = name.replace(" ", "-").replace("/", "-")[:60]
        if description is not None:
            service.description = description
        if is_active is not None:
            service.is_active = is_active
        if host is not None:
            service.host = normalize_service_host(host)
        if port is not None:
            service.port = port
        if protocol is not None:
            service.protocol = protocol
        if mcp_path is not None:
            service.mcp_path = mcp_path
        if auth_token_encrypted is not None:
            service.auth_token_encrypted = auth_token_encrypted or None
        if tags is not None:
            service.tags = ",".join(tags) if tags else None
        if requires_auth is not None:
            service.requires_auth = requires_auth
        if oauth_audience is not None:
            service.oauth_audience = normalize_audience(oauth_audience) or None
        if oauth_scopes is not None:
            service.oauth_scopes = " ".join(oauth_scopes) if oauth_scopes else None
        db.commit()
        db.refresh(service)
        return service

    @staticmethod
    def update_health(
        db: Session, service_id: str, status: str, response_time_ms: Optional[float] = None,
        error_message: Optional[str] = None, increment_fail_count: bool = False,
        reset_fail_count: bool = False,
    ) -> Optional[Service]:
        service = ServiceCRUD.get_by_id(db, service_id)
        if not service:
            return None
        service.health_status = status
        service.health_last_checked = local_now()
        service.health_response_time_ms = response_time_ms
        # The message is relayed from the remote server (e.g. a JSON-RPC error) and has no length bound
        service.health_error_message = clip(error_message, column_limit(Service.health_error_message))
        if reset_fail_count:
            service.health_fail_count = 0
        elif increment_fail_count:
            service.health_fail_count = (service.health_fail_count or 0) + 1
        db.commit()
        db.refresh(service)
        return service

    @staticmethod
    def list_active(db: Session) -> List[Service]:
        """Every active server, without loading its tools."""
        return db.query(Service).filter(Service.is_active.is_(True)).order_by(Service.name).all()

    @staticmethod
    def get_services_for_health_check(db: Session) -> List[Service]:
        return db.query(Service).filter(
            Service.is_active.is_(True), Service.host.isnot(None), Service.port.isnot(None),
        ).all()


class MCPToolCRUD:
    """A service's tools and their pinned versions (#32). Business rules (which state changes are allowed, who may
    make them, auditing) live in MCPToolAdapter."""

    @staticmethod
    def count_pending(db: Session) -> dict:
        """{service id: tools whose current definition waits for a decision}, for the servers that have any."""
        return dict(db.query(MCPTool.service_id, func.count()).outerjoin(
            MCPToolVersion, (MCPToolVersion.tool_id == MCPTool.id) & (MCPToolVersion.hash == MCPTool.current_hash))
            .filter(MCPTool.removed_at.is_(None),
                    func.coalesce(MCPToolVersion.state, TOOL_STATE_PENDING) == TOOL_STATE_PENDING)
            .group_by(MCPTool.service_id).all())

    @staticmethod
    def get_by_service(db: Session, service_id: str, include_removed: bool = True) -> List[MCPTool]:
        query = db.query(MCPTool).options(selectinload(MCPTool.versions)).filter(
            MCPTool.service_id == _uuid(service_id))
        if not include_removed:
            query = query.filter(MCPTool.removed_at.is_(None))
        return query.order_by(MCPTool.name).all()

    @staticmethod
    def get_by_name(db: Session, service_id: str, name: str) -> Optional[MCPTool]:
        return db.query(MCPTool).filter(MCPTool.service_id == _uuid(service_id), MCPTool.name == name).first()

    @staticmethod
    def get_in_service(db: Session, service_id: str, tool_id: str) -> Optional[MCPTool]:
        tid, sid = _uuid(tool_id), _uuid(service_id)
        if tid is None or sid is None:
            return None
        return db.query(MCPTool).options(selectinload(MCPTool.versions)).filter(
            MCPTool.id == tid, MCPTool.service_id == sid).first()

    @staticmethod
    def has_approved_version(db: Session, service_id: str) -> bool:
        """Whether any tool of the service has ever had a version approved (and still has one)."""
        return db.query(MCPToolVersion.id).join(MCPTool).filter(
            MCPTool.service_id == _uuid(service_id), MCPToolVersion.state == TOOL_STATE_APPROVED,
        ).first() is not None

    @staticmethod
    def registry(db: Session) -> dict:
        """Every tool name a service currently lists, with the services that list it: {name: {service_id: service
        name}}. The poisoning scan (#34) looks for these names in other tools' definitions."""
        rows = db.query(MCPTool.name, Service.id, Service.name).join(Service, Service.id == MCPTool.service_id).filter(
            MCPTool.removed_at.is_(None)).all()
        names: dict = {}
        for tool_name, service_id, service_name in rows:
            names.setdefault(tool_name, {})[str(service_id)] = service_name
        return names

    @staticmethod
    def sync_tools(db: Session, service_id: str, tools: List[dict]) -> List[MCPTool]:
        """Record a complete tools/list result from a refresh or scan (see record_tools). Returns the listed tools."""
        return MCPToolCRUD.record_tools(db, service_id, tools)[0]

    @staticmethod
    def record_tools(db: Session, service_id: str, tools: List[dict], *, complete: bool = True,
                     source: str = TOOL_SOURCE_SCAN) -> tuple:
        """Record tool definitions (MCP field names, already sanitised) without losing any approval.

        The one code path for every way MCP Gate learns a definition: a refresh or scan lists every tool
        (``complete``); a server's pinning middleware reports only the definitions it has not seen approved
        (``complete=False``, ``source`` "reported", #33), so tools it did not mention are left alone.

        - a tool listed for the first time gets a row and a pending version;
        - a known tool whose definition hash is new gets a new pending version; earlier versions (and their
          approvals) are kept, so the console can compare the change with what was approved;
        - a known hash is only marked as seen again;
        - a tool no longer listed is marked removed (removed_at), never deleted; listing it again clears that
          (complete lists only).

        A new version records ``source``; a known one keeps how it was first seen.

        Returns (the service's listed tools, the (tool, version) pair of every definition in ``tools``, with a flag
        telling whether the version was created now).

        Upgrade baseline: before pinning, only name, description and inputSchema were stored, so the baseline the
        migration approved cannot cover title, outputSchema or annotations. The first refresh that lists such a tool
        completes it: if name, description and inputSchema are still exactly the approved baseline, the full
        definition is approved as the baseline too. Either way that refresh ends the baseline's special status.
        """
        sid = _uuid(service_id)
        now = local_now()
        existing = {t.name: t for t in db.query(MCPTool).options(selectinload(MCPTool.versions)).filter(
            MCPTool.service_id == sid).all()}
        listed = set()
        recorded = []
        for data in tools:
            name = data["name"]
            listed.add(name)
            digest = tool_hash(data)
            tool = existing.get(name)
            if tool is None:
                tool = MCPTool(service_id=sid, name=name, created_at=now)
                db.add(tool)
                existing[name] = tool
            version = next((v for v in tool.versions if v.hash == digest), None)
            created = version is None
            if version is None:
                version = MCPToolVersion(hash=digest, definition=canonical_json(data), state=TOOL_STATE_PENDING,
                                         first_seen_at=now, last_seen_at=now, source=source)
                baseline = next((v for v in tool.versions if v.legacy_baseline
                                 and v.state == TOOL_STATE_APPROVED), None)
                if baseline is not None and _legacy_view(json.loads(baseline.definition)) == _legacy_view(data):
                    version.state = TOOL_STATE_APPROVED
                    version.decided_at = now
                    version.decided_by = TOOL_BASELINE_ACTOR
                tool.versions.append(version)
            else:
                version.last_seen_at = now
            for v in tool.versions:
                v.legacy_baseline = False
            tool.title = data.get("title")
            tool.description = data.get("description")
            tool.input_schema = _dump_json(data.get("inputSchema"))
            tool.output_schema = _dump_json(data.get("outputSchema"))
            tool.annotations = _dump_json(data.get("annotations"))
            tool.current_hash = digest
            tool.last_seen_at = now
            tool.removed_at = None
            recorded.append((tool, version, created))
        if complete:
            for name, tool in existing.items():
                if name not in listed and tool.removed_at is None:
                    tool.removed_at = now
        db.commit()
        return MCPToolCRUD.get_by_service(db, service_id, include_removed=False), recorded

    @staticmethod
    def set_version_state(db: Session, version: MCPToolVersion, state: str, actor: str) -> MCPToolVersion:
        version.state = state
        version.decided_at = local_now()
        version.decided_by = actor
        version.legacy_baseline = False
        db.commit()
        db.refresh(version)
        return version

    @staticmethod
    def set_states(db: Session, versions: List[MCPToolVersion], state: str, actor: str) -> int:
        """Several versions in one transaction (Approve all)."""
        now = local_now()
        for version in versions:
            version.state = state
            version.decided_at = now
            version.decided_by = actor
        db.commit()
        return len(versions)


def _dump_json(value) -> Optional[str]:
    return json.dumps(value, ensure_ascii=False) if value is not None else None


def _legacy_view(tool: dict) -> tuple:
    """The fields stored before pinning, the way they were stored (an empty inputSchema was saved as none)."""
    return tool.get("name"), tool.get("description"), tool.get("inputSchema") or None


# ==================== Tool access (#37) ====================

class ToolScopeCRUD:
    """Which scopes each tool belongs to (ToolScope). Rules about what may be assigned live in ToolAccessAdapter."""

    @staticmethod
    def list_for_service(db: Session, service_id) -> List[ToolScope]:
        return (db.query(ToolScope).join(MCPTool, MCPTool.id == ToolScope.tool_id)
                .filter(MCPTool.service_id == _uuid(service_id))
                .order_by(ToolScope.tool_id, ToolScope.scope_name).all())

    @staticmethod
    def list_for_tool(db: Session, tool_id) -> List[ToolScope]:
        return (db.query(ToolScope).filter(ToolScope.tool_id == _uuid(tool_id))
                .order_by(ToolScope.scope_name).all())

    @staticmethod
    def replace_for_tool(db: Session, tool_id, entries: List[tuple], challenge: Optional[str],
                         actor: Optional[str]) -> List[ToolScope]:
        """Set a tool's scopes to ``entries`` ((scope_name, scope_service_id or None) pairs) in one transaction;
        ``challenge`` marks one of them (None: none marked). Memberships that stay keep their creation record."""
        tid = _uuid(tool_id)
        now = local_now()
        current = {row.scope_name: row for row in db.query(ToolScope).filter(ToolScope.tool_id == tid).all()}
        wanted = {name for name, _ in entries}
        for name, row in current.items():
            if name not in wanted:
                db.delete(row)
        db.flush()
        for name, scope_service_id in entries:
            row = current.get(name)
            if row is None:
                row = ToolScope(tool_id=tid, scope_name=name, scope_service_id=_uuid(scope_service_id),
                                created_at=now, created_by=actor)
                db.add(row)
            row.scope_service_id = _uuid(scope_service_id)
            row.is_challenge = name == challenge
        db.commit()
        return ToolScopeCRUD.list_for_tool(db, tool_id)

    @staticmethod
    def tools_in_scope(db: Session, name: str, scope_service_id=None) -> List[MCPTool]:
        """The tools a scope holds (a global scope when scope_service_id is None), any server."""
        query = db.query(MCPTool).join(ToolScope, ToolScope.tool_id == MCPTool.id).filter(
            ToolScope.scope_name == name)
        if scope_service_id is None:
            query = query.filter(ToolScope.scope_service_id.is_(None))
        else:
            query = query.filter(ToolScope.scope_service_id == _uuid(scope_service_id))
        return query.order_by(MCPTool.name).all()

    @staticmethod
    def approved_memberships(db: Session, service_id) -> list:
        """(scope_name, tool name, tool title, membership created_at) for every tool of a server that is listed now
        and whose current definition is approved: what a scope unlocks on that server (the consent page, #37)."""
        return (db.query(ToolScope.scope_name, MCPTool.name, MCPTool.title, ToolScope.created_at)
                .join(MCPTool, MCPTool.id == ToolScope.tool_id)
                .join(MCPToolVersion, (MCPToolVersion.tool_id == MCPTool.id)
                      & (MCPToolVersion.hash == MCPTool.current_hash))
                .filter(MCPTool.service_id == _uuid(service_id), MCPTool.removed_at.is_(None),
                        MCPToolVersion.state == TOOL_STATE_APPROVED)
                .order_by(ToolScope.scope_name, MCPTool.name).all())

    @staticmethod
    def scope_sizes(db: Session) -> dict:
        """How many listed tools each scope holds: {(scope_name, scope_service_id str or None): count}."""
        rows = (db.query(ToolScope.scope_name, ToolScope.scope_service_id, func.count(ToolScope.id))
                .join(MCPTool, MCPTool.id == ToolScope.tool_id).filter(MCPTool.removed_at.is_(None))
                .group_by(ToolScope.scope_name, ToolScope.scope_service_id).all())
        return {(name, str(sid) if sid else None): count for name, sid, count in rows}


class ToolAccessRuleCRUD:
    """Deny / "only" rules of a server (ToolAccessRule)."""

    @staticmethod
    def list_for_service(db: Session, service_id) -> List[ToolAccessRule]:
        return (db.query(ToolAccessRule).filter(ToolAccessRule.service_id == _uuid(service_id))
                .order_by(ToolAccessRule.created_at, ToolAccessRule.id).all())

    @staticmethod
    def get_in_service(db: Session, service_id, rule_id) -> Optional[ToolAccessRule]:
        rid, sid = _uuid(rule_id), _uuid(service_id)
        if rid is None or sid is None:
            return None
        return db.query(ToolAccessRule).filter(ToolAccessRule.id == rid, ToolAccessRule.service_id == sid).first()

    @staticmethod
    def list_for_subject(db: Session, kind: str, subject_id: str) -> List[ToolAccessRule]:
        return (db.query(ToolAccessRule).filter(ToolAccessRule.subject_kind == kind,
                                                ToolAccessRule.subject_id == subject_id)
                .order_by(ToolAccessRule.created_at).all())

    @staticmethod
    def create(db: Session, **fields) -> ToolAccessRule:
        now = local_now()
        rule = ToolAccessRule(created_at=now, updated_at=now, **fields)
        db.add(rule)
        db.commit()
        db.refresh(rule)
        return rule

    @staticmethod
    def update(db: Session, rule: ToolAccessRule, **fields) -> ToolAccessRule:
        for key, value in fields.items():
            setattr(rule, key, value)
        rule.updated_at = local_now()
        db.commit()
        db.refresh(rule)
        return rule

    @staticmethod
    def delete(db: Session, rule: ToolAccessRule) -> None:
        db.delete(rule)
        db.commit()


class ToolQuotaCRUD:
    """Call quotas of a server (ToolQuota)."""

    @staticmethod
    def list_for_service(db: Session, service_id) -> List[ToolQuota]:
        return (db.query(ToolQuota).filter(ToolQuota.service_id == _uuid(service_id))
                .order_by(ToolQuota.created_at, ToolQuota.id).all())

    @staticmethod
    def get_in_service(db: Session, service_id, quota_id) -> Optional[ToolQuota]:
        qid, sid = _uuid(quota_id), _uuid(service_id)
        if qid is None or sid is None:
            return None
        return db.query(ToolQuota).filter(ToolQuota.id == qid, ToolQuota.service_id == sid).first()

    @staticmethod
    def list_for_subject(db: Session, kind: str, subject_id: str) -> List[ToolQuota]:
        return (db.query(ToolQuota).filter(ToolQuota.subject_kind == kind,
                                                ToolQuota.subject_id == subject_id)
                .order_by(ToolQuota.created_at).all())

    @staticmethod
    def create(db: Session, **fields) -> ToolQuota:
        now = local_now()
        quota = ToolQuota(created_at=now, updated_at=now, **fields)
        db.add(quota)
        db.commit()
        db.refresh(quota)
        return quota

    @staticmethod
    def update(db: Session, quota: ToolQuota, **fields) -> ToolQuota:
        for key, value in fields.items():
            setattr(quota, key, value)
        quota.updated_at = local_now()
        db.commit()
        db.refresh(quota)
        return quota

    @staticmethod
    def delete(db: Session, quota: ToolQuota) -> None:
        db.delete(quota)
        db.commit()


class UserGroupCRUD:
    """Groups of console users and their members (#37)."""

    @staticmethod
    def list_all(db: Session) -> List[UserGroup]:
        return db.query(UserGroup).options(selectinload(UserGroup.members)).order_by(UserGroup.name).all()

    @staticmethod
    def get(db: Session, group_id) -> Optional[UserGroup]:
        gid = _uuid(group_id)
        if gid is None:
            return None
        return (db.query(UserGroup).options(selectinload(UserGroup.members).joinedload(UserGroupMember.user))
                .filter(UserGroup.id == gid).first())

    @staticmethod
    def get_by_name(db: Session, name: str) -> Optional[UserGroup]:
        return db.query(UserGroup).filter(func.lower(UserGroup.name) == name.lower()).first()

    @staticmethod
    def create(db: Session, *, name: str, description: Optional[str], actor: Optional[str]) -> UserGroup:
        now = local_now()
        group = UserGroup(name=name, description=description, created_at=now, updated_at=now, created_by=actor)
        db.add(group)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise ValueError("group name taken")
        db.refresh(group)
        return group

    @staticmethod
    def update(db: Session, group: UserGroup, **fields) -> UserGroup:
        for key, value in fields.items():
            setattr(group, key, value)
        group.updated_at = local_now()
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise ValueError("group name taken")
        db.refresh(group)
        return group

    @staticmethod
    def delete(db: Session, group: UserGroup) -> None:
        db.delete(group)
        db.commit()

    @staticmethod
    def add_member(db: Session, group: UserGroup, user_id, actor: Optional[str]) -> bool:
        """Add a user; False when already a member (nothing changes)."""
        uid = _uuid(user_id)
        if any(m.user_id == uid for m in group.members):
            return False
        group.members.append(UserGroupMember(user_id=uid, added_at=local_now(), added_by=actor))
        group.updated_at = local_now()
        try:
            db.commit()
        except IntegrityError:  # a concurrent add of the same user won
            db.rollback()
            return False
        return True

    @staticmethod
    def remove_member(db: Session, group: UserGroup, user_id) -> bool:
        uid = _uuid(user_id)
        member = next((m for m in group.members if m.user_id == uid), None)
        if member is None:
            return False
        group.members.remove(member)
        group.updated_at = local_now()
        db.commit()
        return True

    @staticmethod
    def members_by_group(db: Session, group_ids=None) -> dict:
        """{group id: [member user ids]} as strings (a token's sub is the user id)."""
        query = db.query(UserGroupMember.group_id, UserGroupMember.user_id)
        if group_ids is not None:
            ids = [g for g in (_uuid(x) for x in group_ids) if g is not None]
            if not ids:
                return {}
            query = query.filter(UserGroupMember.group_id.in_(ids))
        out: dict = {}
        for gid, uid in query.all():
            out.setdefault(str(gid), []).append(str(uid))
        return out


# ==================== Token events / statistics ====================

class ToolCallCRUD:

    @staticmethod
    def record_many(db: Session, audience: str, rows: List[dict]) -> List[dict]:
        """Store the calls whose call_id this audience has not reported yet, in one transaction; returns the
        new ones. ON CONFLICT covers the same batch arriving twice at once."""
        if not rows:
            return []
        known = {call_id for (call_id,) in db.query(ToolCall.call_id).filter(
            ToolCall.audience == audience, ToolCall.call_id.in_([r["call_id"] for r in rows]))}
        new = [r for r in rows if r["call_id"] not in known]
        if new:
            insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
            db.execute(insert(ToolCall).on_conflict_do_nothing(index_elements=["audience", "call_id"]), new)
            db.commit()
        return new

    @staticmethod
    def _matching(db: Session, q, *, service_id=None, tool: Optional[str] = None, outcome: Optional[str] = None,
                  caller: Optional[str] = None, since: Optional[datetime] = None):
        """``q``, a query on ToolCall, with the console's filters."""
        if service_id:
            q = q.filter(ToolCall.service_id == service_id)
        if tool:
            q = q.filter(ToolCall.tool_name.icontains(tool, autoescape=True))
        if outcome:
            q = q.filter(ToolCall.outcome == outcome)
        if since:
            q = q.filter(ToolCall.started_at >= since)
        if caller:
            named = db.query(AdminUser.id).filter(or_(AdminUser.email.icontains(caller, autoescape=True),
                                                      AdminUser.username.icontains(caller, autoescape=True)))
            q = q.filter(or_(ToolCall.sub.in_([str(user_id) for (user_id,) in named]),
                             *(column.icontains(caller, autoescape=True) for column in
                               (ToolCall.client_name, ToolCall.client_id, ToolCall.token_label))))
        return q

    @staticmethod
    def search(db: Session, *, limit: int = 50, offset: int = 0, **filters):
        """([(call, server name, user email)], total), newest first."""
        users = {}  # a user's token has the user id as its sub; a client's own token has the client_id
        q = ToolCallCRUD._matching(db, db.query(ToolCall), **filters)
        total = q.count()
        rows = (q.add_columns(Service.name).outerjoin(Service, ToolCall.service_id == Service.id)
                .order_by(ToolCall.started_at.desc(), ToolCall.id).offset(offset).limit(limit).all())
        ids = {_uuid(call.sub) for call, _ in rows} - {None}
        if ids:
            users = {str(i): email for i, email in
                     db.query(AdminUser.id, AdminUser.email).filter(AdminUser.id.in_(ids))}
        return [(call, name, users.get(call.sub)) for call, name in rows], total

    @staticmethod
    def stats_by_tool(db: Session, *, limit: int, **filters):
        """([dict per server and tool], total), most called first: calls per outcome, median and 95th percentile (ms).

        Unknown tools are left out: the caller made up the name. The percentiles are nearest-rank, over the calls that
        reached the tool; a cancelled one counts, or a tool that always times out would look fine.
        Counted here in one pass: grouping and ranking in SQL took SQLite about twice as long."""
        q = ToolCallCRUD._matching(db, db.query(
            type_coerce(ToolCall.service_id, String), ToolCall.tool_name, ToolCall.outcome, ToolCall.duration_ms,
            case((ToolCall.service_id.is_(None), ToolCall.audience))), **filters)  # tells deleted servers apart
        tools: dict = {}
        for service_id, name, outcome, duration, audience in q.filter(ToolCall.outcome != "not_found").yield_per(10000):
            key = (service_id, audience, name)
            if key not in tools:
                tools[key] = ({"ok": 0, "error": 0, "invalid_arguments": 0, "cancelled": 0, "denied": 0}, array("q"))
            counts, durations = tools[key]
            counts[outcome] += 1
            if duration is not None and outcome in ("ok", "error", "cancelled"):
                durations.append(duration)
        top = sorted(tools.items(), key=lambda item: (-sum(item[1][0].values()), item[0][2], str(item[0])))[:limit]
        ids = {uuid.UUID(str(key[0])) for key, _ in top if key[0]}
        names = dict(db.query(Service.id, Service.name).filter(Service.id.in_(ids)).all()) if ids else {}
        rows = []
        for (service_id, audience, name), (counts, durations) in top:
            service_id = uuid.UUID(str(service_id)) if service_id else None
            ranked, n = sorted(durations), len(durations)
            p50, p95 = (ranked[(n * p + 99) // 100 - 1] if n else None for p in (50, 95))
            rows.append({"service_id": service_id, "service_name": names.get(service_id), "audience": audience,
                         "tool_name": name, "calls": sum(counts.values()), **counts, "p50_ms": p50, "p95_ms": p95})
        return rows, len(tools)

    @staticmethod
    def count_by_caller(db: Session, audience: str, since: datetime) -> list:
        """(tool, jti, client_id, sub, calls) of a server's calls since then, without the ones it refused (denied) and
        the ones to unknown tools."""
        # + "": SQLite would otherwise take the index on audience and read the server's whole history for one day
        return (db.query(ToolCall.tool_name, ToolCall.jti, ToolCall.client_id, ToolCall.sub, func.count())
                .filter(ToolCall.audience + "" == audience, ToolCall.started_at >= since,
                        ToolCall.outcome.notin_(("denied", "not_found")))
                .group_by(ToolCall.tool_name, ToolCall.jti, ToolCall.client_id, ToolCall.sub).all())

    @staticmethod
    def outcomes_since(db: Session, since: datetime) -> list:
        """(audience, tool, outcome, calls) of the calls that reached a tool since then, on every server."""
        return (db.query(ToolCall.audience, ToolCall.tool_name, ToolCall.outcome, func.count())
                .filter(ToolCall.started_at >= since, ToolCall.outcome.in_(("ok", "error", "cancelled")))
                .group_by(ToolCall.audience, ToolCall.tool_name, ToolCall.outcome).all())

    @staticmethod
    def refused_since(db: Session, since: datetime, *, at_least: int) -> list:
        """(audience, jti, token label, client name, calls) of the tokens refused that often since then, not counting
        calls over a quota."""
        return (db.query(ToolCall.audience, ToolCall.jti, func.max(ToolCall.token_label), func.max(ToolCall.client_name),
                         func.count())
                .filter(ToolCall.started_at >= since, ToolCall.outcome == "denied",
                        func.coalesce(ToolCall.reason, "") != "quota_exceeded")
                .group_by(ToolCall.audience, ToolCall.jti).having(func.count() >= at_least).all())

    @staticmethod
    def delete_older_than(db: Session, cutoff: datetime) -> int:
        deleted = db.query(ToolCall).filter(ToolCall.started_at < cutoff).delete(synchronize_session=False)
        db.commit()
        return deleted


class TokenUsageCRUD:
    """Token event stream. Statistics are bucketed in Python so SQLite and PostgreSQL behave identically."""

    @staticmethod
    def record(
        db: Session, *, event: str, jti: Optional[str] = None, grant_type: Optional[str] = None,
        client_id: Optional[str] = None, sub: Optional[str] = None, audience: Optional[str] = None,
        service_id: Optional[str] = None, success: bool = True, ip_address: Optional[str] = None,
        count: int = 1, used_at: Optional[datetime] = None,
    ) -> TokenUsage:
        usage = TokenUsage(
            event=event, jti=jti, grant_type=grant_type, client_id=client_id, sub=sub,
            audience=audience, service_id=_uuid(service_id), success=success, ip_address=ip_address,
            count=max(1, int(count)), used_at=used_at or local_now(),
        )
        db.add(usage)
        db.commit()
        return usage

    @staticmethod
    def _query(db: Session, since: datetime, service_id: Optional[str] = None,
               audience: Optional[str] = None, event: Optional[str] = None):
        q = db.query(TokenUsage).filter(TokenUsage.used_at >= since)
        if service_id:
            q = q.filter(TokenUsage.service_id == _uuid(service_id))
        elif audience:
            q = q.filter(TokenUsage.audience == audience)
        if event:
            q = q.filter(TokenUsage.event == event)
        return q

    @staticmethod
    def get_daily_stats(db: Session, days: int = 7, service_id: Optional[str] = None,
                        audience: Optional[str] = None, event: Optional[str] = None) -> List[dict]:
        # `days` calendar days including today, so days=7 yields exactly seven buckets
        end = local_now()
        start = (end - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
        buckets: dict = {}
        for row in TokenUsageCRUD._query(db, start, service_id, audience, event).all():
            key = row.used_at.strftime("%Y-%m-%d")
            bucket = buckets.setdefault(key, {"total": 0, "success": 0})
            bucket["total"] += row.count
            bucket["success"] += row.count if row.success else 0
        stats = []
        current = start.date()
        while current <= end.date():
            key = current.strftime("%Y-%m-%d")
            bucket = buckets.get(key, {"total": 0, "success": 0})
            stats.append({"date": key, "total": bucket["total"], "success": bucket["success"],
                          "failed": bucket["total"] - bucket["success"]})
            current += timedelta(days=1)
        return stats

    @staticmethod
    def get_hourly_stats(db: Session, hours: int = 24, service_id: Optional[str] = None,
                         audience: Optional[str] = None, event: Optional[str] = None) -> List[dict]:
        end = local_now()
        start = end - timedelta(hours=hours)
        buckets: dict = {}
        for row in TokenUsageCRUD._query(db, start, service_id, audience, event).all():
            key = row.used_at.replace(minute=0, second=0, microsecond=0)
            buckets[key] = buckets.get(key, 0) + row.count
        stats = []
        current = start.replace(minute=0, second=0, microsecond=0)
        while current <= end:
            stats.append({"time": current.strftime("%Y-%m-%d %H:00"), "hour": current.strftime("%H:00"),
                          "total": buckets.get(current, 0)})
            current += timedelta(hours=1)
        return stats

    @staticmethod
    def get_service_stats(db: Session, days: int = 7) -> List[dict]:
        start = local_now() - timedelta(days=days)
        buckets: dict = {}
        for row in TokenUsageCRUD._query(db, start).all():
            key = row.audience or "-"
            bucket = buckets.setdefault(key, {"total": 0, "success": 0, "clients": set(), "service_id": None})
            bucket["total"] += row.count
            bucket["success"] += row.count if row.success else 0
            if row.client_id:
                bucket["clients"].add(row.client_id)
            if row.service_id:
                bucket["service_id"] = str(row.service_id)
        return [
            {"audience": k, "service_id": v["service_id"], "total": v["total"], "success": v["success"],
             "failed": v["total"] - v["success"], "clients": len(v["clients"])}
            for k, v in sorted(buckets.items(), key=lambda kv: -kv[1]["total"])
        ]

    @staticmethod
    def get_total_count(db: Session, days: Optional[int] = None, event: Optional[str] = None) -> int:
        q = db.query(func.coalesce(func.sum(TokenUsage.count), 0))
        if days:
            q = q.filter(TokenUsage.used_at >= local_now() - timedelta(days=days))
        if event:
            q = q.filter(TokenUsage.event == event)
        return int(q.scalar() or 0)

    @staticmethod
    def recent(db: Session, limit: int = 50) -> List[TokenUsage]:
        return db.query(TokenUsage).order_by(TokenUsage.used_at.desc()).limit(limit).all()

    @staticmethod
    def delete_by_service_id(db: Session, service_id: str) -> int:
        deleted = db.query(TokenUsage).filter(TokenUsage.service_id == _uuid(service_id)).delete(synchronize_session=False)
        db.commit()
        return deleted

    @staticmethod
    def delete_older_than(db: Session, cutoff: datetime) -> int:
        deleted = db.query(TokenUsage).filter(TokenUsage.used_at < cutoff).delete(synchronize_session=False)
        db.commit()
        return deleted


# ==================== Console users ====================

class OwnerSlotTaken(Exception):
    """First-time setup lost the race: another request created the owner first."""


class AdminSessionCRUD:

    @staticmethod
    def create(db: Session, *, session_id: str, user_id, created_at: datetime, expires_at: datetime) -> AdminSession:
        row = AdminSession(id=session_id, user_id=_uuid(user_id), created_at=created_at, expires_at=expires_at)
        db.add(row)
        db.commit()
        return row

    @staticmethod
    def get(db: Session, session_id: str) -> Optional[AdminSession]:
        if not session_id:
            return None
        return db.query(AdminSession).filter(AdminSession.id == session_id).first()

    @staticmethod
    def delete(db: Session, session_id: str) -> int:
        deleted = db.query(AdminSession).filter(AdminSession.id == session_id).delete(synchronize_session=False)
        db.commit()
        return deleted

    @staticmethod
    def delete_for_user(db: Session, user_id) -> int:
        deleted = db.query(AdminSession).filter(AdminSession.user_id == _uuid(user_id)).delete(
            synchronize_session=False)
        db.commit()
        return deleted

    @staticmethod
    def delete_expired(db: Session) -> int:
        deleted = db.query(AdminSession).filter(AdminSession.expires_at < utc_now()).delete(synchronize_session=False)
        db.commit()
        return deleted


class AdminUserCRUD:

    @staticmethod
    def get_by_id(db: Session, user_id: str) -> Optional[AdminUser]:
        uid = _uuid(user_id)
        if uid is None:
            return None
        return db.query(AdminUser).filter(AdminUser.id == uid).first()

    @staticmethod
    def get_by_email(db: Session, email: str) -> Optional[AdminUser]:
        return db.query(AdminUser).filter(func.lower(AdminUser.email) == (email or "").lower()).first()

    @staticmethod
    def get_by_provider(db: Session, provider: str, sub: str) -> Optional[AdminUser]:
        return db.query(AdminUser).filter(
            AdminUser.auth_provider == provider, AdminUser.provider_sub == sub,
        ).first()

    @staticmethod
    def get_all(db: Session, include_inactive: bool = False) -> List[AdminUser]:
        q = db.query(AdminUser)
        if not include_inactive:
            q = q.filter(AdminUser.is_active.is_(True))
        return q.order_by(AdminUser.created_at).all()

    @staticmethod
    def get_count(db: Session, include_inactive: bool = False) -> int:
        q = db.query(AdminUser)
        if not include_inactive:
            q = q.filter(AdminUser.is_active.is_(True))
        return q.count()

    @staticmethod
    def create(db: Session, *, email: str, username: str, password_hash: Optional[str],
               auth_provider: str = "local", provider_sub: Optional[str] = None,
               owner: bool = False) -> AdminUser:
        """``owner=True`` takes the single owner slot; raises OwnerSlotTaken if another account already has it."""
        user = AdminUser(
            email=email, username=username, password_hash=password_hash,
            auth_provider=auth_provider, provider_sub=provider_sub, is_active=True,
            password_changed_at=local_now() if password_hash else None,
            owner_slot=1 if owner else None,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if owner and db.query(AdminUser).filter(AdminUser.owner_slot == 1).first() is not None:
                raise OwnerSlotTaken("The owner account already exists")
            raise ValueError(f"Email '{email}' already exists")
        db.refresh(user)
        return user

    @staticmethod
    def set_password(db: Session, user: AdminUser, password_hash: str) -> AdminUser:
        user.password_hash = password_hash
        user.password_changed_at = local_now()
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def link_provider(db: Session, user: AdminUser, provider: str, sub: str) -> AdminUser:
        user.auth_provider = provider
        user.provider_sub = sub
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def touch_login(db: Session, user: AdminUser) -> None:
        user.last_login = local_now()
        db.commit()

    @staticmethod
    def update_profile(db: Session, user: AdminUser, *, username: str) -> AdminUser:
        user.username = username
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def set_active(db: Session, user: AdminUser, is_active: bool) -> AdminUser:
        user.is_active = is_active
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def delete(db: Session, user_id: str) -> bool:
        user = AdminUserCRUD.get_by_id(db, user_id)
        if not user:
            return False
        db.delete(user)
        db.commit()
        return True


# ==================== OAuth ====================

class OAuthSigningKeyCRUD:

    @staticmethod
    def get_active(db: Session) -> Optional[OAuthSigningKey]:
        return (db.query(OAuthSigningKey).filter(OAuthSigningKey.is_active.is_(True))
                .order_by(OAuthSigningKey.created_at.desc()).first())

    @staticmethod
    def get_by_kid(db: Session, kid: str) -> Optional[OAuthSigningKey]:
        return db.query(OAuthSigningKey).filter(OAuthSigningKey.kid == kid).first()

    @staticmethod
    def list_all(db: Session) -> List[OAuthSigningKey]:
        return db.query(OAuthSigningKey).order_by(OAuthSigningKey.created_at.desc()).all()

    @staticmethod
    def get_pending(db: Session) -> Optional[OAuthSigningKey]:
        """The key a rotation published that does not sign yet (at most one is kept)."""
        return (db.query(OAuthSigningKey)
                .filter(OAuthSigningKey.is_active.is_(False), OAuthSigningKey.rotated_at.is_(None),
                        OAuthSigningKey.revoked_at.is_(None))
                .order_by(OAuthSigningKey.activates_at.asc()).first())

    @staticmethod
    def create(db: Session, *, kid: str, alg: str, public_jwk: str, private_pem_enc: str,
               make_active: bool = True, activates_at: Optional[datetime] = None) -> OAuthSigningKey:
        """``make_active`` retires the active key and signs from now; otherwise the key is published only and
        starts signing at ``activates_at`` (see activate)."""
        if make_active:
            OAuthSigningKeyCRUD._retire_active(db)
        key = OAuthSigningKey(kid=kid, alg=alg, public_jwk=public_jwk, private_pem_enc=private_pem_enc,
                              is_active=make_active, activates_at=None if make_active else activates_at)
        db.add(key)
        db.commit()
        db.refresh(key)
        return key

    @staticmethod
    def _retire_active(db: Session, now: Optional[datetime] = None) -> None:
        for old in db.query(OAuthSigningKey).filter(OAuthSigningKey.is_active.is_(True)).all():
            old.is_active = False
            old.rotated_at = old.rotated_at or now or local_now()

    @staticmethod
    def activate(db: Session, kid: str) -> Optional[OAuthSigningKey]:
        """Make a published (pending) key the signer and retire the one it replaces, in one commit."""
        key = OAuthSigningKeyCRUD.get_by_kid(db, kid)
        if key is None or key.revoked_at is not None or key.rotated_at is not None:
            return None
        if not key.is_active:
            now = local_now()
            OAuthSigningKeyCRUD._retire_active(db, now)
            key.is_active = True
            key.activates_at = now if key.activates_at is None or key.activates_at > now else key.activates_at
            db.commit()
            db.refresh(key)
        return key

    @staticmethod
    def note_signed(db: Session, kid: str, expires_at: datetime) -> None:
        """Raise the key's signed_until to ``expires_at``. One conditional UPDATE, left for the caller's commit
        (it goes in with the token record): concurrent issuers can only raise it, never lower it."""
        db.query(OAuthSigningKey).filter(
            OAuthSigningKey.kid == kid,
            or_(OAuthSigningKey.signed_until.is_(None), OAuthSigningKey.signed_until < expires_at),
        ).update({OAuthSigningKey.signed_until: expires_at}, synchronize_session=False)

    @staticmethod
    def revoke(db: Session, key: OAuthSigningKey, *, token_window: tuple) -> int:
        """Emergency revocation: the key stops signing and leaves the JWKS, its private key is wiped, and every
        unexpired token record it signed is revoked (reason ``key_revoked``, so the revocation feed carries them);
        one commit. Returns how many tokens were revoked."""
        now = local_now()
        key.revoked_at = now
        key.is_active = False
        key.rotated_at = key.rotated_at or now
        key.private_pem_enc = ""
        count = 0
        for token in OAuthTokenCRUD.live_signed_by(db, key.kid, *token_window, kinds=None).all():
            token.revoked_at = now
            token.revoke_reason = "key_revoked"
            count += 1
        db.commit()
        db.refresh(key)
        return count

    @staticmethod
    def delete(db: Session, kid: str) -> bool:
        key = OAuthSigningKeyCRUD.get_by_kid(db, kid)
        if not key:
            return False
        db.delete(key)
        db.commit()
        return True


class EncryptedColumnCRUD:
    """Every column that holds a value encrypted with ENCRYPTION_KEY (src/utils/crypto.py), for the key rotation
    command. A new encrypted column must be listed here (tests/test_encryption_rotation.py checks the models)."""

    COLUMNS = {
        "oauth_signing_keys.private_pem_enc": (OAuthSigningKey, "kid", "private_pem_enc"),
        "alert_channels.url_encrypted": (AlertChannel, "id", "url_encrypted"),
        "alert_channels.secret_encrypted": (AlertChannel, "id", "secret_encrypted"),
        "services.auth_token_encrypted": (Service, "id", "auth_token_encrypted"),
        "managed_mcp_processes.env_vars_encrypted": (ManagedMcpProcess, "id", "env_vars_encrypted"),
    }

    @staticmethod
    def values(db: Session, name: str) -> List[tuple]:
        """(primary key, ciphertext) of every non-empty value in the column."""
        model, pk, column = EncryptedColumnCRUD.COLUMNS[name]
        col = getattr(model, column)
        rows = db.query(getattr(model, pk), col).filter(col.isnot(None), col != "").all()
        db.rollback()  # read-only: end the transaction so a running server is not held up (SQLite)
        return [(r[0], r[1]) for r in rows]

    @staticmethod
    def replace(db: Session, name: str, key, old: str, new: str) -> bool:
        """Swap ``old`` for ``new`` only if the row still holds ``old`` (a concurrent edit wins); commits."""
        model, pk, column = EncryptedColumnCRUD.COLUMNS[name]
        updated = db.query(model).filter(getattr(model, pk) == key, getattr(model, column) == old).update(
            {getattr(model, column): new}, synchronize_session=False)
        db.commit()
        return updated == 1


class OAuthClientCRUD:

    @staticmethod
    def get(db: Session, client_id: str) -> Optional[OAuthClient]:
        return db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first()

    @staticmethod
    def list_all(db: Session, status: str = "all", include_system: bool = False) -> List[OAuthClient]:
        q = db.query(OAuthClient)
        if not include_system:
            q = q.filter(OAuthClient.created_via != "system")
        if status == "pending":
            q = q.filter(OAuthClient.is_approved.is_(False), OAuthClient.is_active.is_(True))
        elif status == "approved":
            q = q.filter(OAuthClient.is_approved.is_(True), OAuthClient.is_active.is_(True))
        elif status == "revoked":
            q = q.filter(OAuthClient.is_active.is_(False))
        return q.order_by(OAuthClient.created_at.desc()).all()

    @staticmethod
    def create(db: Session, **fields) -> OAuthClient:
        client = OAuthClient(**fields)
        db.add(client)
        db.commit()
        db.refresh(client)
        return client

    @staticmethod
    def save(db: Session, client: OAuthClient) -> OAuthClient:
        db.commit()
        db.refresh(client)
        return client

    @staticmethod
    def delete(db: Session, client_id: str) -> bool:
        client = OAuthClientCRUD.get(db, client_id)
        if not client:
            return False
        db.delete(client)
        db.commit()
        return True

    @staticmethod
    def touch(db: Session, client: OAuthClient) -> None:
        client.last_used_at = local_now()
        db.commit()

    @staticmethod
    def mark_feed_polled(db: Session, client: OAuthClient, min_interval: timedelta = timedelta(seconds=30)) -> None:
        """Record a revocation-feed poll. Verifiers poll every few seconds: write at most once per
        ``min_interval``."""
        now = local_now()
        if client.revocation_polled_at is None or now - client.revocation_polled_at >= min_interval:
            client.revocation_polled_at = now
            db.commit()

    @staticmethod
    def mark_policy_polled(db: Session, client: OAuthClient, features: Optional[str] = None,
                           min_interval: timedelta = timedelta(seconds=30)) -> None:
        """Record a tool-policy-feed poll (#33), at most once per ``min_interval`` like mark_feed_polled, and what
        the server's middleware said it enforces (``features``, #37). A change of features is written at once: the
        console must not keep saying "enforced" after a server went back to a middleware that ignores rules."""
        now = local_now()
        changed = client.policy_features != features
        if changed:
            client.policy_features = features
        if changed or client.policy_polled_at is None or now - client.policy_polled_at >= min_interval:
            client.policy_polled_at = now
            db.commit()

    @staticmethod
    def list_resource_servers(db: Session, audience: str) -> List[OAuthClient]:
        """Active console-registered confidential clients bound to ``audience`` as its resource server."""
        return db.query(OAuthClient).filter(
            OAuthClient.resource_audience == audience, OAuthClient.is_active.is_(True),
            OAuthClient.created_via == "manual", OAuthClient.token_endpoint_auth_method != "none",
        ).order_by(OAuthClient.created_at).all()

    @staticmethod
    def upsert_metadata_client(db: Session, client_id: str, fields: dict, *, is_approved: bool) -> tuple:
        """Create or refresh the row of a client identified by its metadata document (created_via = cimd) from
        the document's validated ``fields``. A new row takes ``is_approved``; an existing one keeps its approval
        and active state (a client the owner revoked stays revoked whatever its document says).

        Returns (client, changed) where ``changed`` lists the fields whose stored value differed."""
        now = local_now()
        client = OAuthClientCRUD.get(db, client_id)
        if client is None:
            client = OAuthClient(client_id=client_id, created_via="cimd", is_approved=is_approved, is_active=True,
                                 metadata_fetched_at=now, **fields)
            db.add(client)
            try:
                db.commit()
                db.refresh(client)
                return client, []
            except IntegrityError:  # created concurrently by another request: refresh that row instead
                db.rollback()
                client = OAuthClientCRUD.get(db, client_id)
                if client is None:
                    raise
        changed = [name for name, value in fields.items() if getattr(client, name) != value]
        for name in changed:
            setattr(client, name, fields[name])
        client.metadata_fetched_at = now
        db.commit()
        db.refresh(client)
        return client, changed

    @staticmethod
    def delete_unused_dcr(db: Session, older_than: timedelta) -> int:
        """Delete clients nobody registered by hand that never obtained a token (no last use, no token record)
        and were created before ``older_than`` ago: dynamically registered ones, and active clients first seen
        through their metadata document (a revoked one is kept: it is how the owner blocks that URL). Their
        pending requests, codes and consents go with them."""
        has_tokens = db.query(OAuthToken.jti).filter(OAuthToken.client_id == OAuthClient.client_id).exists()
        unregistered = or_(OAuthClient.created_via == "dcr",
                           (OAuthClient.created_via == "cimd") & OAuthClient.is_active.is_(True))
        stale = db.query(OAuthClient).filter(
            unregistered, OAuthClient.last_used_at.is_(None),
            OAuthClient.created_at < local_now() - older_than, ~has_tokens,
        ).all()
        for client in stale:
            db.delete(client)
        db.commit()
        return len(stale)


class OAuthAuthRequestCRUD:

    @staticmethod
    def create(db: Session, **fields) -> OAuthAuthorizationRequest:
        req = OAuthAuthorizationRequest(**fields)
        db.add(req)
        db.commit()
        db.refresh(req)
        return req

    @staticmethod
    def get(db: Session, request_id: str) -> Optional[OAuthAuthorizationRequest]:
        return (db.query(OAuthAuthorizationRequest).options(joinedload(OAuthAuthorizationRequest.client))
                .filter(OAuthAuthorizationRequest.id == request_id).first())

    @staticmethod
    def mark_decided(db: Session, req: OAuthAuthorizationRequest) -> None:
        req.decided_at = local_now()
        db.commit()

    @staticmethod
    def delete_expired(db: Session) -> int:
        deleted = db.query(OAuthAuthorizationRequest).filter(
            OAuthAuthorizationRequest.expires_at < local_now()
        ).delete(synchronize_session=False)
        db.commit()
        return deleted


class OAuthCodeCRUD:

    @staticmethod
    def create(db: Session, **fields) -> OAuthAuthorizationCode:
        code = OAuthAuthorizationCode(**fields)
        db.add(code)
        db.commit()
        return code

    @staticmethod
    def get_by_hash(db: Session, code_hash: str) -> Optional[OAuthAuthorizationCode]:
        return (db.query(OAuthAuthorizationCode).options(joinedload(OAuthAuthorizationCode.user))
                .filter(OAuthAuthorizationCode.code_hash == code_hash).first())

    @staticmethod
    def claim(db: Session, code_hash: str) -> bool:
        """Mark a code used unless something already has: a conditional UPDATE (``WHERE used_at IS NULL``), so of
        two concurrent redemptions exactly one gets True. Not committed: the winner commits once the tokens it
        issues are in place (OAuthTokenCRUD.commit_grant), so a loser that waited on the row lock and then
        revokes the family sees those tokens."""
        claimed = db.query(OAuthAuthorizationCode).filter(
            OAuthAuthorizationCode.code_hash == code_hash, OAuthAuthorizationCode.used_at.is_(None),
        ).update({OAuthAuthorizationCode.used_at: local_now()}, synchronize_session=False)
        return claimed == 1

    @staticmethod
    def delete_expired(db: Session) -> int:
        deleted = db.query(OAuthAuthorizationCode).filter(
            OAuthAuthorizationCode.expires_at < local_now() - timedelta(hours=1)
        ).delete(synchronize_session=False)
        db.commit()
        return deleted


class OAuthScopeCRUD:

    @staticmethod
    def list_all(db: Session) -> List[OAuthScope]:
        return db.query(OAuthScope).order_by(OAuthScope.name).all()

    @staticmethod
    def get(db: Session, name: str) -> Optional[OAuthScope]:
        return db.query(OAuthScope).filter(OAuthScope.name == name).first()

    @staticmethod
    def upsert(db: Session, *, name: str, description: Optional[str], is_default: bool,
               title=_UNSET) -> OAuthScope:
        scope = OAuthScopeCRUD.get(db, name)
        if scope is None:
            scope = OAuthScope(name=name)
            db.add(scope)
        scope.description = description
        scope.is_default = is_default
        if title is not _UNSET:
            scope.title = title
        db.commit()
        db.refresh(scope)
        return scope

    @staticmethod
    def delete(db: Session, name: str) -> bool:
        """Delete a global scope and, in the same transaction, the tools' memberships of it (#37)."""
        scope = OAuthScopeCRUD.get(db, name)
        if not scope:
            return False
        db.query(ToolScope).filter(ToolScope.scope_name == name, ToolScope.scope_service_id.is_(None)).delete(
            synchronize_session=False)
        db.delete(scope)
        db.commit()
        return True


class ServiceScopeCRUD:
    """Scopes declared by a single MCP server (see ServiceScope)."""

    @staticmethod
    def list_for_service(db: Session, service_id) -> List[ServiceScope]:
        return (db.query(ServiceScope).filter(ServiceScope.service_id == _uuid(service_id))
                .order_by(ServiceScope.name).all())

    @staticmethod
    def list_all(db: Session) -> List[ServiceScope]:
        return db.query(ServiceScope).order_by(ServiceScope.name).all()

    @staticmethod
    def get(db: Session, service_id, name: str) -> Optional[ServiceScope]:
        return db.query(ServiceScope).filter(
            ServiceScope.service_id == _uuid(service_id), ServiceScope.name == name,
        ).first()

    @staticmethod
    def names_in_use(db: Session, name: str) -> int:
        """How many services declare ``name`` (used to keep global and service names disjoint)."""
        return db.query(ServiceScope).filter(ServiceScope.name == name).count()

    @staticmethod
    def upsert(db: Session, service_id, *, name: str, description: Optional[str], is_default: bool,
               title=_UNSET) -> ServiceScope:
        scope = ServiceScopeCRUD.get(db, service_id, name)
        if scope is None:
            scope = ServiceScope(service_id=_uuid(service_id), name=name)
            db.add(scope)
        scope.description = description
        scope.is_default = bool(is_default)
        if title is not _UNSET:
            scope.title = title
        db.commit()
        db.refresh(scope)
        return scope

    @staticmethod
    def delete(db: Session, service_id, name: str) -> bool:
        """Delete a server's own scope and, in the same transaction, its tools' memberships of it (#37)."""
        scope = ServiceScopeCRUD.get(db, service_id, name)
        if scope is None:
            return False
        db.query(ToolScope).filter(ToolScope.scope_name == name,
                                   ToolScope.scope_service_id == _uuid(service_id)).delete(synchronize_session=False)
        db.delete(scope)
        db.commit()
        return True


class OAuthTokenCRUD:

    @staticmethod
    def create(db: Session, commit: bool = True, **fields) -> OAuthToken:
        """Record an issued token. ``commit=False`` only flushes, for a grant that commits its tokens together
        with the claim on the code / refresh token they were exchanged for (commit_grant)."""
        if fields.get("client_id") and not fields.get("client_name_snapshot"):
            client = db.query(OAuthClient).filter(OAuthClient.client_id == fields["client_id"]).first()
            if client:
                fields["client_name_snapshot"] = client.client_name
        token = OAuthToken(**fields)
        db.add(token)
        if not commit:
            db.flush()
            return token
        db.commit()
        db.refresh(token)
        return token

    @staticmethod
    def commit_grant(db: Session) -> None:
        """Commit a redemption: the claim (OAuthCodeCRUD.claim / rotate) and the tokens issued for it."""
        db.commit()

    @staticmethod
    def get(db: Session, jti: str) -> Optional[OAuthToken]:
        return (db.query(OAuthToken)
                .options(joinedload(OAuthToken.client), joinedload(OAuthToken.user), joinedload(OAuthToken.service))
                .filter(OAuthToken.jti == jti).first())

    @staticmethod
    def list_all(
        db: Session, *, kind: Optional[str] = None, client_id: Optional[str] = None,
        service_id: Optional[str] = None, user_id: Optional[str] = None,
        include_inactive: bool = False, limit: int = 200,
    ) -> List[OAuthToken]:
        q = (db.query(OAuthToken)
             .options(joinedload(OAuthToken.client), joinedload(OAuthToken.user), joinedload(OAuthToken.service)))
        if kind:
            q = q.filter(OAuthToken.kind == kind)
        if client_id:
            q = q.filter(OAuthToken.client_id == client_id)
        if service_id:
            q = q.filter(OAuthToken.service_id == _uuid(service_id))
        if user_id:
            q = q.filter(OAuthToken.user_id == _uuid(user_id))
        if not include_inactive:
            q = q.filter(OAuthToken.revoked_at.is_(None), OAuthToken.expires_at >= local_now())
        return q.order_by(OAuthToken.issued_at.desc()).limit(limit).all()

    @staticmethod
    def latest_access(db: Session, *, user_id, client_id: str, audience: Optional[str]) -> Optional[OAuthToken]:
        """The newest access token a user obtained through a client for an audience, revoked or expired included:
        what the user agreed to last time (the consent page marks what a new request adds, #37)."""
        if user_id is None:
            return None
        q = db.query(OAuthToken).filter(OAuthToken.kind == "access", OAuthToken.user_id == _uuid(user_id),
                                        OAuthToken.client_id == client_id)
        q = q.filter(OAuthToken.audience == audience) if audience else q.filter(OAuthToken.audience.is_(None))
        return q.order_by(OAuthToken.issued_at.desc()).first()

    @staticmethod
    def list_revoked_unexpired(db: Session, *, since: Optional[datetime] = None,
                               kinds: tuple = ("access", "pat"), audience: Optional[str] = None) -> List[OAuthToken]:
        """Revoked tokens an offline verifier would otherwise still accept: revoked, not yet expired.
        Bounded by the access-token lifetime, so the feed never grows without limit. ``audience`` limits it to
        the tokens of one server."""
        q = db.query(OAuthToken).filter(
            OAuthToken.revoked_at.isnot(None), OAuthToken.expires_at >= local_now(), OAuthToken.kind.in_(kinds),
            # a refresh token rotated away in the normal course of things is not a revocation
            or_(OAuthToken.kind != "refresh", OAuthToken.revoke_reason.is_(None),
                OAuthToken.revoke_reason != "rotated"),
        )
        if audience is not None:
            q = q.filter(OAuthToken.audience == audience)
        if since is not None:
            q = q.filter(OAuthToken.revoked_at >= since)
        return q.order_by(OAuthToken.revoked_at.asc()).all()

    @staticmethod
    def any_live_issued_between(db: Session, start: datetime, end: datetime,
                                kinds: tuple = ("access", "pat")) -> bool:
        """Is any recorded, unrevoked, unexpired token of ``kinds`` issued within [start, end]?"""
        return db.query(OAuthToken.jti).filter(
            OAuthToken.kind.in_(kinds), OAuthToken.revoked_at.is_(None), OAuthToken.expires_at >= local_now(),
            OAuthToken.issued_at >= start, OAuthToken.issued_at <= end,
        ).first() is not None

    @staticmethod
    def live_signed_by(db: Session, kid: str, start: datetime, end: datetime, kinds: Optional[tuple] = ("access", "pat")):
        """Query of the recorded, unrevoked, unexpired tokens signed by ``kid``: those that record it, plus those
        from before #30 (no kid) issued while it was the signer, [start, end]. ``kinds=None``: every kind."""
        q = db.query(OAuthToken).filter(
            OAuthToken.revoked_at.is_(None), OAuthToken.expires_at >= local_now(),
            or_(OAuthToken.kid == kid,
                (OAuthToken.kid.is_(None)) & (OAuthToken.issued_at >= start) & (OAuthToken.issued_at <= end)),
        )
        return q.filter(OAuthToken.kind.in_(kinds)) if kinds else q

    @staticmethod
    def any_live_signed_by(db: Session, kid: str, start: datetime, end: datetime,
                           kinds: Optional[tuple] = ("access", "pat")) -> bool:
        return OAuthTokenCRUD.live_signed_by(db, kid, start, end, kinds).with_entities(OAuthToken.jti).first() \
            is not None

    @staticmethod
    def count_live_signed_by(db: Session, kid: str, start: datetime, end: datetime,
                             kinds: Optional[tuple] = None) -> int:
        return OAuthTokenCRUD.live_signed_by(db, kid, start, end, kinds).count()

    @staticmethod
    def apply_usage(db: Session, token: OAuthToken, *, count: int, last_seen: Optional[datetime]) -> OAuthToken:
        """Fold a batch of verifications an MCP server reported into the token's counters."""
        token.use_count = (token.use_count or 0) + max(1, int(count))
        if last_seen is not None and (token.last_used_at is None or last_seen > token.last_used_at):
            token.last_used_at = last_seen
        db.commit()
        db.refresh(token)
        return token

    @staticmethod
    def revoke(db: Session, token: OAuthToken, reason: str = "revoked") -> OAuthToken:
        if token.revoked_at is None:
            token.revoked_at = local_now()
            token.revoke_reason = reason
            db.commit()
        return token

    @staticmethod
    def rotate(db: Session, jti: str) -> bool:
        """Revoke a refresh token as rotated unless it already is revoked: a conditional UPDATE
        (``WHERE revoked_at IS NULL``), so of two concurrent refreshes with the same token exactly one gets True.
        Not committed (see OAuthCodeCRUD.claim)."""
        rotated = db.query(OAuthToken).filter(OAuthToken.jti == jti, OAuthToken.revoked_at.is_(None)).update(
            {OAuthToken.revoked_at: local_now(), OAuthToken.revoke_reason: "rotated"}, synchronize_session=False)
        return rotated == 1

    @staticmethod
    def revoke_family(db: Session, parent_jti: str, reason: str) -> int:
        """Revoke every still-valid token on the same grant chain (same parent_jti)."""
        now = local_now()
        count = 0
        for t in db.query(OAuthToken).filter(
            or_(OAuthToken.parent_jti == parent_jti, OAuthToken.jti == parent_jti),
            OAuthToken.revoked_at.is_(None),
        ).all():
            t.revoked_at = now
            t.revoke_reason = reason
            count += 1
        db.commit()
        return count

    @staticmethod
    def revoke_by_client(db: Session, client_id: str, reason: str = "client_revoked") -> int:
        now = local_now()
        count = 0
        for t in db.query(OAuthToken).filter(
            OAuthToken.client_id == client_id, OAuthToken.revoked_at.is_(None),
        ).all():
            t.revoked_at = now
            t.revoke_reason = reason
            count += 1
        db.commit()
        return count

    @staticmethod
    def touch(db: Session, token: OAuthToken, ip: Optional[str]) -> None:
        token.last_used_at = local_now()
        token.last_used_ip = ip
        token.use_count = (token.use_count or 0) + 1
        db.commit()

    @staticmethod
    def list_by_jtis(db: Session, jtis) -> List[OAuthToken]:
        return (db.query(OAuthToken).options(joinedload(OAuthToken.client))
                .filter(OAuthToken.jti.in_(list(jtis))).all())

    @staticmethod
    def delete_expired(db: Session, grace: timedelta = timedelta(days=7)) -> int:
        deleted = db.query(OAuthToken).filter(
            OAuthToken.expires_at < local_now() - grace
        ).delete(synchronize_session=False)
        db.commit()
        return deleted

    @staticmethod
    def count_active(db: Session, kind: Optional[str] = None) -> int:
        q = db.query(OAuthToken).filter(OAuthToken.revoked_at.is_(None), OAuthToken.expires_at >= local_now())
        if kind:
            q = q.filter(OAuthToken.kind == kind)
        return q.count()


class OAuthConsentCRUD:

    @staticmethod
    def get(db: Session, user_id, client_id: str, audience: Optional[str]) -> Optional[OAuthConsent]:
        return db.query(OAuthConsent).filter(
            OAuthConsent.user_id == _uuid(user_id),
            OAuthConsent.client_id == client_id,
            OAuthConsent.audience == audience,
        ).first()

    @staticmethod
    def upsert(db: Session, user_id, client_id: str, audience: Optional[str], scope: str) -> OAuthConsent:
        consent = OAuthConsentCRUD.get(db, user_id, client_id, audience)
        if consent is None:
            consent = OAuthConsent(user_id=_uuid(user_id), client_id=client_id, audience=audience)
            db.add(consent)
        merged = set((consent.scope or "").split()) | set((scope or "").split())
        consent.scope = " ".join(sorted(merged))
        consent.granted_at = local_now()
        db.commit()
        db.refresh(consent)
        return consent

    @staticmethod
    def list_for_user(db: Session, user_id) -> List[OAuthConsent]:
        return (db.query(OAuthConsent).options(joinedload(OAuthConsent.client))
                .filter(OAuthConsent.user_id == _uuid(user_id))
                .order_by(OAuthConsent.granted_at.desc()).all())

    @staticmethod
    def delete(db: Session, consent_id: str, user_id) -> Optional[dict]:
        """Forget one remembered consent. Scoped to its owner: another user's consent id reads as absent.

        Returns a snapshot (``to_dict``) taken before the row is deleted, so callers can audit what was forgotten.
        """
        consent = db.query(OAuthConsent).filter(
            OAuthConsent.id == _uuid(consent_id),
            OAuthConsent.user_id == _uuid(user_id),
        ).first()
        if not consent:
            return None
        snapshot = consent.to_dict()
        db.delete(consent)
        db.commit()
        return snapshot

    @staticmethod
    def delete_for_client(db: Session, client_id: str) -> int:
        """Forget every remembered consent of one client (all users), e.g. after its metadata changed."""
        deleted = db.query(OAuthConsent).filter(OAuthConsent.client_id == client_id).delete(synchronize_session=False)
        db.commit()
        return deleted


# ==================== Managed / BYO MCP ====================

class ManagedMcpProcessCRUD:
    """Encryption boundary: create / update_env_vars accept plaintext env_vars and encrypt them before storing;
    decryption happens only in ManagedMcpProcess.get_env_vars() (used by the orchestrator to start containers)."""

    @staticmethod
    def _encrypt_env_vars(env_vars):
        if not env_vars:
            return None
        from src.utils.crypto import encrypt_token
        return encrypt_token(json.dumps(env_vars))

    @staticmethod
    def create(
        db: Session, name: str, catalog_id: str, docker_image: str, image_args: Optional[str] = None,
        image_command: Optional[list] = None, env_vars: Optional[dict] = None,
        port: Optional[int] = None, created_by: Optional[str] = None,
    ) -> ManagedMcpProcess:
        process = ManagedMcpProcess(
            name=name, catalog_id=catalog_id, docker_image=docker_image, image_args=image_args,
            image_command=json.dumps(image_command) if image_command else None,
            env_vars_encrypted=ManagedMcpProcessCRUD._encrypt_env_vars(env_vars),
            port=port, auto_port=(port is None), desired_state="stopped", actual_state="unknown",
            created_by=_uuid(created_by),
        )
        db.add(process)
        db.commit()
        db.refresh(process)
        return process

    @staticmethod
    def get_by_id(db: Session, process_id: str) -> Optional[ManagedMcpProcess]:
        pid = _uuid(process_id)
        if pid is None:
            return None
        return db.query(ManagedMcpProcess).filter(ManagedMcpProcess.id == pid).first()

    @staticmethod
    def get_by_name(db: Session, name: str) -> Optional[ManagedMcpProcess]:
        return db.query(ManagedMcpProcess).filter(ManagedMcpProcess.name == name).first()

    @staticmethod
    def list_all(db: Session, catalog_id: Optional[str] = None, desired_state: Optional[str] = None,
                 actual_state: Optional[str] = None) -> List[ManagedMcpProcess]:
        query = db.query(ManagedMcpProcess)
        if catalog_id:
            query = query.filter(ManagedMcpProcess.catalog_id == catalog_id)
        if desired_state:
            query = query.filter(ManagedMcpProcess.desired_state == desired_state)
        if actual_state:
            query = query.filter(ManagedMcpProcess.actual_state == actual_state)
        return query.order_by(ManagedMcpProcess.name).all()

    @staticmethod
    def update_env_vars(db: Session, process_id: str, env_vars: Optional[dict]) -> Optional[ManagedMcpProcess]:
        process = ManagedMcpProcessCRUD.get_by_id(db, process_id)
        if not process:
            return None
        process.env_vars_encrypted = ManagedMcpProcessCRUD._encrypt_env_vars(env_vars)
        db.commit()
        db.refresh(process)
        return process

    @staticmethod
    def update_image_args(db: Session, process_id: str, image_args: str) -> None:
        ManagedMcpProcessCRUD.get_by_id(db, process_id).image_args = image_args
        db.commit()

    @staticmethod
    def update_state(
        db: Session, process_id: str, actual_state: Optional[str] = None, container_id: Optional[str] = None,
        bridge_container_id: Optional[str] = None, port: Optional[int] = None,
        last_error: Optional[str] = None, service_id: Optional[str] = None,
    ) -> Optional[ManagedMcpProcess]:
        """None = leave unchanged; pass an empty string to clear container_id / bridge_container_id / last_error;
        pass 0 to clear port."""
        process = ManagedMcpProcessCRUD.get_by_id(db, process_id)
        if not process:
            return None
        if actual_state is not None:
            process.actual_state = actual_state
        if container_id is not None:
            process.container_id = container_id or None
        if bridge_container_id is not None:
            process.bridge_container_id = bridge_container_id or None
        if port is not None:
            process.port = port if port > 0 else None
        if last_error is not None:
            process.last_error = last_error or None
        if service_id is not None:
            process.service_id = _uuid(service_id) if service_id else None
        db.commit()
        db.refresh(process)
        return process

    @staticmethod
    def set_desired_state(db: Session, process_id: str, desired_state: str) -> Optional[ManagedMcpProcess]:
        if desired_state not in ("running", "stopped"):
            raise ValueError(f"Invalid desired_state: {desired_state}")
        process = ManagedMcpProcessCRUD.get_by_id(db, process_id)
        if not process:
            return None
        process.desired_state = desired_state
        db.commit()
        db.refresh(process)
        return process

    @staticmethod
    def delete(db: Session, process_id: str) -> bool:
        process = ManagedMcpProcessCRUD.get_by_id(db, process_id)
        if not process:
            return False
        db.delete(process)
        db.commit()
        return True


class UserMcpDefinitionCRUD:

    @staticmethod
    def create(
        db: Session, name: str, command: str, args: Optional[list] = None, container_port: int = 8000,
        env_schema: Optional[list] = None, description: Optional[str] = None,
        created_by_id: Optional[str] = None,
    ) -> UserMcpDefinition:
        obj = UserMcpDefinition(
            name=name, command=command, args_json=json.dumps(args or []), container_port=container_port,
            env_schema_json=json.dumps(env_schema or []), description=description,
            created_by_id=_uuid(created_by_id),
        )
        db.add(obj)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise ValueError(f"MCP definition '{name}' already exists")
        db.refresh(obj)
        return obj

    @staticmethod
    def get_by_id(db: Session, definition_id: str) -> Optional[UserMcpDefinition]:
        did = _uuid(definition_id)
        if did is None:
            return None
        return db.query(UserMcpDefinition).filter(UserMcpDefinition.id == did).first()

    @staticmethod
    def get_by_name(db: Session, name: str) -> Optional[UserMcpDefinition]:
        return db.query(UserMcpDefinition).filter(UserMcpDefinition.name == name).first()

    @staticmethod
    def list_all(db: Session) -> list:
        return db.query(UserMcpDefinition).order_by(UserMcpDefinition.created_at.desc()).all()

    @staticmethod
    def add_current_version(db: Session, definition: UserMcpDefinition, *, package_type: str, package_name: str,
                            version: str, as_of: str, published_at: Optional[str], actor: str) -> McpServerVersion:
        """Record the first version in use. ValueError when the server already has one (also when two requests race)."""
        now = local_now()
        row = McpServerVersion(definition_id=definition.id, package_type=package_type, package_name=package_name,
                               version=version, as_of=as_of, published_at=published_at, state=SERVER_VERSION_CURRENT,
                               found_at=now, applied_at=now, applied_by=actor)
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise ValueError("this server already has a pinned version")
        db.refresh(definition)
        return row

    @staticmethod
    def set_available_version(db: Session, definition: UserMcpDefinition, *, version: Optional[str], as_of: Optional[str] = None,
                              published_at: Optional[str] = None) -> Optional[McpServerVersion]:
        """Replace the version on offer; ``version=None``: there is none."""
        db.refresh(definition)
        current = definition.current_version
        for row in [v for v in definition.versions if v.state == SERVER_VERSION_AVAILABLE]:
            db.delete(row)
        if version is not None and version != current.version:    # it may have been applied while the index answered
            db.add(McpServerVersion(definition_id=definition.id, package_type=current.package_type,
                                    package_name=current.package_name, version=version, as_of=as_of,
                                    published_at=published_at, state=SERVER_VERSION_AVAILABLE, found_at=local_now()))
        db.commit()
        db.refresh(definition)
        return definition.available_version

    @staticmethod
    def switch_current_version(db: Session, definition: UserMcpDefinition, target: McpServerVersion, *, demote_to: str,
                               actor: str) -> Callable[[], None]:
        """``target`` becomes the version in use and the one in use gets the state ``demote_to``. Returns a function that
        undoes it. ValueError when another request switched first."""
        old_id, target_id = definition.current_version.id, target.id
        before = {"state": target.state, "applied_at": target.applied_at, "applied_by": target.applied_by}

        def move(row_id, state: str, values: dict) -> None:
            """Only from the state we saw: two requests must not both believe that they switched."""
            row = db.query(McpServerVersion).filter(McpServerVersion.id == row_id, McpServerVersion.state == state)
            if row.update(values) != 1:
                raise ValueError("the version changed meanwhile")

        def switch(first: tuple, second: tuple) -> None:
            try:
                move(*first)        # the one that stops being current goes first: only one row may be
                move(*second)
                db.commit()
            except (IntegrityError, ValueError) as e:
                db.rollback()
                raise ValueError("the version changed meanwhile") from e
            db.refresh(definition)

        switch((old_id, SERVER_VERSION_CURRENT, {"state": demote_to}),
               (target_id, before["state"], {"state": SERVER_VERSION_CURRENT, "applied_at": local_now(), "applied_by": actor}))

        def undo() -> None:
            db.rollback()           # whatever the failed start left open
            switch((target_id, SERVER_VERSION_CURRENT, before), (old_id, demote_to, {"state": SERVER_VERSION_CURRENT}))
        return undo

    @staticmethod
    def drop_replaced_versions(db: Session, definition: UserMcpDefinition) -> None:
        """Keep one version per state: one step back, one on offer."""
        keep = (definition.current_version, definition.available_version, definition.previous_version)
        for row in [v for v in definition.versions if v not in keep]:
            db.delete(row)
        db.commit()
        db.refresh(definition)

    @staticmethod
    def delete(db: Session, definition_id: str) -> bool:
        obj = UserMcpDefinitionCRUD.get_by_id(db, definition_id)
        if not obj:
            return False
        db.delete(obj)
        db.commit()
        return True


# ==================== Audit ====================

class AlertCRUD:
    """Alerts and what was changed on their rules (#45)."""

    @staticmethod
    def rules(db: Session) -> dict:
        return {row.rule: row for row in db.query(AlertRule)}

    @staticmethod
    def save_rule(db: Session, rule: str, *, enabled: bool, settings: dict, actor: str) -> AlertRule:
        row = db.merge(AlertRule(rule=rule, enabled=enabled, settings=json.dumps(settings), updated_at=local_now(),
                                 updated_by=actor))
        db.commit()
        return row

    @staticmethod
    def apply(db: Session, rule: str, found: dict, *, now: datetime, close_before: datetime,
              notify: tuple = ("opened", "closed")) -> tuple:
        """Make the rule's open alerts match ``found`` ({key: details}), in one transaction. One that is not found stays
        open until it was last seen at ``close_before`` or earlier. The channels that are on get a delivery for each
        change named in ``notify``. Returns (opened, closed)."""
        opened, closed, open_keys = [], [], set()
        for alert in db.query(Alert).filter(Alert.rule == rule, Alert.closed_at.is_(None)):
            open_keys.add(alert.key)
            if alert.key in found:
                alert.last_seen_at = now
                alert.details = json.dumps(found[alert.key], ensure_ascii=False)
            elif alert.last_seen_at <= close_before:
                alert.closed_at = now
                closed.append(alert)
        for key, details in found.items():
            if key not in open_keys:
                opened.append(Alert(rule=rule, key=key, details=json.dumps(details, ensure_ascii=False), opened_at=now,
                                    last_seen_at=now))
        db.add_all(opened)
        db.flush()
        changes = [(event, a) for event, alerts in (("opened", opened), ("closed", closed)) if event in notify
                   for a in alerts]
        if changes:
            channels = [i for i, in db.query(AlertChannel.id).filter(AlertChannel.enabled.is_(True))]
            db.add_all(AlertDelivery(channel_id=channel_id, alert_id=alert.id, event=event, created_at=now)
                       for channel_id in channels for event, alert in changes)
        db.commit()
        return opened, closed

    @staticmethod
    def search(db: Session, *, state: str, limit: int, offset: int) -> tuple:
        """([alerts], total), the latest opened first; ``state`` is open, closed or all."""
        q = db.query(Alert)
        if state != "all":
            q = q.filter(Alert.closed_at.is_(None) if state == "open" else Alert.closed_at.isnot(None))
        return q.order_by(Alert.opened_at.desc(), Alert.id).offset(offset).limit(limit).all(), q.count()

    @staticmethod
    def delete_closed_before(db: Session, cutoff: datetime) -> int:
        deleted = db.query(Alert).filter(Alert.closed_at < cutoff).delete(synchronize_session=False)
        db.commit()
        return deleted


class AlertChannelCRUD:
    """Where alerts are sent, and what is waiting to be sent (#45)."""

    MAX_WAITING = 100  # per channel and round

    @staticmethod
    def list_all(db: Session) -> List[AlertChannel]:
        return db.query(AlertChannel).order_by(AlertChannel.created_at, AlertChannel.id).all()

    @staticmethod
    def get(db: Session, channel_id: uuid.UUID) -> Optional[AlertChannel]:
        return db.query(AlertChannel).filter(AlertChannel.id == channel_id).first()

    @staticmethod
    def create(db: Session, **fields) -> AlertChannel:
        channel = AlertChannel(**fields)
        db.add(channel)
        db.commit()
        return channel

    @staticmethod
    def update(db: Session, channel: AlertChannel, fields: dict) -> AlertChannel:
        """Switching a channel off also drops what waits for it."""
        for name, value in fields.items():
            setattr(channel, name, value)
        if not channel.enabled:
            db.query(AlertDelivery).filter(AlertDelivery.channel_id == channel.id).delete(synchronize_session=False)
        db.commit()
        return channel

    @staticmethod
    def delete(db: Session, channel: AlertChannel) -> None:
        db.delete(channel)
        db.commit()

    @staticmethod
    def due(db: Session, now: datetime) -> list:
        """(channel, its oldest deliveries) for each channel that is on, not backing off and has some."""
        result = []
        for channel in db.query(AlertChannel).filter(
                AlertChannel.enabled.is_(True), or_(AlertChannel.retry_at.is_(None), AlertChannel.retry_at <= now)):
            waiting = db.query(AlertDelivery).options(joinedload(AlertDelivery.alert)).filter(
                AlertDelivery.channel_id == channel.id).order_by(
                AlertDelivery.created_at, AlertDelivery.id).limit(AlertChannelCRUD.MAX_WAITING).all()
            if waiting:
                result.append((channel, waiting))
        return result

    @staticmethod
    def record(db: Session, channel: AlertChannel, *, delivered: list, error: Optional[str], now: datetime,
               retry_at: Optional[datetime]) -> None:
        """The result of sending. Nothing is stored when the channel was deleted or got another URL meanwhile, except
        that what was delivered is not sent again."""
        if delivered:
            db.query(AlertDelivery).filter(AlertDelivery.id.in_([uuid.UUID(i) for i in delivered])).delete(
                synchronize_session=False)
        values = ({"failures": AlertChannel.failures + 1, "retry_at": retry_at, "last_error": error, "last_error_at": now}
                  if error else {"failures": 0, "retry_at": None, "last_error": None, "last_error_at": None})
        if delivered or not error:
            values["last_sent_at"] = now
        db.query(AlertChannel).filter(
            AlertChannel.id == channel.id, AlertChannel.url_encrypted == channel.url_encrypted).update(
            values, synchronize_session=False)
        db.commit()

    @staticmethod
    def drop_deliveries_before(db: Session, cutoff: datetime) -> int:
        dropped = db.query(AlertDelivery).filter(AlertDelivery.created_at < cutoff).delete(synchronize_session=False)
        db.commit()
        return dropped


class AuditLogCRUD:

    @staticmethod
    def count_since(db: Session, since: datetime, actions: list, *, status: Optional[str] = None) -> list:
        """(resource id, actor name, entries) since then."""
        q = db.query(AuditLog.resource_id, func.max(AuditLog.actor_name), func.count()).filter(
            AuditLog.created_at >= since, AuditLog.action.in_([str(getattr(a, "value", a)) for a in actions]))
        if status:
            q = q.filter(AuditLog.status == status)
        return q.group_by(AuditLog.resource_id).all()

    @staticmethod
    def delete_older_than(db: Session, cutoff: datetime) -> int:
        deleted = db.query(AuditLog).filter(AuditLog.created_at < cutoff).delete(synchronize_session=False)
        db.commit()
        return deleted
