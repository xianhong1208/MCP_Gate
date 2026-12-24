"""Database model definitions

Primary keys always use the SQLAlchemy 2.0 generic `Uuid` type: PostgreSQL stores a native uuid, SQLite stores
CHAR(32), and the code is identical on both.
"""

import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid, false as sa_false,
    text as sa_text, true as sa_true,
)
from sqlalchemy.orm import relationship

from db.database import Base

# OAuth client_id columns: generated ids are short ("mcpc_..."), but a client using a Client ID Metadata Document is
# identified by the document's https URL
CLIENT_ID_LENGTH = 255
# Longest space-separated scope string MCP Gate accepts or stores (a request's `scope`, a client's registered scope, a
# grant). The columns are TEXT since 1.6 (#37): a token may carry many bundle scopes, which outgrew VARCHAR(512)
MAX_SCOPE_STRING = 4096


def local_now() -> datetime:
    """Current local time (naive)."""
    return datetime.now()


def utc_now() -> datetime:
    """Current UTC time (naive), for columns that must not move when the host's TZ changes."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def format_datetime(dt: datetime) -> str | None:
    """datetime -> ISO 8601 (with timezone)."""
    if dt is None:
        return None
    return dt.astimezone().isoformat()


def _json_list(raw: str | None) -> list:
    if not raw:
        return []
    try:
        v = json.loads(raw)
        return v if isinstance(v, list) else []
    except Exception:
        return []


# ==================== Console users ====================

class AdminUser(Base):
    """Console user (single tenant: every login is an admin, there is no RBAC).

    auth_provider = local (email + password) / github / google; accounts from third-party login may have an empty
    password_hash.
    """
    __tablename__ = "admin_users"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    email = Column(String(128), unique=True, nullable=False, index=True)
    username = Column(String(64), nullable=False)
    password_hash = Column(String(256), nullable=True)
    auth_provider = Column(String(16), default="local", nullable=False)
    provider_sub = Column(String(128), nullable=True, index=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=local_now, nullable=False)
    last_login = Column(DateTime, nullable=True)
    # When the password last changed (informational: sessions are revoked by deleting their admin_sessions rows)
    password_changed_at = Column(DateTime, nullable=True)
    # 1 for the owner created by first-time setup (or ADMIN_EMAIL bootstrap), NULL for every other account. The
    # unique constraint is what makes setup atomic: of several concurrent /setup requests only one INSERT can take
    # the slot, on SQLite and PostgreSQL alike (both allow any number of NULLs in a unique column).
    owner_slot = Column(Integer, nullable=True, unique=True)

    def __repr__(self):
        return f"<AdminUser(email={self.email}, provider={self.auth_provider})>"

    @property
    def audit_name(self) -> str:
        return f"{self.username} <{self.email}>"

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "email": self.email,
            "username": self.username,
            "auth_provider": self.auth_provider,
            "has_password": bool(self.password_hash),
            "is_active": self.is_active,
            "created_at": format_datetime(self.created_at),
            "last_login": format_datetime(self.last_login),
        }


class AdminSession(Base):
    """Server-side record of a console session (the cookie JWT's ``jti``).

    A session cookie is accepted only while its row exists and has not expired: logout deletes the row,
    a password change deletes every row of that user. Expired rows are purged by the cleanup job.
    Unlike most tables, the timestamps are naive **UTC** (``utc_now``), so restarting under another TZ cannot
    make live sessions look expired or expired ones live.
    """
    __tablename__ = "admin_sessions"

    id = Column(String(64), primary_key=True)  # = the session JWT's jti
    user_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)


# ==================== MCP services ====================

class Service(Base):
    """A registered MCP server (Resource Server).

    oauth_audience = this server's canonical resource URI (RFC 8707), which is also the aud of tokens
    issued for it. The FastMCP-side JWTVerifier(audience=...) must be given the same value.
    oauth_scopes = scopes allowed to be issued for this service (space-separated; empty = every scope in the registry).
    auth_token_encrypted = if an external service uses its own static Bearer token, it is stored here for health
    checks / fetching tools.
    """
    __tablename__ = "services"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    name = Column(String(64), nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=local_now, nullable=False)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now)

    host = Column(String(128), nullable=True)
    port = Column(Integer, nullable=True)
    protocol = Column(String(16), default="http")
    mcp_path = Column(String(128), default="/mcp")
    auth_token_encrypted = Column(Text, nullable=True)  # encrypted + base64: a JWT bearer outgrows 1024
    requires_auth = Column(Boolean, default=True, nullable=False)
    tags = Column(String(512), nullable=True)
    source = Column(String(32), default="manual")  # manual / auto_discovered / managed

    oauth_audience = Column(String(256), nullable=True, index=True)
    oauth_scopes = Column(String(512), nullable=True)
    # Tool access (#37): what a tool that belongs to no scope may do. "allow" (default, unchanged behaviour on
    # upgrade): any token for this server may call it; "require": it is hidden until an admin assigns it a scope
    unscoped_tools = Column(String(16), nullable=False, default="allow", server_default="allow")

    health_status = Column(String(32), default="unknown")
    health_last_checked = Column(DateTime, nullable=True)
    health_response_time_ms = Column(Float, nullable=True)
    health_error_message = Column(String(512), nullable=True)
    health_fail_count = Column(Integer, default=0)

    tools = relationship("MCPTool", back_populates="service", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Service(name={self.name}, host={self.host}:{self.port})>"

    def get_mcp_url(self) -> str | None:
        if not self.host or not self.port:
            return None
        return f"{self.protocol}://{self.host}:{self.port}{self.mcp_path or ''}"

    @property
    def effective_audience(self) -> str | None:
        """aud: prefer the explicitly configured oauth_audience, otherwise fall back to the MCP URL."""
        return self.oauth_audience or self.get_mcp_url()

    def to_dict(self, include_tools: bool = False, include_health: bool = True) -> dict:
        data = {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "is_active": self.is_active,
            "created_at": format_datetime(self.created_at),
            "updated_at": format_datetime(self.updated_at),
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "mcp_path": self.mcp_path,
            "mcp_url": self.get_mcp_url(),
            "tags": self.tags.split(",") if self.tags else [],
            "source": self.source,
            "requires_auth": self.requires_auth,
            "has_static_token": bool(self.auth_token_encrypted),
            "oauth_audience": self.oauth_audience,
            "effective_audience": self.effective_audience,
            "oauth_scopes": self.oauth_scopes.split() if self.oauth_scopes else [],
            "unscoped_tools": self.unscoped_tools or UNSCOPED_ALLOW,
        }
        if include_health:
            data["health"] = {
                "status": self.health_status,
                "last_checked": format_datetime(self.health_last_checked),
                "response_time_ms": self.health_response_time_ms,
                "error_message": self.health_error_message,
                "fail_count": self.health_fail_count,
            }
        if include_tools:
            data["tools"] = [t.to_dict() for t in self.tools]
        return data


# Tool access (#37): Service.unscoped_tools
UNSCOPED_ALLOW = "allow"
UNSCOPED_REQUIRE = "require"
UNSCOPED_MODES = (UNSCOPED_ALLOW, UNSCOPED_REQUIRE)

# Tool pinning (#32): the states a tool version can be in
TOOL_STATE_APPROVED = "approved"
TOOL_STATE_PENDING = "pending"
TOOL_STATE_REJECTED = "rejected"
TOOL_STATES = (TOOL_STATE_APPROVED, TOOL_STATE_PENDING, TOOL_STATE_REJECTED)
# decided_by of the versions approved as the baseline when an existing deployment upgraded to pinning
TOOL_BASELINE_ACTOR = "upgrade"
# Where a tool version was first seen (#33): a refresh / scan by MCP Gate, or a report from the server itself
# (POST /oauth/tool-report, sent by the pinning middleware when it lists a definition MCP Gate has not approved)
TOOL_SOURCE_SCAN = "scan"
TOOL_SOURCE_REPORTED = "reported"
TOOL_SOURCES = (TOOL_SOURCE_SCAN, TOOL_SOURCE_REPORTED)


def _json_or_none(raw: str | None):
    return json.loads(raw) if raw else None


class MCPTool(Base):
    """One tool of a service, by name. Its current definition (what the server listed last) is kept here; every
    definition it has ever had is an MCPToolVersion, identified by its hash, with its own approval state (#32).

    A tool the server no longer lists is not deleted: removed_at is set and its versions (and their approvals) are
    kept, so it comes back with its history if the server lists it again."""
    __tablename__ = "mcp_tools"
    __table_args__ = (UniqueConstraint("service_id", "name", name="uq_mcp_tools_service_id_name"),)

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    title = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    input_schema = Column(Text, nullable=True)
    output_schema = Column(Text, nullable=True)
    annotations = Column(Text, nullable=True)
    # SHA-256 (hex) of the current definition: src/tool_pinning/hashing.py
    current_hash = Column(String(64), nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    # Set when a refresh no longer lists the tool; cleared when it is listed again
    removed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)

    service = relationship("Service", back_populates="tools")
    versions = relationship("MCPToolVersion", back_populates="tool", cascade="all, delete-orphan",
                            order_by="MCPToolVersion.first_seen_at")

    @property
    def current_version(self):
        return next((v for v in self.versions if v.hash == self.current_hash), None)

    @property
    def state(self) -> str:
        """The approval state of the current definition (pending when it has none recorded)."""
        current = self.current_version
        return current.state if current is not None else TOOL_STATE_PENDING

    @property
    def approved_version(self):
        """The most recently approved version, for comparing a pending change with it."""
        approved = [v for v in self.versions if v.state == TOOL_STATE_APPROVED]
        return max(approved, key=lambda v: (v.decided_at or v.first_seen_at, v.first_seen_at)) if approved else None

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "service_id": str(self.service_id),
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "input_schema": _json_or_none(self.input_schema),
            "output_schema": _json_or_none(self.output_schema),
            "annotations": _json_or_none(self.annotations),
            "hash": self.current_hash,
            "state": self.state,
            "removed_at": format_datetime(self.removed_at),
            "created_at": format_datetime(self.created_at),
        }


class MCPToolVersion(Base):
    """One definition a tool has had, pinned by its hash, with an approval state (#32).

    definition is the canonical JSON the hash was taken over, so an old version can be shown and diffed. A version
    is never deleted while its tool exists: approving a change keeps the earlier approved version for comparison."""
    __tablename__ = "mcp_tool_versions"
    __table_args__ = (UniqueConstraint("tool_id", "hash", name="uq_mcp_tool_versions_tool_id_hash"),)

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    tool_id = Column(Uuid, ForeignKey("mcp_tools.id", ondelete="CASCADE"), nullable=False, index=True)
    hash = Column(String(64), nullable=False)
    definition = Column(Text, nullable=False)
    state = Column(String(16), nullable=False, default=TOOL_STATE_PENDING)
    first_seen_at = Column(DateTime, default=local_now, nullable=False)
    last_seen_at = Column(DateTime, default=local_now, nullable=False)
    decided_at = Column(DateTime, nullable=True)
    # Who approved or rejected it (the admin's audit name), or "upgrade" for the baseline approval
    decided_by = Column(String(256), nullable=True)
    # Approved by the upgrade from a definition that only knew name, description and inputSchema (title,
    # outputSchema and annotations were never stored before pinning): see MCPToolCRUD.sync_tools
    legacy_baseline = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    # How MCP Gate first learned this definition: TOOL_SOURCE_SCAN or TOOL_SOURCE_REPORTED (#33)
    source = Column(String(16), nullable=False, default=TOOL_SOURCE_SCAN, server_default=TOOL_SOURCE_SCAN)

    tool = relationship("MCPTool", back_populates="versions")

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "hash": self.hash,
            "state": self.state,
            "definition": json.loads(self.definition),
            "first_seen_at": format_datetime(self.first_seen_at),
            "last_seen_at": format_datetime(self.last_seen_at),
            "decided_at": format_datetime(self.decided_at),
            "decided_by": self.decided_by,
            "baseline": self.decided_by == TOOL_BASELINE_ACTOR,
            "source": self.source or TOOL_SOURCE_SCAN,
        }


# ==================== Tool access (#37) ====================

# ToolAccessRule.effect
RULE_DENY = "deny"
RULE_ONLY = "only"
RULE_EFFECTS = (RULE_DENY, RULE_ONLY)
# ToolAccessRule.subject_kind: a personal access token (its jti), an OAuth client (client_id), a user (the token's
# sub = the console user's id) or a group of users (expanded to its members' subs before rules leave MCP Gate)
SUBJECT_PAT = "pat"
SUBJECT_CLIENT = "client"
SUBJECT_USER = "user"
SUBJECT_GROUP = "group"
SUBJECT_KINDS = (SUBJECT_PAT, SUBJECT_CLIENT, SUBJECT_USER, SUBJECT_GROUP)
# ToolQuota only: every caller (a token's sub), each with the whole limit
SUBJECT_EVERYONE = "everyone"
QUOTA_SUBJECT_KINDS = (*SUBJECT_KINDS, SUBJECT_EVERYONE)


def _iso_utc(dt: datetime | None) -> str | None:
    """A naive UTC datetime -> ISO 8601 with +00:00."""
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt is not None else None


class ToolScope(Base):
    """A tool belongs to a scope (#37): a token may call the tool when it carries any of the tool's scopes. A scope
    with tools assigned is a bundle. The scope is named, not referenced by key: a global scope (OAuthScope, name
    primary key) has scope_service_id NULL; a server's own scope (ServiceScope) has its server's id. Memberships of
    a deleted scope are removed by the adapter (global) or by the foreign key (server scope with its server).

    is_challenge marks the one scope put in a step-up challenge (WWW-Authenticate scope="…") for this tool; when
    none is marked, the narrowest of the tool's scopes is used (src/tool_policy/policy.py)."""
    __tablename__ = "tool_scopes"
    __table_args__ = (UniqueConstraint("tool_id", "scope_name", name="uq_tool_scopes_tool_id_scope_name"),)

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    tool_id = Column(Uuid, ForeignKey("mcp_tools.id", ondelete="CASCADE"), nullable=False, index=True)
    scope_name = Column(String(128), nullable=False, index=True)
    scope_service_id = Column(Uuid, ForeignKey("services.id", ondelete="CASCADE"), nullable=True, index=True)
    is_challenge = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    created_at = Column(DateTime, default=local_now, nullable=False)
    created_by = Column(String(256), nullable=True)

    def to_dict(self) -> dict:
        return {"tool_id": str(self.tool_id), "scope": self.scope_name,
                "source": "service" if self.scope_service_id else "global",
                "challenge": bool(self.is_challenge)}


class ToolAccessRule(Base):
    """A rule about who may call which tools of one server (#37).

    effect "deny": the subject may never call the listed tools ("*" = every tool of the server); "only": the subject
    may call nothing but the listed tools (several matching "only" rules intersect). Deny wins over "only", which
    wins over scopes. Tools are named (stable across definition changes). expires_at (naive UTC) ends the rule;
    NULL = no end. A rule never looks at tool arguments."""
    __tablename__ = "tool_access_rules"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    effect = Column(String(8), nullable=False)
    subject_kind = Column(String(8), nullable=False)
    # jti / client_id (a CIMD client id is an https URL) / user id / group id
    subject_id = Column(String(CLIENT_ID_LENGTH), nullable=False, index=True)
    tools = Column(Text, nullable=False, default="[]")  # JSON list of tool names, or ["*"]
    note = Column(String(256), nullable=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    created_by = Column(String(256), nullable=True)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)

    def tool_list(self) -> list:
        return _json_list(self.tools)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "service_id": str(self.service_id),
            "effect": self.effect,
            "subject": {"kind": self.subject_kind, "id": self.subject_id},
            "tools": self.tool_list(),
            "note": self.note,
            "expires_at": _iso_utc(self.expires_at),
            "created_at": format_datetime(self.created_at),
            "created_by": self.created_by,
            "updated_at": format_datetime(self.updated_at),
        }


class ToolQuota(Base):
    """How many calls a subject may make to some tools of one server (#43), per minute, per day or both.

    The limit is over the listed tools together ("*" = every tool of the server). A group is expanded to its members
    and "everyone" to each caller: each has the whole limit. A call needs room in every quota that matches it."""
    __tablename__ = "tool_quotas"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    subject_kind = Column(String(8), nullable=False)
    # as in ToolAccessRule; empty for "everyone"
    subject_id = Column(String(CLIENT_ID_LENGTH), nullable=False, index=True)
    tools = Column(Text, nullable=False, default="[]")  # JSON list of tool names, or ["*"]
    per_minute = Column(Integer, nullable=True)
    per_day = Column(Integer, nullable=True)
    note = Column(String(256), nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    created_by = Column(String(256), nullable=True)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)

    def tool_list(self) -> list:
        return _json_list(self.tools)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "service_id": str(self.service_id),
            "subject": {"kind": self.subject_kind, "id": self.subject_id or None},
            "tools": self.tool_list(),
            "per_minute": self.per_minute,
            "per_day": self.per_day,
            "note": self.note,
            "created_at": format_datetime(self.created_at),
            "created_by": self.created_by,
            "updated_at": format_datetime(self.updated_at),
        }


class UserGroup(Base):
    """A named group of console users (#37). Rules can name a group; MCP Gate expands such a rule to the members'
    subs before it reaches a server, so a server only ever matches token claims. Meant for later uses too."""
    __tablename__ = "user_groups"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    name = Column(String(64), nullable=False, unique=True)
    description = Column(String(256), nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    created_by = Column(String(256), nullable=True)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)

    members = relationship("UserGroupMember", back_populates="group", cascade="all, delete-orphan",
                           passive_deletes=True)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "member_count": len(self.members),
            "created_at": format_datetime(self.created_at),
            "created_by": self.created_by,
            "updated_at": format_datetime(self.updated_at),
        }


class UserGroupMember(Base):
    """A user's membership of a group (#37). Goes with the user or the group."""
    __tablename__ = "user_group_members"
    __table_args__ = (UniqueConstraint("group_id", "user_id", name="uq_user_group_members_group_id_user_id"),)

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    group_id = Column(Uuid, ForeignKey("user_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False, index=True)
    added_at = Column(DateTime, default=local_now, nullable=False)
    added_by = Column(String(256), nullable=True)

    group = relationship("UserGroup", back_populates="members")
    user = relationship("AdminUser")

    def to_dict(self) -> dict:
        return {
            "user_id": str(self.user_id),
            "email": self.user.email if self.user else None,
            "username": self.user.username if self.user else None,
            "is_active": self.user.is_active if self.user else None,
            "added_at": format_datetime(self.added_at),
            "added_by": self.added_by,
        }


# ==================== OAuth 2.1 Authorization Server ====================

class OAuthSigningKey(Base):
    """JWT signing key (RS256). The private key is AES-encrypted at rest; kid lets several keys coexist for rotation."""
    __tablename__ = "oauth_signing_keys"

    kid = Column(String(64), primary_key=True)
    alg = Column(String(16), default="RS256", nullable=False)
    public_jwk = Column(Text, nullable=False)
    private_pem_enc = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    # When it stopped signing (retired by a rotation, or revoked)
    rotated_at = Column(DateTime, nullable=True)
    # #30: a key made by a rotation is published in the JWKS first and starts signing at activates_at (NULL: it
    # signed from its creation)
    activates_at = Column(DateTime, nullable=True)
    # The latest expiry of any recorded token it signed; it is kept (verify-only) at least until then
    signed_until = Column(DateTime, nullable=True)
    # Emergency revocation: out of the JWKS at once, and nothing it signed verifies any more
    revoked_at = Column(DateTime, nullable=True)

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    @property
    def is_pending(self) -> bool:
        """Published, not signing yet."""
        return not self.is_active and self.rotated_at is None and self.revoked_at is None

    @property
    def activated_at(self):
        return self.activates_at or self.created_at

    def to_dict(self) -> dict:
        return {
            "kid": self.kid,
            "alg": self.alg,
            "public_jwk": json.loads(self.public_jwk) if self.public_jwk else None,
            "is_active": self.is_active,
            "is_pending": self.is_pending,
            "is_revoked": self.is_revoked,
            "created_at": format_datetime(self.created_at),
            "activates_at": format_datetime(self.activated_at),
            "rotated_at": format_datetime(self.rotated_at),
            "revoked_at": format_datetime(self.revoked_at),
            "signed_until": format_datetime(self.signed_until),
        }


class OAuthClient(Base):
    """OAuth client (Claude / Cursor / a hand-written agent ...).

    A public client (token_endpoint_auth_method=none) relies on PKCE; a confidential client has a secret
    (only its hash is stored). created_via = dcr (dynamic registration) / manual (created in the console) /
    system (built-in) / cimd (identified by the https URL of its Client ID Metadata Document, which is the
    client_id; the row mirrors the last valid document and is refreshed from it).
    """
    __tablename__ = "oauth_clients"

    client_id = Column(String(CLIENT_ID_LENGTH), primary_key=True)
    client_secret_hash = Column(String(128), nullable=True)
    client_name = Column(String(128), nullable=False)
    client_uri = Column(String(512), nullable=True)
    logo_uri = Column(String(512), nullable=True)
    software_id = Column(String(128), nullable=True)
    redirect_uris = Column(Text, nullable=False, default="[]")
    grant_types = Column(Text, nullable=False, default="[]")
    response_types = Column(Text, nullable=False, default='["code"]')
    scope = Column(Text, nullable=True)  # space-separated; Text since 1.6 (#37): bundles add scopes
    token_endpoint_auth_method = Column(String(32), default="none", nullable=False)
    # private_key_jwt (RFC 7523): the client's public keys, either inline (a JWKS document as JSON text) or by
    # reference (fetched and cached). Exactly one is set for such clients; both are null for every other method.
    jwks = Column(Text, nullable=True)
    jwks_uri = Column(String(512), nullable=True)
    # Classic-client compatibility (manually registered confidential clients only): PKCE may be skipped and
    # a default resource is assumed when the client sends none. MCP clients never need either.
    require_pkce = Column(Boolean, default=True, server_default=sa_true(), nullable=False)
    default_resource = Column(String(512), nullable=True)
    created_via = Column(String(16), default="manual", nullable=False)
    is_approved = Column(Boolean, default=True, nullable=False, index=True)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    owner_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True)
    # Resource-server binding (console-registered confidential clients only): the audience of the MCP server this
    # client speaks for. Only a bound client may read the revocation feed, introspect other clients' tokens or
    # report usage, and it only ever sees tokens carrying this audience. Stored as the audience (not a service
    # id) so deleting or editing the service can never widen what the client sees. Never set through DCR.
    resource_audience = Column(String(256), nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)
    last_used_at = Column(DateTime, nullable=True)
    # When this resource server last read the revocation feed (POST /oauth/revoked): tells the console whether a
    # revocation reaches the server before the token expires
    revocation_polled_at = Column(DateTime, nullable=True)
    # When this resource server last read the tool policy feed (POST /oauth/policy, #33): tells the console whether
    # the server enforces tool approvals (its pinning middleware hides unapproved tools)
    policy_polled_at = Column(DateTime, nullable=True)
    # What the server's middleware said it can enforce on its last poll of the policy feed (#37), e.g. "rules1"
    # (tool access rules); NULL when it never said (a 1.5 middleware ignores rules, so the console warns)
    policy_features = Column(String(64), nullable=True)
    # created_via = cimd: when the client's metadata document was last fetched and stored (the client_id is the
    # document's https URL; see src/oauth/client_metadata.py)
    metadata_fetched_at = Column(DateTime, nullable=True)

    def redirect_uri_list(self) -> list:
        return _json_list(self.redirect_uris)

    def grant_type_list(self) -> list:
        return _json_list(self.grant_types)

    def to_dict(self) -> dict:
        return {
            "client_id": self.client_id,
            "client_name": self.client_name,
            "client_uri": self.client_uri,
            "logo_uri": self.logo_uri,
            "software_id": self.software_id,
            "redirect_uris": self.redirect_uri_list(),
            "grant_types": self.grant_type_list(),
            "response_types": _json_list(self.response_types) or ["code"],
            "scope": self.scope,
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "is_confidential": self.token_endpoint_auth_method != "none",
            "jwks_uri": self.jwks_uri,
            "jwks": json.loads(self.jwks) if self.jwks else None,
            "require_pkce": self.require_pkce,
            "default_resource": self.default_resource,
            "created_via": self.created_via,
            "is_approved": self.is_approved,
            "is_active": self.is_active,
            "resource_audience": self.resource_audience,
            "owner_id": str(self.owner_id) if self.owner_id else None,
            "created_at": format_datetime(self.created_at),
            "updated_at": format_datetime(self.updated_at),
            "last_used_at": format_datetime(self.last_used_at),
            "revocation_polled_at": format_datetime(self.revocation_polled_at),
            "policy_polled_at": format_datetime(self.policy_polled_at),
            "policy_features": self.policy_features.split() if self.policy_features else [],
            "metadata_fetched_at": format_datetime(self.metadata_fetched_at),
        }


class OAuthAuthorizationRequest(Base):
    """An authorization request that arrived at /authorize and is waiting for user login + consent (short-lived).

    The user may not be logged in yet and has to be redirected to the login page and back, so the request
    parameters must be persisted first; only after consent is it turned into an OAuthAuthorizationCode.
    """
    __tablename__ = "oauth_authorization_requests"

    id = Column(String(64), primary_key=True)
    client_id = Column(String(CLIENT_ID_LENGTH), ForeignKey("oauth_clients.client_id", ondelete="CASCADE"), nullable=False, index=True)
    redirect_uri = Column(String(512), nullable=False)
    scope = Column(Text, nullable=True)  # space-separated; Text since 1.6 (#37): bundles add scopes
    resource = Column(String(256), nullable=True)
    state = Column(String(512), nullable=True)
    code_challenge = Column(String(128), nullable=True)  # None only for clients with require_pkce=False
    code_challenge_method = Column(String(16), default="S256", nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    decided_at = Column(DateTime, nullable=True)

    client = relationship("OAuthClient")


class OAuthAuthorizationCode(Base):
    """Authorization code: only the hash is stored, single-use, short TTL, bound to client + redirect_uri + PKCE."""
    __tablename__ = "oauth_authorization_codes"

    code_hash = Column(String(64), primary_key=True)
    client_id = Column(String(CLIENT_ID_LENGTH), ForeignKey("oauth_clients.client_id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False)
    redirect_uri = Column(String(512), nullable=False)
    scope = Column(Text, nullable=True)  # space-separated; Text since 1.6 (#37): bundles add scopes
    resource = Column(String(256), nullable=True)
    code_challenge = Column(String(128), nullable=True)  # None only for clients with require_pkce=False
    code_challenge_method = Column(String(16), default="S256", nullable=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)

    user = relationship("AdminUser")


class OAuthScope(Base):
    """Scope registry (the source of scopes_supported in the metadata)."""
    __tablename__ = "oauth_scopes"

    name = Column(String(128), primary_key=True)
    # Display name, e.g. for a scope used as a tool bundle (#37)
    title = Column(String(128), nullable=True)
    description = Column(String(256), nullable=True)
    is_default = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=local_now, nullable=False)

    def to_dict(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "is_default": self.is_default}


class ServiceScope(Base):
    """A scope declared by one MCP server, in addition to the global registry.

    Global scopes (OAuthScope) apply to every server; a service scope only exists for the server that declared it
    and may not reuse a global name. The scope a request may be granted for a server is the global registry
    (restricted by Service.oauth_scopes when set) plus that server's own scopes.
    """
    __tablename__ = "service_scopes"
    __table_args__ = (UniqueConstraint("service_id", "name", name="uq_service_scope"),)

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    # Display name, e.g. for a scope used as a tool bundle (#37)
    title = Column(String(128), nullable=True)
    description = Column(String(256), nullable=True)
    is_default = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=local_now, nullable=False)

    service = relationship("Service")

    def to_dict(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "is_default": self.is_default, "service_id": str(self.service_id)}


class OAuthToken(Base):
    """Record of an issued token (access / refresh).

    The JWT itself is self-contained and MCP servers verify it offline via JWKS; this table lets the console list
    "who has access to which service", revoke tokens (introspect checks revoked_at), and track refresh token
    rotation. kind = access | refresh | pat (a personal access token signed by the console; essentially an access
    token).
    """
    __tablename__ = "oauth_tokens"

    jti = Column(String(64), primary_key=True)
    kind = Column(String(16), nullable=False, index=True)
    # Keep token history when a client is deleted (client_id becomes NULL, client_name_snapshot keeps the name)
    client_id = Column(String(CLIENT_ID_LENGTH), ForeignKey("oauth_clients.client_id", ondelete="SET NULL"), nullable=True, index=True)
    client_name_snapshot = Column(String(128), nullable=True)
    user_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True, index=True)
    sub = Column(String(128), nullable=False)
    audience = Column(String(256), nullable=True, index=True)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="SET NULL"), nullable=True, index=True)
    scope = Column(Text, nullable=True)  # space-separated; Text since 1.6 (#37): bundles add scopes
    label = Column(String(128), nullable=True)
    # revoke_family filters on parent_jti (OR jti): replay detection must not scan the whole table
    parent_jti = Column(String(64), nullable=True, index=True)
    # The signing key's kid (#30): what a key revocation revokes and what keeps a retired key. NULL for tokens issued
    # before 1.4, which are attributed to the key that was active when they were issued.
    kid = Column(String(64), nullable=True, index=True)
    issued_at = Column(DateTime, default=local_now, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True, index=True)
    revoke_reason = Column(String(64), nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    last_used_ip = Column(String(45), nullable=True)
    use_count = Column(Integer, default=0, nullable=False)

    client = relationship("OAuthClient")
    user = relationship("AdminUser")
    service = relationship("Service")

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at < local_now()

    def to_dict(self) -> dict:
        return {
            "jti": self.jti,
            "kind": self.kind,
            "kid": self.kid,
            "client_id": self.client_id,
            "client_name": self.client.client_name if self.client else self.client_name_snapshot,
            "client_deleted": self.client is None and self.client_name_snapshot is not None,
            "user_id": str(self.user_id) if self.user_id else None,
            "user_email": self.user.email if self.user else None,
            "sub": self.sub,
            "audience": self.audience,
            "service_id": str(self.service_id) if self.service_id else None,
            "service_name": self.service.name if self.service else None,
            "scope": self.scope,
            "scopes": self.scope.split() if self.scope else [],
            "label": self.label,
            "issued_at": format_datetime(self.issued_at),
            "expires_at": format_datetime(self.expires_at),
            "revoked_at": format_datetime(self.revoked_at),
            "revoke_reason": self.revoke_reason,
            "last_used_at": format_datetime(self.last_used_at),
            "last_used_ip": self.last_used_ip,
            "use_count": self.use_count,
            "status": "revoked" if self.is_revoked else ("expired" if self.is_expired else "active"),
        }


class OAuthConsent(Base):
    """Scopes a user has already granted to a client + audience (the basis for "remember" on the consent page)."""
    __tablename__ = "oauth_consents"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False, index=True)
    # Once the client is deleted there is nothing left to authorize, so consents go with it
    # (token history is kept separately in oauth_tokens)
    client_id = Column(String(CLIENT_ID_LENGTH), ForeignKey("oauth_clients.client_id", ondelete="CASCADE"), nullable=False, index=True)
    audience = Column(String(256), nullable=True)
    scope = Column(Text, nullable=True)  # space-separated; Text since 1.6 (#37): bundles add scopes
    granted_at = Column(DateTime, default=local_now, nullable=False)

    __table_args__ = (UniqueConstraint("user_id", "client_id", "audience", name="uq_oauth_consent"),)

    client = relationship("OAuthClient")

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "user_id": str(self.user_id),
            "client_id": self.client_id,
            "client_name": self.client.client_name if self.client else None,
            "audience": self.audience,
            "scopes": self.scope.split() if self.scope else [],
            "granted_at": format_datetime(self.granted_at),
        }


class TokenUsage(Base):
    """Token event stream (issue / introspect / revoke) for dashboard statistics."""
    __tablename__ = "token_usage"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    jti = Column(String(64), nullable=True, index=True)
    event = Column(String(16), nullable=False, default="issued", index=True)  # issued / introspect / revoked
    grant_type = Column(String(32), nullable=True)
    client_id = Column(String(CLIENT_ID_LENGTH), nullable=True, index=True)
    sub = Column(String(128), nullable=True)
    audience = Column(String(256), nullable=True, index=True)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="SET NULL"), nullable=True, index=True)
    success = Column(Boolean, default=True, nullable=False)
    ip_address = Column(String(45), nullable=True)
    used_at = Column(DateTime, default=local_now, nullable=False, index=True)
    # How many requests this row stands for: 1 for events recorded here, N for a batch an MCP server reported
    # through /oauth/usage (event = verified)
    count = Column(Integer, default=1, nullable=False, server_default="1")

    service = relationship("Service")


# How a reported tool call ended (tool_calls.outcome)
TOOL_CALL_OUTCOMES = ("ok", "error", "invalid_arguments", "not_found", "cancelled", "denied")


class ToolCall(Base):
    """One tool call a server reported through /oauth/calls (#41). No arguments, results or error messages.

    Who called is copied from the token record, which is deleted a week after the token expires. ``call_id`` is made
    by the server; unique per audience, so a batch sent twice is stored once."""
    __tablename__ = "tool_calls"
    __table_args__ = (
        UniqueConstraint("audience", "call_id", name="uq_tool_calls_audience_call_id"),
        Index("ix_tool_calls_service_id_tool_name_started_at", "service_id", "tool_name", "started_at"),
        Index("ix_tool_calls_sub_started_at", "sub", "started_at"),
    )

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    call_id = Column(String(64), nullable=False)
    audience = Column(String(256), nullable=False)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="SET NULL"), nullable=True)
    tool_name = Column(String(128), nullable=False)
    outcome = Column(String(20), nullable=False)
    # A code or an exception class name ("needs_scope", "ValueError")
    reason = Column(String(64), nullable=True)
    started_at = Column(DateTime, nullable=False, index=True)  # the server's clock
    duration_ms = Column(Integer, nullable=True)
    jti = Column(String(64), nullable=False)
    token_kind = Column(String(16), nullable=False)
    token_label = Column(String(128), nullable=True)
    client_id = Column(String(CLIENT_ID_LENGTH), nullable=True)
    client_name = Column(String(128), nullable=True)
    sub = Column(String(128), nullable=False)
    received_at = Column(DateTime, default=local_now, nullable=False)


# ==================== Alerts ====================

class Alert(Base):
    """Something a rule found wrong (#45, src/alerts/rules.py), from when it was first seen until it was gone. While it
    is open the same thing (rule and key) does not get a second alert."""
    __tablename__ = "alerts"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    rule = Column(String(32), nullable=False)
    key = Column(Text, nullable=False)
    details = Column(Text, nullable=False, default="{}")  # JSON: names and numbers, as last seen
    opened_at = Column(DateTime, nullable=False, index=True)
    last_seen_at = Column(DateTime, nullable=False)
    closed_at = Column(DateTime, nullable=True, index=True)

    def to_dict(self) -> dict:
        return {"id": str(self.id), "rule": self.rule, "details": json.loads(self.details),
                "opened_at": format_datetime(self.opened_at), "closed_at": format_datetime(self.closed_at)}


class AlertRule(Base):
    """What an admin changed on a built-in alert rule; a rule without a row has its defaults."""
    __tablename__ = "alert_rules"

    rule = Column(String(32), primary_key=True)
    enabled = Column(Boolean, nullable=False)
    settings = Column(Text, nullable=False, default="{}")  # JSON: {name: whole number}
    updated_at = Column(DateTime, default=local_now, nullable=False)
    updated_by = Column(String(256), nullable=True)

    def settings_dict(self) -> dict:
        return json.loads(self.settings)


class AlertChannel(Base):
    """Where alerts are sent (#45). The URL of a chat channel is a password: encrypted, and shown only as its hint."""
    __tablename__ = "alert_channels"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    name = Column(String(64), nullable=False)
    type = Column(String(16), nullable=False)  # discord | slack | teams | webhook
    url_encrypted = Column(Text, nullable=False)
    url_hint = Column(String(300), nullable=False)  # host and the last 4 characters
    secret_encrypted = Column(Text, nullable=True)  # signs the messages of a webhook
    enabled = Column(Boolean, nullable=False)
    failures = Column(Integer, default=0, nullable=False)  # in a row
    retry_at = Column(DateTime, nullable=True)
    last_sent_at = Column(DateTime, nullable=True)
    last_error = Column(String(32), nullable=True)  # a code; gone after the next success
    last_error_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    created_by = Column(String(256), nullable=True)

    def to_dict(self) -> dict:
        return {"id": str(self.id), "name": self.name, "type": self.type, "url": self.url_hint, "enabled": self.enabled,
                "last_sent_at": format_datetime(self.last_sent_at), "last_error": self.last_error,
                "last_error_at": format_datetime(self.last_error_at), "created_at": format_datetime(self.created_at)}


class AlertDelivery(Base):
    """A message a channel has not taken yet (src/alerts/deliver.py)."""
    __tablename__ = "alert_deliveries"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    channel_id = Column(Uuid, ForeignKey("alert_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id = Column(Uuid, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    event = Column(String(8), nullable=False)  # opened | closed
    created_at = Column(DateTime, nullable=False)

    alert = relationship("Alert")


# ==================== Audit ====================

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(32), nullable=False, index=True)
    # wide enough for a client_id (OAuth clients are audited under their client_id)
    resource_id = Column(String(CLIENT_ID_LENGTH), nullable=True)
    actor_type = Column(String(32), nullable=False)
    actor_id = Column(String(CLIENT_ID_LENGTH), nullable=True)
    actor_name = Column(String(128), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(256), nullable=True)
    request_path = Column(String(256), nullable=True)
    request_method = Column(String(10), nullable=True)
    status = Column(String(16), nullable=False, index=True)
    status_code = Column(String(10), nullable=True)
    error_message = Column(Text, nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "actor_type": self.actor_type,
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "request_path": self.request_path,
            "request_method": self.request_method,
            "status": self.status,
            "status_code": self.status_code,
            "error_message": self.error_message,
            "details": json.loads(self.details) if self.details else None,
            "created_at": format_datetime(self.created_at),
        }


# ==================== Managed / BYO MCP ====================

class ManagedMcpProcess(Base):
    """An MCP launched by MCP Gate via Docker (from a marketplace catalog entry or a BYO definition)."""
    __tablename__ = "managed_mcp_processes"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    name = Column(String(64), nullable=False, index=True)
    catalog_id = Column(String(64), nullable=False, index=True)
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="SET NULL"), nullable=True, index=True)
    docker_image = Column(String(256), nullable=False)
    image_args = Column(String(512), nullable=True)
    image_command = Column(Text, nullable=True)
    env_vars_encrypted = Column(Text, nullable=True)
    bridge_type = Column(String(32), nullable=False, default="supergateway")
    port = Column(Integer, nullable=True)
    auto_port = Column(Boolean, nullable=False, default=True)
    desired_state = Column(String(16), nullable=False, default="stopped")
    actual_state = Column(String(16), nullable=False, default="unknown")
    container_id = Column(String(128), nullable=True)
    bridge_container_id = Column(String(128), nullable=True)
    last_error = Column(Text, nullable=True)
    last_log_lines = Column(Text, nullable=True)
    created_at = Column(DateTime, default=local_now, nullable=False)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now, nullable=False)
    created_by = Column(Uuid, ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True)

    service = relationship("Service", foreign_keys=[service_id])
    creator = relationship("AdminUser", foreign_keys=[created_by])

    def get_env_var_names(self) -> list:
        if not self.env_vars_encrypted:
            return []
        try:
            from src.utils.crypto import decrypt_token
            raw = decrypt_token(self.env_vars_encrypted)
            data = json.loads(raw) if raw else {}
            return list(data.keys())
        except Exception:
            return []

    def get_env_vars(self) -> dict:
        """Decrypt into a plaintext dict -- only for the orchestrator to start containers; never expose via API/log."""
        if not self.env_vars_encrypted:
            return {}
        from src.utils.crypto import decrypt_token
        raw = decrypt_token(self.env_vars_encrypted)
        return json.loads(raw) if raw else {}

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "name": self.name,
            "catalog_id": self.catalog_id,
            "service_id": str(self.service_id) if self.service_id else None,
            "docker_image": self.docker_image,
            "image_args": self.image_args,
            "env_var_names": self.get_env_var_names(),
            "bridge_type": self.bridge_type,
            "port": self.port,
            "auto_port": self.auto_port,
            "desired_state": self.desired_state,
            "actual_state": self.actual_state,
            "container_id": self.container_id,
            "bridge_container_id": self.bridge_container_id,
            "last_error": self.last_error,
            "created_at": format_datetime(self.created_at),
            "updated_at": format_datetime(self.updated_at),
            "created_by": str(self.created_by) if self.created_by else None,
        }


SERVER_VERSION_CURRENT = "current"      # what the server starts with
SERVER_VERSION_AVAILABLE = "available"  # newer; a person has to apply it
SERVER_VERSION_PREVIOUS = "previous"    # what ran before the last upgrade: one step back


class McpServerVersion(Base):
    """One version of the package a custom server runs (#47). The row in state ``current`` is the pin: the server starts
    with exactly this version, and with dependencies no newer than ``as_of``. A server without one is not pinned."""
    __tablename__ = "mcp_server_versions"
    __table_args__ = (
        Index("uq_mcp_server_versions_current", "definition_id", unique=True,
              sqlite_where=sa_text("state = 'current'"), postgresql_where=sa_text("state = 'current'")),
    )

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    definition_id = Column(Uuid, ForeignKey("user_mcp_definitions.id", ondelete="CASCADE"), nullable=False, index=True)
    package_type = Column(String(8), nullable=False)       # npm | pypi | oci
    package_name = Column(String(255), nullable=False)
    version = Column(String(64), nullable=False)
    # npm / pypi. Text on purpose: it is handed to npm and uv as it is, and must not move with the host's timezone
    as_of = Column(String(20), nullable=True)
    published_at = Column(String(20), nullable=True)       # same form as as_of; None: the index did not say
    digest = Column(String(80), nullable=True)             # oci: the image content, "sha256:..."
    state = Column(String(16), nullable=False)
    found_at = Column(DateTime, default=local_now, nullable=False)
    applied_at = Column(DateTime, nullable=True)
    applied_by = Column(String(256), nullable=True)

    def to_dict(self) -> dict:
        return {
            "package_type": self.package_type,
            "package_name": self.package_name,
            "version": self.version,
            "as_of": self.as_of,
            "published_at": self.published_at,
            "found_at": format_datetime(self.found_at),
            "applied_at": format_datetime(self.applied_at),
            "applied_by": self.applied_by,
        }


class UserMcpDefinition(Base):
    """User-supplied (BYO) stdio MCP launch definition ({command, args, env schema})."""
    __tablename__ = "user_mcp_definitions"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    name = Column(String(64), nullable=False, unique=True, index=True)
    command = Column(String(32), nullable=False)
    args_json = Column(Text, nullable=True)
    container_port = Column(Integer, nullable=False, default=8000)
    env_schema_json = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    created_by_id = Column(Uuid, ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime, default=local_now)

    versions = relationship("McpServerVersion", cascade="all, delete-orphan", passive_deletes=True)

    @property
    def current_version(self) -> "McpServerVersion | None":
        return next((v for v in self.versions if v.state == SERVER_VERSION_CURRENT), None)

    @property
    def available_version(self) -> "McpServerVersion | None":
        return max((v for v in self.versions if v.state == SERVER_VERSION_AVAILABLE), key=lambda v: v.found_at, default=None)

    @property
    def previous_version(self) -> "McpServerVersion | None":
        return max((v for v in self.versions if v.state == SERVER_VERSION_PREVIOUS), key=lambda v: v.applied_at, default=None)

    def get_args(self) -> list:
        return _json_list(self.args_json)

    def get_env_schema(self) -> list:
        return _json_list(self.env_schema_json)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "name": self.name,
            "command": self.command,
            "args": self.get_args(),
            "container_port": self.container_port,
            "env_schema": self.get_env_schema(),
            "description": self.description,
            "created_by_id": str(self.created_by_id) if self.created_by_id else None,
            "created_at": format_datetime(self.created_at),
        }
