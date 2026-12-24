"""Admin-console OAuth management API (/api/oauth/*, login required).

clients / scopes / tokens (incl. Personal Access Tokens) / consents / signing keys / activity / integration snippets.
"""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from db import get_db
from db.models import AdminUser, OAuthScope, format_datetime
from src.adapters import (
    OAuthClientAdapter, OAuthConsentAdapter, OAuthKeyAdapter, OAuthScopeAdapter, OAuthTokenAdapter,
    ServiceAdapter, ServiceScopeAdapter, TokenUsageAdapter, ToolAccessAdapter,
)
from src.adapters.exceptions import AdapterError
from src.audit import ActorType, AuditAction, AuditService, AuditStatus, ResourceType
from src.config import Config
from src.identity import get_current_user
from src.middleware.issuer_check import observed_mismatches
from src.utils.secret_policy import weak_secrets
from src.oauth import policy_feed
from src.oauth import service as oauth
from src.oauth import signing_keys
from src.oauth.errors import OAuthError
from src.utils.field_limits import FieldTooLongError, check_max_length, column_limit
from src.utils.snippets import py_str, shell_command, snippet_server_name
from src.tool_policy.validation import is_scope_token

router = APIRouter(prefix="/api/oauth", tags=["OAuth Admin"])


def _adapter_exc(e: AdapterError) -> HTTPException:
    return HTTPException(status_code=e.status_code, detail=e.to_detail())


def _oauth_exc(e: OAuthError) -> HTTPException:
    return HTTPException(status_code=e.status_code, detail={"error": f"oauth.{e.error}", "fallback": e.description})


def _audit(db, request, user, action, resource_type, resource_id, details=None):
    AuditService.log_from_request(
        db=db, request=request, action=action, resource_type=resource_type, status=AuditStatus.SUCCESS,
        actor_type=ActorType.ADMIN, actor_id=str(user.id), actor_name=user.audit_name,
        resource_id=resource_id, details=details,
    )


# ---------------------------------------------------------------------------
# clients
# ---------------------------------------------------------------------------
class ClientCreateRequest(BaseModel):
    client_name: str
    redirect_uris: List[str] = []
    grant_types: List[str] = ["authorization_code", "refresh_token"]
    token_endpoint_auth_method: str = "none"
    scope: Optional[str] = None
    client_uri: Optional[str] = None
    # Classic-client compatibility (confidential clients only): skip PKCE / assume a resource when absent
    require_pkce: bool = True
    default_resource: Optional[str] = None
    # private_key_jwt: exactly one of these
    jwks_uri: Optional[str] = None
    jwks: Optional[dict] = None
    # Resource-server binding: the MCP server this confidential client speaks for (revocation feed,
    # introspection, usage reports). Without it the client is not a resource server.
    resource_service_id: Optional[str] = None


class ResourceServerBindingRequest(BaseModel):
    service_id: Optional[str] = None


@router.get("/clients")
async def list_clients(status: str = Query("all"), db: Session = Depends(get_db),
                       _: AdminUser = Depends(get_current_user)):
    """List OAuth clients. `status` = all | approved | pending | revoked."""
    clients = OAuthClientAdapter.list_all(db, status=status)
    return {"clients": [c.to_dict() for c in clients], "total": len(clients)}


@router.post("/clients", status_code=201)
async def create_client(body: ClientCreateRequest, request: Request, db: Session = Depends(get_db),
                        user: AdminUser = Depends(get_current_user)):
    """Manually register a trusted client from the admin console (auto-approved, consent page skipped). The secret is
    returned only once."""
    try:
        client, secret = oauth.register_client(db, body.model_dump(), created_via="manual",
                                               is_approved=True, owner_id=user.id)
    except OAuthError as e:
        raise _oauth_exc(e)
    _audit(db, request, user, AuditAction.OAUTH_CLIENT_CREATE, ResourceType.OAUTH_CLIENT, client.client_id)
    return oauth.registration_response(client, secret)


@router.get("/clients/{client_id:path}")
async def get_client(client_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """One client with its count of active tokens."""
    try:
        client = OAuthClientAdapter.get_existing(db, client_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    data = client.to_dict()
    data["active_tokens"] = len(OAuthTokenAdapter.list_all(db, client_id=client_id))
    return data


@router.post("/clients/{client_id:path}/approve")
async def approve_client(client_id: str, request: Request, db: Session = Depends(get_db),
                         user: AdminUser = Depends(get_current_user)):
    """Approve a dynamically registered client, or one first seen through its metadata document (only needed when
    OAUTH_DCR_AUTO_APPROVE / OAUTH_CIMD_AUTO_APPROVE is false)."""
    try:
        client = OAuthClientAdapter.get_existing(db, client_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    client.is_approved = True
    client.is_active = True
    OAuthClientAdapter.save(db, client)
    _audit(db, request, user, AuditAction.OAUTH_CLIENT_APPROVE, ResourceType.OAUTH_CLIENT, client_id)
    return client.to_dict()


@router.post("/clients/{client_id:path}/revoke")
async def revoke_client(client_id: str, request: Request, db: Session = Depends(get_db),
                        user: AdminUser = Depends(get_current_user)):
    """Deactivate the client and revoke all of its tokens."""
    try:
        client = OAuthClientAdapter.get_existing(db, client_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    if client.created_via == "system":
        raise HTTPException(status_code=400, detail={"error": "oauth.system_client", "fallback": "Built-in client"})
    client.is_active = False
    OAuthClientAdapter.save(db, client)
    revoked = OAuthTokenAdapter.revoke_by_client(db, client_id)
    _audit(db, request, user, AuditAction.OAUTH_CLIENT_REVOKE, ResourceType.OAUTH_CLIENT, client_id,
           {"tokens_revoked": revoked})
    return {**client.to_dict(), "tokens_revoked": revoked}


@router.put("/clients/{client_id:path}/resource-server")
async def bind_resource_server(client_id: str, body: ResourceServerBindingRequest, request: Request,
                               db: Session = Depends(get_db), user: AdminUser = Depends(get_current_user)):
    """Bind a console-registered confidential client to the MCP server it speaks for (or unbind with
    `service_id: null`). Only a bound client may read the revocation feed, introspect other clients' tokens and
    report usage, and it only ever sees tokens whose audience is that server."""
    try:
        client = OAuthClientAdapter.get_existing(db, client_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    if client.created_via != "manual":
        raise HTTPException(status_code=400, detail={
            "error": "oauth.invalid_client_metadata",
            "fallback": "Only clients registered in the console can act as a resource server"})
    audience = None
    if body.service_id:
        try:
            audience = oauth.resource_server_audience_for(db, body.service_id, client.token_endpoint_auth_method)
        except OAuthError as e:
            raise _oauth_exc(e)
    client.resource_audience = audience
    OAuthClientAdapter.save(db, client)
    _audit(db, request, user, AuditAction.OAUTH_CLIENT_BIND, ResourceType.OAUTH_CLIENT, client_id,
           {"resource_audience": audience})
    return client.to_dict()


@router.delete("/clients/{client_id:path}")
async def delete_client(client_id: str, request: Request, db: Session = Depends(get_db),
                        user: AdminUser = Depends(get_current_user)):
    """Delete a client. Its tokens are revoked first (as Revoke does), then kept as history with the client name
    snapshotted; its remembered consents are removed."""
    try:
        client = OAuthClientAdapter.get_existing(db, client_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    if client.created_via == "system":
        raise HTTPException(status_code=400, detail={"error": "oauth.system_client", "fallback": "Built-in client"})
    revoked = OAuthTokenAdapter.revoke_by_client(db, client_id, reason="client_deleted")
    OAuthClientAdapter.delete(db, client_id)
    _audit(db, request, user, AuditAction.OAUTH_CLIENT_DELETE, ResourceType.OAUTH_CLIENT, client_id,
           {"tokens_revoked": revoked})
    return {"message": "Client deleted"}


# ---------------------------------------------------------------------------
# scopes
# ---------------------------------------------------------------------------
class ScopeUpsertRequest(BaseModel):
    description: Optional[str] = None
    is_default: bool = False
    # Display name (e.g. of a tool bundle, #37). Left unchanged when the field is not sent; null clears it.
    title: Optional[str] = None


def _title_kwargs(body: ScopeUpsertRequest) -> dict:
    if "title" not in body.model_fields_set:
        return {}
    title = (body.title or "").strip() or None
    _checked_length("title", title, column_limit(OAuthScope.title))
    return {"title": title}


def _new_scope_name(name: str) -> str:
    """A scope being created must be an RFC 6749 scope-token (#37): it may end up in a step-up challenge,
    WWW-Authenticate: Bearer scope="…", which cannot carry a space, '"' or '\\'. Existing scopes keep their names."""
    if not is_scope_token(name):
        raise HTTPException(status_code=400, detail={
            "error": "oauth.invalid_scope_name",
            "fallback": "A scope name may only use printable ASCII characters other than space, '\"' and '\\'"})
    return name


@router.get("/scopes")
async def list_scopes(db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """The scope registry (what tokens may be granted)."""
    scopes = OAuthScopeAdapter.list_all(db)
    return {"scopes": [s.to_dict() for s in scopes], "total": len(scopes)}


def _scope_name(name: str) -> str:
    name = name.strip()
    if not name or " " in name:
        raise HTTPException(status_code=400, detail={"error": "oauth.invalid_scope_name", "fallback": "Invalid scope name"})
    return _checked_length("name", name, column_limit(OAuthScope.name))


def _checked_length(field: str, value: Optional[str], limit: int) -> Optional[str]:
    """400 validation.too_long instead of a database error (PostgreSQL enforces String(n), SQLite does not).
    Global and per-server scopes share the same column sizes."""
    try:
        return check_max_length(field, value, limit)
    except FieldTooLongError as e:
        raise HTTPException(status_code=400, detail=e.to_detail())


@router.put("/scopes/{name}")
async def upsert_scope(name: str, body: ScopeUpsertRequest, request: Request, db: Session = Depends(get_db),
                       user: AdminUser = Depends(get_current_user)):
    """Create or update a global scope and whether it is granted by default. A name some server already declares
    as its own scope is refused, so global and per-server names stay disjoint."""
    name = _scope_name(name)
    _checked_length("description", body.description, column_limit(OAuthScope.description))
    title = _title_kwargs(body)
    if OAuthScopeAdapter.get(db, name) is None:
        _new_scope_name(name)
        if ServiceScopeAdapter.names_in_use(db, name):
            raise HTTPException(status_code=409, detail={"error": "oauth.scope_owned_by_service",
                                                         "fallback": "A server already declares a scope with this name"})
    scope = OAuthScopeAdapter.upsert(db, name=name, description=body.description, is_default=body.is_default,
                                     **title)
    _audit(db, request, user, AuditAction.OAUTH_SCOPE_UPSERT, ResourceType.OAUTH_SCOPE, name,
           details={"scope": "global", "is_default": scope.is_default, **title})
    return scope.to_dict()


@router.delete("/scopes/{name}")
async def delete_scope(name: str, request: Request, db: Session = Depends(get_db),
                       user: AdminUser = Depends(get_current_user)):
    """Delete a global scope from the registry, and take every tool out of it (#37): a tool left in no scope falls
    back to its server's unscoped-tools default."""
    tools = [{"service_id": str(t.service_id), "tool": t.name} for t in ToolAccessAdapter.tools_in_scope(db, name)]
    if not OAuthScopeAdapter.delete(db, name):
        raise HTTPException(status_code=404, detail={"error": "oauth.scope_not_found", "fallback": "Scope not found"})
    _audit(db, request, user, AuditAction.OAUTH_SCOPE_DELETE, ResourceType.OAUTH_SCOPE, name,
           details={"scope": "global", "tools": tools})
    return {"message": "Scope deleted"}


# ---- per-server scopes -------------------------------------------------------
@router.get("/services/{service_id}/scopes")
async def list_service_scopes(service_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """A server's own scopes (`own`) and everything a token for it may carry (`effective`: global scopes, restricted
    by the server's allow-list when set, plus its own; each tagged `source`)."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    own = [s.to_dict() for s in ServiceScopeAdapter.list_for_service(db, service.id)]
    return {"own": own, "effective": oauth.effective_scopes(db, service), "total": len(own)}


@router.get("/services/{service_id}/revocation-feed")
def service_revocation_feed(service_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Whether revoking a token for this server takes effect there before the token expires: the resource servers
    bound to it and when they last polled the revocation feed (`state`: active | stale | never_polled |
    not_wired)."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    return oauth.revocation_feed_status(db, service.effective_audience)


@router.get("/services/{service_id}/policy-feed")
def service_policy_feed(service_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Whether this server enforces tool approvals (#33): the resource servers bound to it and when they last read
    the tool policy feed (`state`: active | stale | never_polled | not_wired). A server whose pinning middleware
    polls hides unapproved tools; any other server only has its tools' state shown here. `rules_enforced` says
    whether its middleware also applies tool access rules (#37; it advertised `rules1`)."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    return policy_feed.policy_feed_status(db, service.effective_audience, service)


@router.get("/revocation-feed")
def revocation_feed_for_audience(audience: str = Query(..., max_length=512), db: Session = Depends(get_db),
                                 _: AdminUser = Depends(get_current_user)):
    """The same revocation-feed status for a token audience (the revoke dialog asks with the token's `aud`)."""
    return oauth.revocation_feed_status(db, audience)


@router.put("/services/{service_id}/scopes/{name}")
async def upsert_service_scope(service_id: str, name: str, body: ScopeUpsertRequest, request: Request,
                               db: Session = Depends(get_db), user: AdminUser = Depends(get_current_user)):
    """Declare or update a scope that exists only for this server. Global names may not be reused."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    name = _scope_name(name)
    _checked_length("description", body.description, column_limit(OAuthScope.description))
    title = _title_kwargs(body)
    if OAuthScopeAdapter.get(db, name) is not None:
        raise HTTPException(status_code=409, detail={"error": "oauth.scope_is_global",
                                                     "fallback": "This name is a global scope; edit it in the registry"})
    if ServiceScopeAdapter.get(db, service.id, name) is None:
        _new_scope_name(name)
    scope = ServiceScopeAdapter.upsert(db, service.id, name=name, description=body.description,
                                       is_default=body.is_default, **title)
    _audit(db, request, user, AuditAction.OAUTH_SCOPE_UPSERT, ResourceType.OAUTH_SCOPE, name,
           details={"scope": "service", "service_id": str(service.id), "service": service.name,
                    "is_default": scope.is_default, **title})
    return scope.to_dict()


@router.delete("/services/{service_id}/scopes/{name}")
async def delete_service_scope(service_id: str, name: str, request: Request, db: Session = Depends(get_db),
                               user: AdminUser = Depends(get_current_user)):
    """Remove a server-declared scope and take its tools out of it (#37). Tokens already carrying it keep it until
    they expire."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    tools = [t.name for t in ToolAccessAdapter.tools_in_scope(db, name, service.id)]
    if not ServiceScopeAdapter.delete(db, service.id, name):
        raise HTTPException(status_code=404, detail={"error": "oauth.scope_not_found", "fallback": "Scope not found"})
    _audit(db, request, user, AuditAction.OAUTH_SCOPE_DELETE, ResourceType.OAUTH_SCOPE, name,
           details={"scope": "service", "service_id": str(service.id), "service": service.name, "tools": tools})
    return {"message": "Scope deleted"}


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------
class PersonalTokenRequest(BaseModel):
    service_id: str
    scopes: Optional[List[str]] = None
    expires_days: int = Field(30, ge=1)
    # Required: the label is how a token is told apart everywhere (token list, "Inspect as" picker, audit)
    label: str = Field(..., min_length=1, max_length=128)

    @field_validator("label")
    @classmethod
    def _label_not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("label must not be blank")
        return v


@router.get("/tokens")
async def list_tokens(kind: Optional[str] = None, service_id: Optional[str] = None, client_id: Optional[str] = None,
                      include_inactive: bool = False, limit: int = Query(200, ge=1, le=1000),
                      db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Tokens issued by MCP Gate. Filter by kind (access | refresh | pat), service, client; `include_inactive` adds revoked and expired ones."""
    tokens = OAuthTokenAdapter.list_all(db, kind=kind, service_id=service_id, client_id=client_id,
                                        include_inactive=include_inactive, limit=limit)
    return {"tokens": [t.to_dict() for t in tokens], "total": len(tokens)}


@router.post("/tokens/personal", status_code=201)
async def create_personal_token(body: PersonalTokenRequest, request: Request, db: Session = Depends(get_db),
                                user: AdminUser = Depends(get_current_user)):
    """Issue a Personal Access Token: paste it into the MCP client's Authorization: Bearer setting. The plaintext is
    returned only once."""
    try:
        service = ServiceAdapter.get_existing(db, body.service_id)
        jwt_value, rec = oauth.mint_personal_token(db, user=user, service=service, scopes=body.scopes,
                                                   days=body.expires_days, label=body.label)
    except AdapterError as e:
        raise _adapter_exc(e)
    except OAuthError as e:
        raise _oauth_exc(e)
    _audit(db, request, user, AuditAction.TOKEN_ISSUE, ResourceType.TOKEN, rec.jti,
           {"service": service.name, "scope": rec.scope, "days": body.expires_days})
    return {"access_token": jwt_value, "token_type": "Bearer", **rec.to_dict()}


@router.get("/tokens/{jti}")
async def get_token(jti: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """One token record (never the token value)."""
    try:
        return OAuthTokenAdapter.get_existing(db, jti).to_dict()
    except AdapterError as e:
        raise _adapter_exc(e)


@router.post("/tokens/{jti}/revoke")
async def revoke_token(jti: str, request: Request, db: Session = Depends(get_db),
                       user: AdminUser = Depends(get_current_user)):
    """Revoke a token. Revoking a refresh token revokes the access tokens derived from it."""
    try:
        rec = OAuthTokenAdapter.get_existing(db, jti)
    except AdapterError as e:
        raise _adapter_exc(e)
    OAuthTokenAdapter.revoke(db, rec, reason="admin_revoke")
    if rec.kind == "refresh":
        OAuthTokenAdapter.revoke_family(db, rec.parent_jti or rec.jti, reason="admin_revoke")
    _audit(db, request, user, AuditAction.TOKEN_REVOKE, ResourceType.TOKEN, jti)
    return rec.to_dict()


# ---------------------------------------------------------------------------
# consents
# ---------------------------------------------------------------------------
@router.get("/consents")
async def list_consents(db: Session = Depends(get_db), user: AdminUser = Depends(get_current_user)):
    """Consents the signed-in owner has remembered (client + server + scopes)."""
    consents = OAuthConsentAdapter.list_for_user(db, user.id)
    return {"consents": [c.to_dict() for c in consents], "total": len(consents)}


@router.delete("/consents/{consent_id}")
async def delete_consent(consent_id: str, request: Request, db: Session = Depends(get_db),
                         user: AdminUser = Depends(get_current_user)):
    """Forget a remembered consent; the client will ask again next time. Only the owner's own consents are reachable."""
    consent = OAuthConsentAdapter.delete(db, consent_id, user.id)
    if consent is None:
        raise HTTPException(status_code=404, detail={"error": "oauth.consent_not_found", "fallback": "Consent not found"})
    _audit(db, request, user, AuditAction.OAUTH_CONSENT_DELETE, ResourceType.OAUTH_CONSENT, consent_id,
           details={"client_id": consent["client_id"], "audience": consent["audience"], "scopes": consent["scopes"]})
    return {"message": "Consent removed"}


# ---------------------------------------------------------------------------
# signing keys
# ---------------------------------------------------------------------------
@router.get("/keys")
async def list_keys(db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Every signing key: the active one, a published one waiting to sign (``is_pending``, from ``activates_at``),
    retired ones (``published`` tells whether still in the JWKS) and revoked ones; ``live_tokens`` = unexpired
    tokens it signed (what revoking it would stop). ``rotation`` is the automatic schedule."""
    keys = OAuthKeyAdapter.list_all(db)
    cfg = Config.get_oauth_config()
    next_at = signing_keys.next_rotation_at(db)
    return {"keys": [{**k.to_dict(), "published": signing_keys.is_published(db, k),
                      "live_tokens": signing_keys.live_token_count(db, k)} for k in keys],
            "total": len(keys),
            "rotation": {"every_days": cfg.signing_key_rotation_days,
                         "prepublish_minutes": cfg.signing_key_prepublish_minutes,
                         "next_at": format_datetime(next_at)}}


@router.post("/keys/rotate")
async def rotate_key(request: Request, db: Session = Depends(get_db), user: AdminUser = Depends(get_current_user)):
    """Rotate now: publish a new key in the JWKS at once; it starts signing after the pre-publish window
    (``oauth.signing_key_prepublish_minutes``), like the automatic rotation. The old key then stays verify-only
    while tokens it signed can still be valid. 409 when a published key is already waiting."""
    try:
        key = signing_keys.rotate_signing_key(db)
    except signing_keys.KeyRotationPending as e:
        raise HTTPException(status_code=409, detail={
            "error": "oauth.key_rotation_pending",
            "fallback": f"A new key is already published and starts signing at {format_datetime(e.key.activates_at)}",
            "params": {"activates_at": format_datetime(e.key.activates_at)}})
    _audit(db, request, user, AuditAction.OAUTH_KEY_ROTATE, ResourceType.SYSTEM, key.kid,
           details={"activates_at": format_datetime(key.activated_at), "manual": True})
    return key.to_dict()


@router.post("/keys/{kid}/revoke")
async def revoke_key(kid: str, request: Request, db: Session = Depends(get_db),
                     user: AdminUser = Depends(get_current_user)):
    """Emergency: drop the key from the JWKS at once, wipe its private key and revoke every unexpired token it
    signed (they reach resource servers through the revocation feed). A revoked active key is replaced at once.
    Returns how many tokens stopped working."""
    key = signing_keys.get_key_by_kid(db, kid)
    if key is None:
        raise HTTPException(status_code=404, detail={"error": "oauth.key_not_found", "fallback": "Signing key not found"})
    if key.revoked_at is not None:
        raise HTTPException(status_code=409, detail={"error": "oauth.key_already_revoked",
                                                     "fallback": "This signing key is already revoked"})
    count, replacement = signing_keys.revoke_signing_key(db, key)
    _audit(db, request, user, AuditAction.OAUTH_KEY_REVOKE, ResourceType.SYSTEM, kid,
           details={"tokens_revoked": count, "replaced_by": replacement.kid if replacement else None})
    return {"kid": kid, "tokens_revoked": count, "active_kid": replacement.kid if replacement else None}


# ---------------------------------------------------------------------------
# activity / overview
# ---------------------------------------------------------------------------
@router.get("/activity")
async def activity(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db),
                   _: AdminUser = Depends(get_current_user)):
    """Recent token events: issued, introspected, revoked."""
    rows = TokenUsageAdapter.recent(db, limit=limit)
    return {"events": [{
        "at": format_datetime(r.used_at),
        "event": r.event, "grant_type": r.grant_type, "client_id": r.client_id, "sub": r.sub,
        "audience": r.audience, "service_id": str(r.service_id) if r.service_id else None,
        "success": bool(r.success), "ip": r.ip_address,
    } for r in rows]}


@router.get("/overview")
async def overview(db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Counts for the dashboard: clients, active tokens, tokens issued in the last day and week."""
    return {
        "issuer": oauth.issuer(),
        "clients": len(OAuthClientAdapter.list_all(db, status="approved")),
        "pending_clients": len(OAuthClientAdapter.list_all(db, status="pending")),
        "active_access_tokens": OAuthTokenAdapter.count_active(db, kind="access"),
        "active_pats": OAuthTokenAdapter.count_active(db, kind="pat"),
        "active_refresh_tokens": OAuthTokenAdapter.count_active(db, kind="refresh"),
        "issued_24h": TokenUsageAdapter.get_total_count(db, days=1, event="issued"),
        "issued_7d": TokenUsageAdapter.get_total_count(db, days=7, event="issued"),
        "dcr_auto_approve": Config.get_oauth_config().dcr_auto_approve,
        # Hosts that reached the OAuth endpoints while differing from the issuer (see IssuerMismatchMiddleware)
        "issuer_mismatches": observed_mismatches(),
        # SESSION_SECRET_KEY / ENCRYPTION_KEY values that are guessable (see src/utils/secret_policy.py)
        "weak_secrets": weak_secrets(),
        # Services sharing one audience, registered before that was refused (#21)
        "audience_conflicts": ServiceAdapter.audience_conflicts(db),
    }


# ---------------------------------------------------------------------------
# Integration snippets (FastMCP server / MCP client configuration)
# ---------------------------------------------------------------------------
@router.get("/snippets/{service_id}")
async def integration_snippets(service_id: str, db: Session = Depends(get_db),
                               _: AdminUser = Depends(get_current_user)):
    """Ready-to-paste FastMCP server, FastMCP client, Claude Code and mcpServers JSON snippets for one MCP server."""
    try:
        service = ServiceAdapter.get_existing(db, service_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    base = oauth.issuer()
    audience = service.effective_audience or "<your-mcp-server-url>"
    mcp_url = service.get_mcp_url() or audience
    # Every interpolated value is quoted for the language it lands in (H-08): the service name may be a
    # scanned server's self-chosen serverInfo.name.
    q_base, q_audience, q_url = py_str(base), py_str(audience), py_str(mcp_url)
    q_name, q_host = py_str(service.name), py_str(service.host or "127.0.0.1")
    port = int(service.port or 8000)
    cli_name = snippet_server_name(service.name)
    fastmcp_server = f'''from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier

auth = RemoteAuthProvider(
    token_verifier=JWTVerifier(
        jwks_uri={py_str(base + "/.well-known/jwks.json")},
        issuer={q_base},
        audience={q_audience},
    ),
    authorization_servers=[{q_base}],
    base_url={q_audience},
)

mcp = FastMCP(name={q_name}, auth=auth)


@mcp.tool
def hello(name: str) -> str:
    return f"Hello, {{name}}!"


if __name__ == "__main__":
    mcp.run(transport="http", host={q_host}, port={port})
'''
    fastmcp_hooks = f'''# Same server, but revocations take effect within seconds, usage shows up in the console, and only
# tools approved in the console are listed and callable (MCPGateToolPinning hides new or changed ones), and every
# tool call is reported without its arguments or result (MCPGateToolAudit).
# Copy examples/mcp_gate_hooks.py from the MCP Gate repository next to this file, and register a
# confidential client in the console (OAuth Clients -> Register trusted client, client secret or
# private_key_jwt) bound to this server as its resource server
# (PUT /api/oauth/clients/<CLIENT_ID>/resource-server {{"service_id": "{service.id}"}});
# this server uses its credentials to talk back to MCP Gate.
from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider
from mcp_gate_hooks import MCPGateToolAudit, MCPGateToolPinning, MCPGateVerifier

verifier = MCPGateVerifier(
    jwks_uri={py_str(base + "/.well-known/jwks.json")},
    issuer={q_base},
    audience={q_audience},
    client_id="<CONFIDENTIAL_CLIENT_ID>",
    client_secret="<CLIENT_SECRET>",              # or private_key_pem=open("client.pem").read(), kid="..."
    poll_interval=15,                             # seconds between revocation-feed polls
    flush_interval=30,                            # seconds between usage reports
)
auth = RemoteAuthProvider(
    token_verifier=verifier,
    authorization_servers=[{q_base}],
    base_url={q_audience},
)

mcp = FastMCP(name={q_name}, auth=auth, middleware=[
    MCPGateToolAudit(verifier),  # first, so it also sees refused calls
    MCPGateToolPinning(verifier, cache_file="mcp_gate_policy.json"),  # last approved list, kept across restarts
])
'''
    claude_code = shell_command("claude", "mcp", "add", "--transport", "http", cli_name, mcp_url)
    claude_code_pat = (shell_command("claude", "mcp", "add", "--transport", "http", cli_name, mcp_url)
                       + ' --header "Authorization: Bearer <PERSONAL_ACCESS_TOKEN>"')
    mcp_json = {"mcpServers": {cli_name: {"type": "http", "url": mcp_url}}}
    mcp_json_pat = {"mcpServers": {cli_name: {"type": "http", "url": mcp_url,
                                              "headers": {"Authorization": "Bearer <PERSONAL_ACCESS_TOKEN>"}}}}
    fastmcp_client = f'''from fastmcp import Client

async with Client({q_url}, auth="oauth") as client:
    print(await client.list_tools())
'''
    return {
        "issuer": base,
        "audience": audience,
        "mcp_url": mcp_url,
        "fastmcp_server": fastmcp_server,
        "fastmcp_hooks": fastmcp_hooks,
        "fastmcp_client": fastmcp_client,
        "claude_code_oauth": claude_code,
        "claude_code_pat": claude_code_pat,
        "mcp_json_oauth": mcp_json,
        "mcp_json_pat": mcp_json_pat,
    }
