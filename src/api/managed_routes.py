"""Marketplace + Managed MCP API routes

Endpoints:
  GET  /api/marketplace                   List all catalog entries (with installed status)
  GET  /api/marketplace/{catalog_id}      Catalog details (used by the frontend install form)
  POST /api/marketplace/{catalog_id}/install  Load the catalog entry's docker image from catalog/images/
  POST /api/managed                       Install from the catalog + (optionally) start immediately
  GET  /api/managed                       List installed Managed MCPs
  GET  /api/registry/servers              Search the official MCP registry (asks it over the internet)
  GET  /api/managed/runtime               Which runtime is live (docker / process) and whether it is usable
  GET  /api/managed/progress              Current stage of in-flight long operations (for frontend polling)
  GET  /api/managed/{id}                  Details of a single Managed MCP
  GET  /api/managed/{id}/logs             Container / process output (including exited instances)
  PUT  /api/managed/{id}/limits           Change memory, CPU and process limits (auto-restarts while running)
  PUT  /api/managed/{id}/env-vars         Update env vars (auto-restarts while running; catalog and BYO)
  POST /api/managed/{id}/start            Start
  POST /api/managed/{id}/stop             Stop
  DELETE /api/managed/{id}                Uninstall (stop + delete row + delete Service; refused while the
                                          instance cannot be stopped)
  POST /api/byo-mcp                       Create a BYO definition ({command, args, env})
  GET  /api/byo-mcp                       List BYO definitions
  DELETE /api/byo-mcp/{id}                Delete a BYO definition (refused while it is deployed)
  POST /api/byo-mcp/{id}/pin              Fix the version of a definition created without one (from its next start on)
  POST /api/byo-mcp/{id}/check            Look for a newer version now (the scheduler does it once a day)
  POST /api/byo-mcp/{id}/upgrade          Apply the version on offer; the old one runs again if it does not start
  POST /api/byo-mcp/{id}/rollback         Go back to the version from before the last upgrade
  POST /api/byo-mcp/{id}/deploy           Deploy a BYO definition as a managed process

Runtime failures: when the runtime itself is unreachable (Docker daemon down, supergateway missing) the
routes answer 503 managed.runtime_unavailable instead of a generic 500.

All endpoints require login (session).

Single-instance rule: currently only one process is allowed per catalog_id / BYO definition (409 from
ManagedMcpProcessAdapter.assert_not_installed at install and deploy time).
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import asdict
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from db import get_db
from src.adapters import BYODefinitionAdapter, ManagedMcpProcessAdapter, MCPToolAdapter, ServiceAdapter
from src.adapters.exceptions import AdapterError
from db.models import SERVER_VERSION_AVAILABLE, SERVER_VERSION_PREVIOUS, AdminUser, ManagedMcpProcess
from src.api.schemas import (
    ByoCreateRequest,
    ByoDefinitionInfo,
    ByoDeployRequest,
    ByoListResponse,
    ByoUpgradeRequest,
    ByoVersionChangeResponse,
    ManagedActionResponse,
    ManagedInstallRequest,
    ManagedListResponse,
    ManagedProgressItem,
    ManagedProgressResponse,
    MarketplaceImageInstallResponse,
    ManagedProcessInfo,
    ManagedUpdateEnvRequest,
    RegistrySearchResponse,
    ServerLimits,
    MarketplaceCatalogInfo,
    MarketplaceDockerInfo,
    MarketplaceEnvVarInfo,
    MarketplaceListResponse,
)
from src.audit import (
    ActorType,
    AuditAction,
    AuditService,
    AuditStatus,
    ResourceType,
)
from src.discovery.health_monitor import resolve_service_auth_token
from src.discovery.scanner import get_scanner
from src.identity import get_current_user
from src.logging import get_logger
from src.marketplace.loader import get_catalog_loader
from src.marketplace import package_index, registry, versions
from src.marketplace.schema import CatalogEntry
from src.marketplace.secret_mask import mask_argv
from src.orchestrator.launch_spec import MCP_RUNTIME_IMAGE, is_user_source, user_source_id
from src.orchestrator.limits import Limits, limits_of
from src.orchestrator.manager import OrchestratorError, RuntimeUnavailable, error_text, get_orchestrator
from src.orchestrator.progress import catalog_key, get_progress_registry
from src.orchestrator.version_change import VersionChangeFailed, change_version
from src.utils.field_limits import FieldTooLongError, check_max_length, column_limit

logger = get_logger("api.managed")

router = APIRouter()


def _checked_process_name(name: str) -> str:
    """The instance name is also the name of the service registered for it; both columns hold 64 characters."""
    try:
        return check_max_length("name", name, column_limit(ManagedMcpProcess.name))
    except FieldTooLongError as e:
        raise HTTPException(status_code=400, detail=e.to_detail())


def _adapter_http_exc(e: AdapterError) -> HTTPException:
    """AdapterError -> HTTPException (detail format of the managed routes: params is always present)."""
    return HTTPException(
        status_code=e.status_code,
        detail={"error": e.code, "params": e.params, "fallback": e.fallback},
    )


def _orchestrator_http_exc(e: OrchestratorError, code: str, fallback_prefix: str) -> HTTPException:
    """OrchestratorError -> HTTPException: 503 managed.runtime_unavailable when the runtime cannot be reached,
    otherwise 500 with the operation's own error code."""
    if isinstance(e, RuntimeUnavailable):
        return HTTPException(
            status_code=503,
            detail={
                "error": "managed.runtime_unavailable",
                "params": {"reason": str(e)},
                "fallback": f"The managed-server runtime is unavailable: {e}",
            },
        )
    return HTTPException(
        status_code=500,
        detail={"error": code, "params": {"reason": str(e)}, "fallback": f"{fallback_prefix}: {e}"},
    )


# ---------- Helpers ----------

def _catalog_to_info(
    db: Session, entry: CatalogEntry
) -> MarketplaceCatalogInfo:
    """Convert a CatalogEntry into an API response object, annotated with installed / image status"""
    installed_processes = ManagedMcpProcessAdapter.list_all(db, catalog_id=entry.id)
    installed = bool(installed_processes)
    installed_id = str(installed_processes[0].id) if installed_processes else None

    # Three offline-install states: whether the image is loaded (docker SDK), whether the tar is in place
    image_ref = f"{entry.docker.image}:{entry.docker.tag}"
    try:
        image_installed = get_orchestrator().image_exists(image_ref)
    except Exception:
        # When the docker daemon is unreachable, do not block the listing; show the status as not installed
        image_installed = False
    tar_path = get_catalog_loader().image_tar_path(entry)

    return MarketplaceCatalogInfo(
        image_installed=image_installed,
        image_tar_present=tar_path.is_file(),
        image_tar_name=entry.image_tar_name(),
        id=entry.id,
        name=entry.name,
        description=entry.description,
        category=entry.category,
        icon=entry.icon,
        docker=MarketplaceDockerInfo(
            image=entry.docker.image,
            tag=entry.docker.tag,
            args=entry.docker.args,
        ),
        env_vars=[
            MarketplaceEnvVarInfo(
                name=ev.name, label=ev.label, help=ev.help,
                required=ev.required, secret=ev.secret, default=ev.default,
                pattern=ev.pattern, error_message=ev.error_message,
            )
            for ev in entry.env_vars
        ],
        docs_url=entry.docs_url,
        installed=installed,
        installed_process_id=installed_id,
    )


def _process_to_info(db: Session, process) -> ManagedProcessInfo:
    """Convert an ORM ManagedMcpProcess into an API response, computing connection_url along the way"""
    catalog = get_catalog_loader().get(process.catalog_id)
    catalog_name = catalog.name if catalog else None

    # Connection URL for the vendor agent (MCP Gate runs on the host network, so 127.0.0.1 = host)
    connection_url = (
        f"http://127.0.0.1:{process.port}/mcp" if process.port and process.actual_state == "running"
        else None
    )

    raw = process.to_dict()
    return ManagedProcessInfo(
        id=raw["id"],
        name=raw["name"],
        catalog_id=raw["catalog_id"],
        catalog_name=catalog_name,
        service_id=raw["service_id"],
        docker_image=raw["docker_image"],
        image_args=raw["image_args"],
        env_var_names=raw["env_var_names"],
        bridge_type=raw["bridge_type"],
        port=raw["port"],
        auto_port=raw["auto_port"],
        desired_state=raw["desired_state"],
        actual_state=raw["actual_state"],
        container_id=raw["container_id"],
        last_error=raw["last_error"],
        created_at=raw["created_at"],
        updated_at=raw["updated_at"],
        connection_url=connection_url,
        limits=asdict(limits_of((raw["image_args"] or "").split())),
    )


def _validate_env_vars(catalog: CatalogEntry, env_vars: dict) -> None:
    """Validate env vars against the catalog schema. Raises HTTPException(400) on failure."""
    provided_keys = set(env_vars.keys())
    expected = {ev.name: ev for ev in catalog.env_vars}

    # 1. Unknown keys
    extra = provided_keys - set(expected.keys())
    if extra:
        extras_list = sorted(extra)
        raise HTTPException(
            status_code=400,
            detail={
                "error": "managed.env_vars_unknown",
                "params": {"catalog_id": catalog.id, "extras": extras_list},
                "fallback": f"Unknown env vars for {catalog.id}: {extras_list}",
            },
        )

    # 2. Missing required vars
    for name, ev in expected.items():
        if ev.required and (name not in env_vars or env_vars[name] in (None, "")):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "managed.env_var_required_missing",
                    "params": {"name": name},
                    "fallback": f"Required env var '{name}' is missing or empty",
                },
            )

    # 3. Pattern validation
    for name, value in env_vars.items():
        if value in (None, ""):
            continue
        ev = expected[name]
        if ev.pattern and not re.match(ev.pattern, str(value)):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "managed.env_var_pattern_failed",
                    "params": {"name": name, "error_message": ev.error_message or ""},
                    "fallback": ev.error_message or f"Env var '{name}' failed pattern validation",
                },
            )


# ---------- Marketplace endpoints ----------

@router.get("/api/managed/runtime", tags=["Managed MCP"])
async def managed_runtime(_: AdminUser = Depends(get_current_user)):
    """Which runtime managed servers use (docker / process) and whether it can start anything right now.
    Note: must be declared before /api/managed/{process_id}, otherwise "runtime" is treated as an id."""
    return await asyncio.to_thread(get_orchestrator().runtime_info)


@router.get(
    "/api/managed/progress",
    response_model=ManagedProgressResponse,
    tags=["Managed MCP"],
)
async def list_managed_progress(
    _: AdminUser = Depends(get_current_user),
):
    """List in-flight long operations and their current stage (polled by the frontend to show "what is happening").

    The HTTP responses for deploy / start / stop / image load only return once the whole thing is done;
    this endpoint lets the frontend show the user stages such as "waiting for the port" or "warming up,
    downloading packages" while it waits, instead of a bare spinner.
    Purely in-memory, no DB access, so polling is extremely cheap.
    Note: must be declared before /api/managed/{process_id}, otherwise "progress" is treated as an id.
    """
    import time as _time
    now = _time.time()
    items = [
        ManagedProgressItem(**item, elapsed_seconds=round(now - item["started_at"], 1))
        for item in get_progress_registry().snapshot()
    ]
    return ManagedProgressResponse(items=items)


@router.get(
    "/api/marketplace",
    response_model=MarketplaceListResponse,
    tags=["Managed MCP"],
)
async def list_marketplace(
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    """List all marketplace catalog entries, annotated with installed status"""
    loader = get_catalog_loader()
    entries = loader.load_all()
    # The docker queries are synchronous I/O: run the whole batch in a worker thread (they share the db
    # Session, hence a single thread running them sequentially) to avoid blocking the event loop.
    items = await asyncio.to_thread(lambda: [_catalog_to_info(db, e) for e in entries.values()])
    return MarketplaceListResponse(catalog=items, total_count=len(items))


@router.get("/api/registry/servers", response_model=RegistrySearchResponse, tags=["Managed MCP"])
async def search_registry(
    search: str = Query(min_length=1, max_length=100),
    cursor: Optional[str] = Query(None, max_length=500),
    _: AdminUser = Depends(get_current_user),
):
    """Search the official MCP registry by server name. Sends the search text to registry.modelcontextprotocol.io. To run
    a result, create a definition with its command and arguments (POST /api/byo-mcp) and deploy it."""
    try:
        result = await asyncio.to_thread(registry.search, search.strip(), cursor)
    except registry.RegistryError as e:
        raise HTTPException(status_code=502, detail={
            "error": "managed.registry_failed", "params": {"reason": str(e)},
            "fallback": f"The MCP registry could not be asked: {e}",
        })
    return RegistrySearchResponse(**asdict(result))


@router.get(
    "/api/marketplace/{catalog_id}",
    response_model=MarketplaceCatalogInfo,
    tags=["Managed MCP"],
)
async def get_catalog_entry(
    catalog_id: str,
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    entry = get_catalog_loader().get(catalog_id)
    if not entry:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "managed.catalog_not_found",
                "params": {"catalog_id": catalog_id},
                "fallback": f"Catalog '{catalog_id}' not found",
            },
        )
    return await asyncio.to_thread(_catalog_to_info, db, entry)


@router.post(
    "/api/marketplace/{catalog_id}/install",
    response_model=MarketplaceImageInstallResponse,
    tags=["Managed MCP"],
)
async def install_marketplace_image(
    catalog_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """"Install": load the docker image from catalog/images/<tar> (offline, via the docker SDK).

    First step of the three-state flow: install (docker load) -> deploy (POST /api/managed).
    Returns 404 when the tar does not exist; the error message includes the manual `docker load -i` command
    as a fallback.
    """
    entry = get_catalog_loader().get(catalog_id)
    if not entry:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "managed.catalog_not_found",
                "params": {"catalog_id": catalog_id},
                "fallback": f"Catalog '{catalog_id}' not found",
            },
        )

    image_ref = f"{entry.docker.image}:{entry.docker.tag}"
    orchestrator = get_orchestrator()

    # Already installed -> idempotent response
    if await asyncio.to_thread(orchestrator.image_exists, image_ref):
        return MarketplaceImageInstallResponse(
            success=True,
            message=f"Image '{image_ref}' already installed",
            image_installed=True,
        )

    tar_path = get_catalog_loader().image_tar_path(entry)
    if not tar_path.is_file():
        raise HTTPException(
            status_code=404,
            detail={
                "error": "managed.image_tar_not_found",
                "params": {"path": str(tar_path)},
                "fallback": (
                    f"Image tar not found: {tar_path}. Place the image tar at that path and retry, "
                    f"or run manually on the host: docker load -i {tar_path}"
                ),
            },
        )

    logger.info(f"Installing image for catalog={catalog_id}: tar={tar_path}, user={current_user.username}")
    progress = get_progress_registry()
    pkey = catalog_key(catalog_id)
    progress.begin(pkey, "install_image", "loading_image")
    try:
        # docker load reads the whole tar (can be several GB and minutes): must leave the event loop
        loaded_tags = await asyncio.to_thread(orchestrator.load_image, str(tar_path))
        progress.stage(pkey, "verifying_image", image_ref)
        # Verify that what was loaded actually contains the expected image (explicit error when the tar holds
        # the wrong content)
        image_installed = await asyncio.to_thread(orchestrator.image_exists, image_ref)
    except OrchestratorError as e:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "managed.image_load_failed",
                "params": {"reason": str(e)},
                "fallback": f"Image load failed: {e}",
            },
        )
    finally:
        progress.end(pkey)
    if not image_installed:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "managed.image_tar_mismatch",
                "params": {"expected": image_ref, "loaded": loaded_tags},
                "fallback": (
                    f"Tar loaded (tags={loaded_tags}) but it does not contain the image the catalog expects "
                    f"'{image_ref}'; check the tar content or the catalog's image/tag settings"
                ),
            },
        )

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.CREATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=catalog_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "install_image", "image": image_ref, "tags": loaded_tags},
    )
    return MarketplaceImageInstallResponse(
        success=True,
        message=f"Image '{image_ref}' installed",
        image_installed=True,
        loaded_tags=loaded_tags,
    )


@router.get("/api/managed/{process_id}/logs", tags=["Managed MCP"])
async def get_managed_logs(
    process_id: str,
    tail: int = 200,
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    """Get the container output of this managed process (including exited containers).

    When a container crashes, the cause of death only exists in its own log; without this endpoint
    you would have to run docker commands by hand.
    """
    try:
        ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    logs = await asyncio.to_thread(get_orchestrator().container_logs, process_id, tail)
    return {"process_id": process_id, "logs": logs}


# ---------- BYO (bring-your-own launch command) MCP definitions ----------
# Saving a launch command is equivalent to authorising arbitrary container execution, so only
# the logged-in owner may use these endpoints. Launch arguments are vetted by
# src/marketplace/argv_policy.py and secrets in them are masked in every API response.

def _byo_info(definition) -> ByoDefinitionInfo:
    """API view of a BYO definition: secrets in args are masked (the stored argv keeps them for launching)."""
    pin, ref = definition.current_version, BYODefinitionAdapter.package_ref(definition)
    return ByoDefinitionInfo(**dict(
        definition.to_dict(), args=mask_argv(definition.get_args()), pinned=pin.to_dict() if pin else None,
        pin_blocked=ref if isinstance(ref, str) else None,
        **{name: row.to_dict() for name, row in (("available", definition.available_version),
                                                 ("previous", definition.previous_version)) if row},
    ))


def _index_http_exc(e: package_index.PackageIndexError, package: str) -> HTTPException:
    if isinstance(e, package_index.PackageNotFoundError):
        return HTTPException(status_code=404, detail={
            "error": "byo.package_not_found", "params": {"package": package}, "fallback": str(e),
        })
    return HTTPException(status_code=502, detail={
        "error": "byo.package_index_failed", "params": {"reason": str(e)},
        "fallback": f"The package index could not be asked: {e}",
    })


@router.post("/api/byo-mcp", response_model=ByoDefinitionInfo, tags=["Managed MCP"])
async def create_byo_definition(
    request: ByoCreateRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Create a BYO MCP definition (paste the standard {command, args, env}).

    command/args are validated by the argv policy (command allowlist + args character allowlist).

    The version is pinned here when the package index can be asked. When it cannot (no internet access, a private
    package), the server is created all the same and starts as its command says: ``pinned`` is null.
    """
    try:
        definition = BYODefinitionAdapter.create_definition(
            db,
            name=request.name,
            command=request.command,
            args=request.args,
            container_port=request.container_port,
            env_schema=[e.model_dump() for e in request.env_schema],
            description=request.description,
            created_by_id=str(current_user.id),
        )
        version = None
        ref = BYODefinitionAdapter.package_ref(definition)
        if not isinstance(ref, str):
            try:
                resolved = await asyncio.to_thread(versions.resolve_dated, ref)
                version = BYODefinitionAdapter.pin(db, definition, resolved, current_user.audit_name).version
            except package_index.PackageIndexError as e:
                logger.warning(f"Custom server {definition.name} is not pinned: {e}")
    except AdapterError as e:
        raise _adapter_http_exc(e)

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.CREATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=str(definition.id),
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "create_byo_definition", "name": definition.name,
                 "command": definition.command, "args": mask_argv(definition.get_args()), "version": version},
    )
    return _byo_info(definition)


@router.post("/api/byo-mcp/{definition_id}/pin", response_model=ByoDefinitionInfo, tags=["Managed MCP"])
async def pin_byo_definition(
    definition_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Pin a definition that has no fixed version: the one its command names, or the newest. A running server is not
    restarted; the pin applies from its next start on."""
    try:
        definition = BYODefinitionAdapter.get_existing(db, definition_id)
        ref = BYODefinitionAdapter.package_ref(definition)
        if isinstance(ref, str):
            raise HTTPException(status_code=400, detail={
                "error": "byo.not_pinnable", "params": {"reason": ref},
                "fallback": f"The version of this server cannot be pinned ({ref})",
            })
        try:
            resolved = await asyncio.to_thread(versions.resolve_dated, ref)
        except package_index.PackageIndexError as e:
            raise _index_http_exc(e, ref.name)
        pin = BYODefinitionAdapter.pin(db, definition, resolved, current_user.audit_name)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=str(definition.id),
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "pin_byo_version", "name": definition.name, "package": pin.package_name,
                 "version": pin.version, "as_of": pin.as_of},
    )
    return _byo_info(definition)


def _pinned_definition(db: Session, definition_id: str):
    definition = BYODefinitionAdapter.get_existing(db, definition_id)
    if definition.current_version is None:
        raise HTTPException(status_code=409, detail={
            "error": "byo.not_pinned", "params": {}, "fallback": "This server's version is not pinned",
        })
    return definition


@router.post("/api/byo-mcp/{definition_id}/check", response_model=ByoDefinitionInfo, tags=["Managed MCP"])
async def check_byo_version(definition_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Ask npm or PyPI now whether a pinned server has a newer version. Nothing is installed: `available` shows it."""
    try:
        definition = _pinned_definition(db, definition_id)
        await asyncio.to_thread(versions.look_for_newer, db, definition)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    except package_index.PackageIndexError as e:
        raise _index_http_exc(e, definition.current_version.package_name)
    return _byo_info(definition)


@router.post("/api/byo-mcp/{definition_id}/upgrade", response_model=ByoVersionChangeResponse, tags=["Managed MCP"])
async def upgrade_byo_version(definition_id: str, body: ByoUpgradeRequest, http_request: Request,
                              db: Session = Depends(get_db), current_user: AdminUser = Depends(get_current_user)):
    """Apply the version on offer and restart the server if it is running. If the new version does not start, the old one
    is started again. New and changed tools wait for approval."""
    try:
        definition = _pinned_definition(db, definition_id)
        target = definition.available_version
        if target is None or target.version != body.version:
            raise BYODefinitionAdapter.version_not_offered(body.version)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    return await _change_byo_version(db, http_request, current_user, definition, target,
                                     demote_to=SERVER_VERSION_PREVIOUS, action="upgrade_byo_version")


@router.post("/api/byo-mcp/{definition_id}/rollback", response_model=ByoVersionChangeResponse, tags=["Managed MCP"])
async def rollback_byo_version(definition_id: str, http_request: Request, db: Session = Depends(get_db),
                               current_user: AdminUser = Depends(get_current_user)):
    """Go back to the version from before the last upgrade, one step only. The version left behind is on offer again."""
    try:
        definition = _pinned_definition(db, definition_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    target = definition.previous_version
    if target is None:
        raise HTTPException(status_code=409, detail={
            "error": "byo.no_previous_version", "params": {}, "fallback": "There is no earlier version to go back to",
        })
    return await _change_byo_version(db, http_request, current_user, definition, target,
                                     demote_to=SERVER_VERSION_AVAILABLE, action="rollback_byo_version")


async def _change_byo_version(db: Session, http_request: Request, user: AdminUser, definition, target, *, demote_to: str,
                              action: str) -> ByoVersionChangeResponse:
    kept, version, failure, process = definition.current_version.version, target.version, None, None
    try:
        process = await asyncio.to_thread(change_version, db, get_orchestrator(), definition, target,
                                          demote_to=demote_to, actor=user.audit_name)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    except VersionChangeFailed as e:
        failure = e
    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.FAILURE if failure else AuditStatus.SUCCESS,
        resource_id=str(definition.id),
        actor_type=ActorType.ADMIN,
        actor_id=str(user.id),
        actor_name=user.audit_name,
        details={"action": action, "name": definition.name, "from": kept, "to": version,
                 **({"error": str(failure), "restored": failure.restored} if failure else {})},
    )
    if failure:
        raise HTTPException(status_code=500, detail={
            "error": "byo.version_change_failed" if failure.restored else "byo.version_change_stuck",
            "params": {"version": version, "kept": kept, "reason": str(failure)},
            "fallback": f"Version {version} did not start: {failure}",
        })
    pending = await _sync_tools(db, process) if process is not None else None
    return ByoVersionChangeResponse(definition=_byo_info(definition), restarted=process is not None, tools_pending=pending)


async def _sync_tools(db: Session, process) -> Optional[int]:
    """Read the restarted server's tools so that new and changed ones show up as pending. Returns how many do."""
    service = ServiceAdapter.get_by_id(db, str(process.service_id))
    try:
        tools = await get_scanner().get_tools_list(
            host=service.host, port=service.port, path=service.mcp_path, protocol=service.protocol,
            auth_token=resolve_service_auth_token(db, service),
        )
    except Exception as e:
        logger.warning(f"{service.name} runs its new version, but its tools could not be read: {e}")
        return None
    listed = MCPToolAdapter.sync_tools(db, str(service.id), [t.to_mcp() for t in tools])
    return sum(t.state == "pending" for t in listed)


@router.get("/api/byo-mcp", response_model=ByoListResponse, tags=["Managed MCP"])
async def list_byo_definitions(
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    """List all BYO definitions."""
    defs = BYODefinitionAdapter.list_all(db)
    return ByoListResponse(
        definitions=[_byo_info(d) for d in defs],
        total_count=len(defs),
    )


@router.delete("/api/byo-mcp/{definition_id}", tags=["Managed MCP"])
async def delete_byo_definition(
    definition_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Delete a BYO definition (refused while deployed; uninstall first)."""
    try:
        BYODefinitionAdapter.delete_guarded(db, definition_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.DELETE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=definition_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "delete_byo_definition"},
    )
    return {"message": "BYO definition deleted"}


@router.post(
    "/api/byo-mcp/{definition_id}/deploy",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def deploy_byo_definition(
    definition_id: str,
    request: ByoDeployRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Deploy a BYO definition: bridge via supergateway inside the controlled container and expose 127.0.0.1:port."""
    try:
        definition = BYODefinitionAdapter.get_existing(db, definition_id)
        # single-instance: the same definition is already deployed -> 409
        ManagedMcpProcessAdapter.assert_not_installed(db, user_source_id(str(definition.id)))
    except AdapterError as e:
        raise _adapter_http_exc(e)

    # env vars validation: only keys declared in the definition schema are allowed (reject unknown keys)
    declared = {e["name"] for e in definition.get_env_schema()}
    extras = set(request.env_vars) - declared
    if extras:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "byo.unknown_env_vars",
                "params": {"extras": sorted(extras)},
                "fallback": f"Unknown env vars: {sorted(extras)}",
            },
        )

    name = _checked_process_name(request.name or definition.name)
    # Create the managed process: image=controlled base, catalog_id=user:<id> (the orchestrator resolves the
    # inner command from it)
    process = ManagedMcpProcessAdapter.create(
        db=db,
        name=name,
        catalog_id=user_source_id(str(definition.id)),
        docker_image=MCP_RUNTIME_IMAGE,
        # Deliberately no --rm: auto_remove deletes the log together with the container on exit,
        # leaving no way to find the cause of a crash (stop/uninstall already force-remove explicitly).
        # --init provides a PID 1 that reaps children, so processes spawned by supergateway do not become zombies.
        image_args="--init",
        image_command=None,
        env_vars=request.env_vars,
        port=request.port,
        created_by=str(current_user.id),
    )

    started_ok = True
    err_msg = None
    if request.auto_start:
        try:
            ManagedMcpProcessAdapter.set_desired_state(db, str(process.id), "running")
            process = await asyncio.to_thread(get_orchestrator().start, db, str(process.id))
        except Exception as e:
            started_ok = False
            err_msg = str(e)
            logger.error(f"BYO deploy: process created but start failed: {e}")
            ManagedMcpProcessAdapter.update_state(
                db, str(process.id), actual_state="failed", last_error=error_text(e),
            )
            process = ManagedMcpProcessAdapter.get_by_id(db, str(process.id))

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.CREATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS if started_ok else AuditStatus.FAILURE,
        resource_id=str(process.id),
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "deploy_byo", "definition_id": str(definition.id),
                 "auto_start": request.auto_start, "error": err_msg},
    )
    msg = (
        f"Deployed and started {name}" if started_ok and request.auto_start
        else f"Deployed {name} (start failed: {err_msg})" if not started_ok
        else f"Deployed {name} (not started)"
    )
    return ManagedActionResponse(
        success=started_ok, message=msg, process=_process_to_info(db, process),
    )


# ---------- Managed MCP endpoints ----------

@router.get(
    "/api/managed",
    response_model=ManagedListResponse,
    tags=["Managed MCP"],
)
async def list_managed(
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    procs = ManagedMcpProcessAdapter.list_all(db)
    return ManagedListResponse(
        processes=[_process_to_info(db, p) for p in procs],
        total_count=len(procs),
    )


@router.get(
    "/api/managed/{process_id}",
    response_model=ManagedProcessInfo,
    tags=["Managed MCP"],
)
async def get_managed(
    process_id: str,
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_user),
):
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    return _process_to_info(db, process)


@router.post(
    "/api/managed",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def install_managed(
    request: ManagedInstallRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Install from the catalog + (by default) start immediately"""
    logger.info(f"Install request: catalog={request.catalog_id}, name={request.name}, port={request.port}, user={current_user.username}")
    catalog = get_catalog_loader().get(request.catalog_id)
    if not catalog:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "managed.catalog_not_found",
                "params": {"catalog_id": request.catalog_id},
                "fallback": f"Catalog '{request.catalog_id}' not found",
            },
        )

    # Single instance check (logic lives in the adapter)
    try:
        ManagedMcpProcessAdapter.assert_not_installed(db, request.catalog_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    # Deploy precondition: the image must already be "installed" (offline two-phase flow; no automatic load,
    # guide the user explicitly)
    image_ref = f"{catalog.docker.image}:{catalog.docker.tag}"
    if not await asyncio.to_thread(get_orchestrator().image_exists, image_ref):
        tar_path = get_catalog_loader().image_tar_path(catalog)
        raise HTTPException(
            status_code=400,
            detail={
                "error": "managed.image_not_installed",
                "params": {"image": image_ref, "catalog_id": catalog.id},
                "fallback": (
                    f"Image '{image_ref}' is not installed yet. Run \"Install\" first "
                    f"(POST /api/marketplace/{catalog.id}/install), "
                    f"or run manually on the host: docker load -i {tar_path}"
                ),
            },
        )

    # Env vars validation (raises 400)
    _validate_env_vars(catalog, request.env_vars)

    # Create the DB row (port=None -> auto_port=True, port=int -> auto_port=False)
    name = _checked_process_name(request.name or catalog.id)
    process = ManagedMcpProcessAdapter.create(
        db=db,
        name=name,
        catalog_id=catalog.id,
        docker_image=f"{catalog.docker.image}:{catalog.docker.tag}",
        image_args=" ".join(catalog.docker.args),
        image_command=list(catalog.docker.command) if catalog.docker.command else None,
        env_vars=request.env_vars,
        port=request.port,
        created_by=str(current_user.id),
    )

    # auto_start by default
    started_ok = True
    err_msg = None
    if request.auto_start:
        try:
            ManagedMcpProcessAdapter.set_desired_state(db, str(process.id), "running")
            process = await asyncio.to_thread(get_orchestrator().start, db, str(process.id))
        except (OrchestratorError, Exception) as e:
            started_ok = False
            err_msg = str(e)
            logger.error(f"Install: process created but start failed: {e}")
            ManagedMcpProcessAdapter.update_state(
                db, str(process.id),
                actual_state="failed",
                last_error=error_text(e),
            )
            process = ManagedMcpProcessAdapter.get_by_id(db, str(process.id))

    # Audit
    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.CREATE_SERVICE,  # Reuses the existing enum; INSTALL_MANAGED could be added later
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS if started_ok else AuditStatus.FAILURE,
        resource_id=str(process.id),
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"catalog_id": catalog.id, "auto_start": request.auto_start, "error": err_msg},
    )

    msg = (
        f"Installed and started {catalog.name}" if started_ok and request.auto_start
        else f"Installed {catalog.name} (start failed: {err_msg})" if not started_ok
        else f"Installed {catalog.name} (not started)"
    )
    return ManagedActionResponse(
        success=started_ok,
        message=msg,
        process=_process_to_info(db, process),
    )


@router.post(
    "/api/managed/{process_id}/start",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def start_managed(
    process_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    logger.info(f"Start request: process_id={process_id}, user={current_user.username}")
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    try:
        ManagedMcpProcessAdapter.set_desired_state(db, process_id, "running")
        process = await asyncio.to_thread(get_orchestrator().start, db, process_id)
    except OrchestratorError as e:
        ManagedMcpProcessAdapter.update_state(
            db, process_id, actual_state="failed", last_error=error_text(e),
        )
        raise _orchestrator_http_exc(e, "managed.start_failed", "Start failed")

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=process_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "start_managed"},
    )
    return ManagedActionResponse(
        success=True, message=f"Started {process.name}",
        process=_process_to_info(db, process),
    )


@router.post(
    "/api/managed/{process_id}/stop",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def stop_managed(
    process_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    logger.info(f"Stop request: process_id={process_id}, user={current_user.username}")
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    try:
        ManagedMcpProcessAdapter.set_desired_state(db, process_id, "stopped")
        process = await asyncio.to_thread(get_orchestrator().stop, db, process_id)
    except OrchestratorError as e:
        # the orchestrator already left actual_state=stop_failed + last_error on the process
        raise _orchestrator_http_exc(e, "managed.stop_failed", "Stop failed")

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=process_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "stop_managed"},
    )
    return ManagedActionResponse(
        success=True, message=f"Stopped {process.name}",
        process=_process_to_info(db, process),
    )


@router.put(
    "/api/managed/{process_id}/env-vars",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def update_env_vars(
    process_id: str,
    request: ManagedUpdateEnvRequest,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Overwrite env vars (plaintext in, stored encrypted). Auto-restarts to apply them if currently running."""
    logger.info(f"Update env vars: process_id={process_id}, keys={list(request.env_vars.keys())}, user={current_user.username}")
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    if is_user_source(process.catalog_id):
        # BYO: the definition's env schema plays the catalog's role (same rule as deploy: no undeclared keys)
        definition = BYODefinitionAdapter.get_by_id(db, process.catalog_id.split(":", 1)[1])
        if not definition:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "byo.definition_not_found",
                    "params": {"definition_id": process.catalog_id},
                    "fallback": f"BYO definition '{process.catalog_id}' not found",
                },
            )
        declared = {e["name"] for e in definition.get_env_schema()}
        extras = set(request.env_vars) - declared
        if extras:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "byo.unknown_env_vars",
                    "params": {"extras": sorted(extras)},
                    "fallback": f"Unknown env vars: {sorted(extras)}",
                },
            )
    else:
        catalog = get_catalog_loader().get(process.catalog_id)
        if not catalog:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "managed.catalog_removed_from_image",
                    "params": {"catalog_id": process.catalog_id},
                    "fallback": f"Catalog '{process.catalog_id}' not found (removed from the image?)",
                },
            )
        _validate_env_vars(catalog, request.env_vars)

    # stop -> write -> start as one operation under the process's lock (no start/stop can interleave)
    try:
        process, was_running = await asyncio.to_thread(
            get_orchestrator().update_env_and_restart, db, process_id, request.env_vars,
        )
    except OrchestratorError as e:
        AuditService.log_from_request(
            db=db, request=http_request,
            action=AuditAction.UPDATE_SERVICE,
            resource_type=ResourceType.SERVICE,
            status=AuditStatus.FAILURE,
            resource_id=process_id,
            actor_type=ActorType.ADMIN,
            actor_id=str(current_user.id),
            actor_name=current_user.audit_name,
            details={"action": "update_env_vars", "keys": list(request.env_vars.keys()), "error": str(e)},
        )
        current = ManagedMcpProcessAdapter.get_by_id(db, process_id)
        if current is not None and current.actual_state == "stop_failed":
            # the stop failed first: nothing was written
            raise _orchestrator_http_exc(e, "managed.stop_failed", "Env vars not updated, stop failed")
        raise _orchestrator_http_exc(e, "managed.env_updated_restart_failed", "Env updated but restart failed")

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=process_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "update_env_vars", "keys": list(request.env_vars.keys())},
    )
    return ManagedActionResponse(
        success=True,
        message=("Env vars updated and restarted" if was_running
                 else "Env vars updated (process not running)"),
        process=_process_to_info(db, process),
    )


@router.put("/api/managed/{process_id}/limits", response_model=ManagedActionResponse, tags=["Managed MCP"])
async def update_limits(
    process_id: str,
    limits: ServerLimits,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Change what a server's container may use. Restarts it if it is running, otherwise the next start uses it."""
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)
    orchestrator = get_orchestrator()
    if orchestrator.runtime.name != "docker":
        raise HTTPException(status_code=409, detail={
            "error": "managed.limits_need_docker", "params": {},
            "fallback": "Limits need Docker: without it servers run as local processes",
        })

    before, failure, restarted = asdict(limits_of((process.image_args or "").split())), None, False
    try:
        process, restarted = await asyncio.to_thread(
            orchestrator.update_limits_and_restart, db, process_id, Limits(**limits.model_dump()))
    except OrchestratorError as e:
        failure = e
    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.UPDATE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.FAILURE if failure else AuditStatus.SUCCESS,
        resource_id=process_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"action": "update_limits", "from": before, "to": limits.model_dump(),
                 **({"error": str(failure)} if failure else {})},
    )
    if failure:
        db.refresh(process)
        if process.actual_state == "stop_failed":       # the stop failed first: nothing was written
            raise _orchestrator_http_exc(failure, "managed.stop_failed", "Limits not changed, stop failed")
        raise _orchestrator_http_exc(failure, "managed.limits_restart_failed", "Limits changed but restart failed")
    return ManagedActionResponse(
        success=True,
        message="Limits changed and server restarted" if restarted else "Limits changed (server not running)",
        process=_process_to_info(db, process),
    )


@router.delete(
    "/api/managed/{process_id}",
    response_model=ManagedActionResponse,
    tags=["Managed MCP"],
)
async def uninstall_managed(
    process_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: AdminUser = Depends(get_current_user),
):
    """Uninstall: stop -> delete Service row -> delete tokens + usage -> delete process row"""
    logger.info(f"Uninstall request: process_id={process_id}, user={current_user.username}")
    try:
        process = ManagedMcpProcessAdapter.get_existing(db, process_id)
    except AdapterError as e:
        raise _adapter_http_exc(e)

    name = process.name
    catalog_id = process.catalog_id

    # 1. Stop. A missing / already stopped instance is success; any other failure aborts the uninstall -- the
    #    instance may still be running, and deleting its record would orphan it (nothing could stop it later).
    try:
        await asyncio.to_thread(get_orchestrator().stop, db, process_id)
    except OrchestratorError as e:
        logger.error(f"Uninstall of {name} aborted: stop failed: {e}")
        AuditService.log_from_request(
            db=db, request=http_request,
            action=AuditAction.DELETE_SERVICE,
            resource_type=ResourceType.SERVICE,
            status=AuditStatus.FAILURE,
            resource_id=process_id,
            actor_type=ActorType.ADMIN,
            actor_id=str(current_user.id),
            actor_name=current_user.audit_name,
            details={"catalog_id": catalog_id, "name": name, "error": str(e)},
        )
        if isinstance(e, RuntimeUnavailable):
            raise _orchestrator_http_exc(e, "managed.uninstall_stop_failed", "Uninstall aborted")
        raise HTTPException(
            status_code=500,
            detail={
                "error": "managed.uninstall_stop_failed",
                "params": {"reason": str(e)},
                "fallback": f"Uninstall aborted: the instance could not be stopped and may still be running: {e}",
            },
        )

    # 2+3. Clean up Service-related data + delete the process row (logic lives in the adapter)
    ManagedMcpProcessAdapter.purge_with_service(db, process, logger)

    AuditService.log_from_request(
        db=db, request=http_request,
        action=AuditAction.DELETE_SERVICE,
        resource_type=ResourceType.SERVICE,
        status=AuditStatus.SUCCESS,
        resource_id=process_id,
        actor_type=ActorType.ADMIN,
        actor_id=str(current_user.id),
        actor_name=current_user.audit_name,
        details={"catalog_id": catalog_id, "name": name},
    )
    return ManagedActionResponse(
        success=True,
        message=f"Uninstalled {name}",
        process=None,
    )
