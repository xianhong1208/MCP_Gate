"""Quotas on tool calls (#43): limits per minute and per day for a server's tools. Console session, audited."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, StrictInt
from sqlalchemy.orm import Session

from db import get_db
from db.models import SUBJECT_CLIENT, SUBJECT_PAT, SUBJECT_USER, AdminUser, ToolQuota
from src.adapters import ToolQuotaAdapter
from src.adapters.exceptions import AdapterError
from src.api.access_routes import _adapter_exc, _audit, _checked_length, _service, _subject_label
from src.audit import AuditAction, ResourceType
from src.identity import get_current_user
from src.tool_policy.validation import MAX_TOOLS_PER_RULE
from src.utils.field_limits import column_limit

router = APIRouter(tags=["Quotas"])
TOP_CALLERS = 5


class QuotaSubject(BaseModel):
    kind: str = Field(..., max_length=16)
    id: Optional[str] = Field(None, max_length=512)


class QuotaRequest(BaseModel):
    subject: QuotaSubject
    tools: List[str] = Field(..., max_length=MAX_TOOLS_PER_RULE * 2)
    per_minute: Optional[StrictInt] = None
    per_day: Optional[StrictInt] = None
    note: Optional[str] = None


def _fields(body: QuotaRequest) -> dict:
    _checked_length("note", (body.note or "").strip() or None, column_limit(ToolQuota.note))
    return {"subject_kind": body.subject.kind, "subject_id": body.subject.id, "tools": body.tools,
            "per_minute": body.per_minute, "per_day": body.per_day, "note": body.note}


def _info(db, quota: ToolQuota) -> dict:
    data = quota.to_dict()
    data["subject"]["label"] = _subject_label(db, quota.subject_kind, quota.subject_id)
    return data


def _usage(db, quota: ToolQuota, used: dict) -> Optional[dict]:
    if quota.per_day is None:
        return None
    top = sorted(used.items(), key=lambda item: (-item[1], item[0]))[:TOP_CALLERS]
    kind = quota.subject_kind if quota.subject_kind in (SUBJECT_PAT, SUBJECT_CLIENT) else SUBJECT_USER
    return {"callers": len(used), "top": [
        # a client's own token has the client_id as its sub
        {"id": i, "label": _subject_label(db, kind, i) or _subject_label(db, SUBJECT_CLIENT, i), "calls": calls}
        for i, calls in top]}


def _audited(quota: dict) -> dict:
    return {"subject": {"kind": quota["subject"]["kind"], "id": quota["subject"]["id"]},
            **{k: quota[k] for k in ("tools", "per_minute", "per_day", "note")}}


@router.get("/api/services/{service_id}/quotas")
def list_quotas(service_id: str, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """The server's quotas. One with a daily limit has `usage_today`: how many callers used it and the ones that used it
    most, counted from the calls the server reported."""
    service = _service(db, service_id)
    used = ToolQuotaAdapter.usage_today(db, service.effective_audience, ToolQuotaAdapter.for_server(db, service))["used"]
    quotas = [{**_info(db, q), "usage_today": _usage(db, q, used.get(str(q.id), {}))}
              for q in ToolQuotaAdapter.list_all(db, service)]
    return {"service_id": str(service.id), "quotas": quotas, "total": len(quotas)}


@router.post("/api/services/{service_id}/quotas", status_code=201)
def create_quota(service_id: str, body: QuotaRequest, request: Request, db: Session = Depends(get_db),
                 user: AdminUser = Depends(get_current_user)):
    """Limit the calls to `tools` (together; `["*"]` = every tool) per minute, per day or both. The subject is a
    personal access token (`pat`, its jti), a client, a user, a group (each member has the whole limit) or `everyone`
    without an id (each caller has the whole limit). A call needs room in every quota that matches it."""
    service = _service(db, service_id)
    fields = _fields(body)
    try:
        quota = ToolQuotaAdapter.create(db, service, actor=user.audit_name, **fields)
    except AdapterError as e:
        raise _adapter_exc(e)
    info = _info(db, quota)
    _audit(db, request, user, AuditAction.TOOL_QUOTA_CREATE, ResourceType.SERVICE, str(service.id),
           {"quota_id": info["id"], "service": service.name, **_audited(info)})
    return info


@router.put("/api/services/{service_id}/quotas/{quota_id}")
def update_quota(service_id: str, quota_id: str, body: QuotaRequest, request: Request, db: Session = Depends(get_db),
                 user: AdminUser = Depends(get_current_user)):
    """Replace a quota's subject, tools, limits and note. Calls already made still count."""
    service = _service(db, service_id)
    fields = _fields(body)
    try:
        quota, before = ToolQuotaAdapter.update(db, service, quota_id, **fields)
    except AdapterError as e:
        raise _adapter_exc(e)
    info = _info(db, quota)
    _audit(db, request, user, AuditAction.TOOL_QUOTA_UPDATE, ResourceType.SERVICE, str(service.id),
           {"quota_id": info["id"], "service": service.name, "before": _audited(before), "after": _audited(info)})
    return info


@router.delete("/api/services/{service_id}/quotas/{quota_id}")
def delete_quota(service_id: str, quota_id: str, request: Request, db: Session = Depends(get_db),
                 user: AdminUser = Depends(get_current_user)):
    service = _service(db, service_id)
    try:
        before = ToolQuotaAdapter.delete(db, service, quota_id)
    except AdapterError as e:
        raise _adapter_exc(e)
    _audit(db, request, user, AuditAction.TOOL_QUOTA_DELETE, ResourceType.SERVICE, str(service.id),
           {"quota_id": before["id"], "service": service.name, **_audited(before)})
    return {"message": "Quota deleted", "id": before["id"]}
