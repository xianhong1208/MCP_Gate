"""Alerts (#45): the open and past ones, the settings of the built-in rules, and the channels alerts are sent to.
Console session, changes audited."""

from __future__ import annotations

import uuid
from typing import Annotated, Dict, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, StrictBool, StrictInt, StringConstraints
from sqlalchemy.orm import Session

from db import get_db
from db.models import AdminUser
from src.adapters import AlertAdapter, AlertChannelAdapter
from src.adapters.exceptions import AdapterError
from src.alerts.deliver import send_test
from src.alerts.evaluate import rule_settings
from src.alerts.rules import RULES
from src.api.access_routes import _adapter_exc, _audit
from src.audit import AuditAction, ResourceType
from src.identity import get_current_user

router = APIRouter(tags=["Alerts"])


class RuleRequest(BaseModel):
    enabled: StrictBool
    settings: Dict[str, StrictInt] = Field(default_factory=dict, max_length=16)


def _rule_info(name: str, enabled: bool, settings: dict) -> dict:
    return {"rule": name, "enabled": enabled, "settings": [
        {"name": key, "value": settings[key], "default": limit.default, "min": limit.minimum, "max": limit.maximum}
        for key, limit in RULES[name].limits.items()]}


@router.get("/api/alerts")
def list_alerts(state: Literal["open", "closed", "all"] = Query("open"), page: int = Query(1, ge=1),
                page_size: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
                _: AdminUser = Depends(get_current_user)):
    """Alerts, the latest opened first. `open_count` is how many are open, whatever `state` asks for."""
    alerts, total = AlertAdapter.search(db, state=state, limit=page_size, offset=(page - 1) * page_size)
    return {"alerts": [a.to_dict() for a in alerts], "total_count": total, "page": page, "page_size": page_size,
            "open_count": AlertAdapter.search(db, state="open", limit=0, offset=0)[1]}


@router.get("/api/alerts/rules")
def list_rules(db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    return {"rules": [_rule_info(name, *current) for name, current in rule_settings(db).items()]}


@router.put("/api/alerts/rules/{rule}")
def set_rule(rule: str, body: RuleRequest, request: Request, db: Session = Depends(get_db),
             user: AdminUser = Depends(get_current_user)):
    """Switch a rule on or off and set its limits, for every server. Applies with the next evaluation, within a
    minute; the open alerts of a rule that is switched off close."""
    before = rule_settings(db).get(rule)
    try:
        AlertAdapter.set_rule(db, {name: r.limits for name, r in RULES.items()}, rule, enabled=body.enabled,
                              settings=body.settings, actor=user.audit_name)
    except AdapterError as e:
        raise _adapter_exc(e)
    after = rule_settings(db)[rule]
    _audit(db, request, user, AuditAction.ALERT_RULE_UPDATE, ResourceType.SYSTEM, rule,
           {"before": {"enabled": before[0], **before[1]}, "after": {"enabled": after[0], **after[1]}})
    return _rule_info(rule, *after)


# ---- channels ---------------------------------------------------------------------------------------------------

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class ChannelRequest(BaseModel):
    name: Name
    type: Literal["discord", "slack", "teams", "webhook"]
    url: str
    enabled: StrictBool = True


class ChannelUpdateRequest(BaseModel):
    name: Name
    url: Optional[str] = None
    enabled: StrictBool


def _channel(db, channel_id):
    try:
        return AlertChannelAdapter.get_existing(db, channel_id)
    except AdapterError as e:
        raise _adapter_exc(e)


def _channel_audit(channel) -> dict:
    return {"name": channel.name, "type": channel.type, "url": channel.url_hint, "enabled": channel.enabled}


@router.get("/api/alerts/channels")
def list_channels(db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """`url` is the host and the last 4 characters; the whole URL is never shown again."""
    return {"channels": [c.to_dict() for c in AlertChannelAdapter.list_all(db)]}


@router.post("/api/alerts/channels", status_code=201)
def add_channel(body: ChannelRequest, request: Request, db: Session = Depends(get_db),
                user: AdminUser = Depends(get_current_user)):
    """Alerts that open from now on are sent there. For a webhook the answer has `secret`, which signs the messages and
    is shown only this once."""
    try:
        channel, secret = AlertChannelAdapter.add(db, name=body.name, channel_type=body.type, url=body.url,
                                                  enabled=body.enabled, actor=user.audit_name)
    except AdapterError as e:
        raise _adapter_exc(e)
    _audit(db, request, user, AuditAction.ALERT_CHANNEL_CREATE, ResourceType.SYSTEM, str(channel.id),
           _channel_audit(channel))
    return {**channel.to_dict(), **({"secret": secret} if secret else {})}


@router.put("/api/alerts/channels/{channel_id}")
def change_channel(channel_id: uuid.UUID, body: ChannelUpdateRequest, request: Request, db: Session = Depends(get_db),
                   user: AdminUser = Depends(get_current_user)):
    """Leave out `url` to keep it. Switching a channel off drops what waits for it."""
    before = _channel_audit(_channel(db, channel_id))
    try:
        channel = AlertChannelAdapter.change(db, channel_id, name=body.name, enabled=body.enabled, url=body.url)
    except AdapterError as e:
        raise _adapter_exc(e)
    _audit(db, request, user, AuditAction.ALERT_CHANNEL_UPDATE, ResourceType.SYSTEM, str(channel.id),
           {"before": before, "after": _channel_audit(channel), "url_changed": body.url is not None})
    return channel.to_dict()


@router.delete("/api/alerts/channels/{channel_id}")
def delete_channel(channel_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: AdminUser = Depends(get_current_user)):
    channel = _channel(db, channel_id)
    details = _channel_audit(channel)
    AlertChannelAdapter.delete(db, channel)
    _audit(db, request, user, AuditAction.ALERT_CHANNEL_DELETE, ResourceType.SYSTEM, str(channel_id), details)
    return {"success": True}


@router.post("/api/alerts/channels/{channel_id}/test")
def test_channel(channel_id: uuid.UUID, db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user)):
    """Send a test message now, also to a channel that is off. `error` is null when the channel took it."""
    return {"error": send_test(db, _channel(db, channel_id))}
