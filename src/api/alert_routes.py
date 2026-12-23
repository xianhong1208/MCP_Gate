"""Alerts (#45): the open and past ones, and the settings of the built-in rules. Console session, changes audited."""

from __future__ import annotations

from typing import Dict, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, StrictBool, StrictInt
from sqlalchemy.orm import Session

from db import get_db
from db.models import AdminUser
from src.adapters import AlertAdapter
from src.adapters.exceptions import AdapterError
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
