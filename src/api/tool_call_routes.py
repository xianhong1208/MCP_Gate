"""Reported tool calls (#41) for the console: the rows servers send to POST /oauth/calls (src/oauth/tool_calls.py).

Console session required, like the audit log. Read only: calls come from servers and leave by retention.
"""

from __future__ import annotations

from datetime import timedelta
from typing import List, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from db import get_db
from db.models import TOOL_CALL_OUTCOMES, AdminUser, format_datetime, local_now
from src.adapters import ToolCallAdapter
from src.identity import get_current_user

router = APIRouter(tags=["Tool calls"])


class ToolCallInfo(BaseModel):
    id: str
    started_at: str
    duration_ms: Optional[int]
    tool_name: str
    outcome: str
    reason: Optional[str]
    service_id: Optional[str]
    service_name: Optional[str]   # None once the server was deleted; the audience still says which one it was
    audience: str
    sub: str
    user_email: Optional[str]     # None for a client's own token (client_credentials) and a deleted user
    client_id: Optional[str]
    client_name: Optional[str]
    token_kind: str
    token_label: Optional[str]
    jti: str


class ToolCallListResponse(BaseModel):
    calls: List[ToolCallInfo]
    total_count: int
    page: int
    page_size: int


class ToolStats(BaseModel):
    service_id: Optional[str]
    service_name: Optional[str]
    audience: Optional[str]       # only for a deleted server
    tool_name: str
    calls: int                    # every outcome below
    ok: int
    error: int
    invalid_arguments: int
    cancelled: int
    denied: int
    error_rate: Optional[float]   # error / (ok + error + cancelled), the calls that reached the tool; None without any
    p50_ms: Optional[int]
    p95_ms: Optional[int]


class ToolStatsResponse(BaseModel):
    tools: List[ToolStats]
    total_count: int


MAX_TOOLS = 500


@router.get("/api/tool-calls/stats", response_model=ToolStatsResponse)
def tool_call_stats(
    service_id: Optional[UUID] = Query(None),
    tool: Optional[str] = Query(None, description="part of the tool name"),
    caller: Optional[str] = Query(None, description="part of the user's email or name, the client or the token label"),
    hours: Optional[int] = Query(None, ge=1, le=87600, description="only calls started in the last N hours"),
    db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user),
):
    """Error rate and latency per tool, the 500 most called first. Calls to unknown tools are not counted."""
    since = local_now() - timedelta(hours=hours) if hours else None
    rows, total = ToolCallAdapter.stats_by_tool(db, service_id=service_id, tool=tool, caller=caller, since=since,
                                                limit=MAX_TOOLS)
    tools = []
    for r in rows:
        ran = r["ok"] + r["error"] + r["cancelled"]
        r["service_id"] = str(r["service_id"]) if r["service_id"] else None
        tools.append(ToolStats(**r, error_rate=r["error"] / ran if ran else None))
    return ToolStatsResponse(tools=tools, total_count=total)


@router.get("/api/tool-calls", response_model=ToolCallListResponse)
def list_tool_calls(
    service_id: Optional[UUID] = Query(None),
    tool: Optional[str] = Query(None, description="part of the tool name"),
    outcome: Optional[Literal[TOOL_CALL_OUTCOMES]] = Query(None),
    caller: Optional[str] = Query(None, description="part of the user's email or name, the client or the token label"),
    hours: Optional[int] = Query(None, ge=1, le=87600, description="only calls started in the last N hours"),
    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=10000),
    db: Session = Depends(get_db), _: AdminUser = Depends(get_current_user),
):
    """Tool calls the servers reported, newest first, with filters and paging."""
    since = local_now() - timedelta(hours=hours) if hours else None
    rows, total = ToolCallAdapter.search(db, service_id=service_id, tool=tool, outcome=outcome, caller=caller,
                                         since=since, limit=page_size, offset=(page - 1) * page_size)
    return ToolCallListResponse(
        calls=[ToolCallInfo(
            id=str(c.id), started_at=format_datetime(c.started_at), duration_ms=c.duration_ms, tool_name=c.tool_name,
            outcome=c.outcome, reason=c.reason, service_id=str(c.service_id) if c.service_id else None,
            service_name=service_name, audience=c.audience, sub=c.sub, user_email=email, client_id=c.client_id,
            client_name=c.client_name, token_kind=c.token_kind, token_label=c.token_label, jti=c.jti,
        ) for c, service_name, email in rows],
        total_count=total, page=page, page_size=page_size,
    )
