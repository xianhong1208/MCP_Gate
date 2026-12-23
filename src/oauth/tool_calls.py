"""Tool call reports (#41): what a server's middleware tells MCP Gate about the tool calls it answered.

Servers verify tokens offline, so MCP Gate never sees a call. The server sends them in batches to
``POST /oauth/calls``, authenticated like the revocation feed (a console-registered confidential client bound to one
server as its resource server), and each becomes a row of ``tool_calls``: tool, caller, outcome, reason code, start
time and duration. Arguments, results and error messages are not part of a report.

The caller is not taken from the report: it names the token (``jti``) and MCP Gate looks up client and user, so a
server can only record calls made with tokens issued for it. Client and user are copied into the row because token
records are deleted a week after they expire.
"""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from db.models import TOOL_CALL_OUTCOMES, OAuthClient, ToolCall, local_now
from src import telemetry
from src.adapters import OAuthTokenAdapter, ServiceAdapter, ToolCallAdapter
from src.audit import ActorType, AuditAction, AuditService, AuditStatus, ResourceType
from src.oauth.errors import OAuthError
from src.oauth.service import resource_server_audience
from src.utils.field_limits import clip, column_limit

MAX_REPORTED_CALLS = 500
MAX_DURATION_MS = 2**31 - 1         # the column is a 32-bit INTEGER on PostgreSQL
MAX_DROPPED = 1_000_000_000

_CALL_ID = re.compile(r"[A-Za-z0-9_-]{8,64}")
_JTI = re.compile(r"[A-Za-z0-9_-]{1,64}")
# NUL is refused by PostgreSQL and a lone surrogate (valid in a JSON string) cannot be encoded as UTF-8
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def _invalid(index: int, problem: str) -> OAuthError:
    return OAuthError("invalid_request", f"calls[{index}]: {problem}")


def _number(value) -> Optional[float]:
    """A finite JSON number, else None (json.loads also reads NaN and Infinity)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _text(value: str, limit: int) -> str:
    return clip(_UNSTORABLE.sub("\ufffd", value), limit)


def _parse(index: int, call, now: datetime) -> dict:
    """One reported call as column values, plus its jti.

    The tool name is whatever the caller asked for, so it is made to fit rather than refused: one odd name must not
    keep the other calls of the batch out of the log. The other fields are written by the server's middleware, and a
    wrong one is an error in it."""
    if not isinstance(call, dict):
        raise _invalid(index, "must be an object")
    call_id, jti, tool = call.get("call_id"), call.get("jti"), call.get("tool")
    if not isinstance(call_id, str) or not _CALL_ID.fullmatch(call_id):
        raise _invalid(index, "call_id must be 8 to 64 letters, digits, '-' or '_'")
    if not isinstance(jti, str) or not _JTI.fullmatch(jti):
        raise _invalid(index, "jti must be a token id")
    if not isinstance(tool, str) or not tool:
        raise _invalid(index, "tool must be a name")
    outcome = call.get("outcome")
    if outcome not in TOOL_CALL_OUTCOMES:
        raise _invalid(index, f"outcome must be one of {', '.join(TOOL_CALL_OUTCOMES)}")
    reason = call.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise _invalid(index, "reason must be a string")
    duration = call.get("duration_ms")
    if duration is not None:
        duration = _number(duration)
        if duration is None or duration < 0:
            raise _invalid(index, "duration_ms must be a number, 0 or more")
        duration = min(round(duration), MAX_DURATION_MS)
    started = _number(call.get("started_at"))
    try:
        started_at = datetime.fromtimestamp(started)  # local naive, like every stored timestamp
    except (TypeError, ValueError, OverflowError, OSError):
        raise _invalid(index, "started_at must be a unix timestamp")
    return {
        "call_id": call_id,
        "jti": jti,
        "tool_name": _text(tool, column_limit(ToolCall.tool_name)),
        "outcome": outcome,
        "reason": _text(reason, column_limit(ToolCall.reason)) if reason else None,
        "duration_ms": duration,
        "started_at": min(started_at, now),  # a server whose clock runs ahead still gets its calls recorded
        "received_at": now,
    }


def _dropped(raw) -> int:
    try:
        dropped = int(raw or 0)
    except ValueError:
        dropped = -1
    if not 0 <= dropped <= MAX_DROPPED:
        raise OAuthError("invalid_request", f"dropped must be between 0 and {MAX_DROPPED}")
    return dropped


def report_calls(db: Session, *, caller: OAuthClient, calls, dropped=None, ip: Optional[str] = None,
                 request_path: Optional[str] = None) -> dict:
    """Record a batch of tool calls. ``calls`` is a list of {call_id, jti, tool, outcome, reason?, started_at (unix),
    duration_ms?}. All or nothing: a malformed entry refuses the batch before anything is written.

    Sending a batch again is safe: a ``call_id`` this server reported before is counted as a duplicate and the first
    report stands. ``unknown`` lists the call_ids whose token is not one of this server's; those are not stored.
    ``dropped`` is how many calls the server had to discard since its last report (its queue was full); it goes to
    the audit log, so a gap in the calls is visible."""
    audience = resource_server_audience(caller)
    if audience is None:
        raise OAuthError("unauthorized_client",
                         "only a client registered in the console as a server's resource server may report tool calls",
                         403)
    if not isinstance(calls, list):
        raise OAuthError("invalid_request", "calls must be an array")
    if len(calls) > MAX_REPORTED_CALLS:
        raise OAuthError("invalid_request", f"at most {MAX_REPORTED_CALLS} calls per report")
    dropped = _dropped(dropped)
    now = local_now()
    parsed = [_parse(i, call, now) for i, call in enumerate(calls)]

    tokens = {t.jti: t for t in OAuthTokenAdapter.list_by_jtis(db, {c["jti"] for c in parsed})
              if t.kind in ("access", "pat") and t.audience == audience}
    rows, unknown = {}, []
    for call in parsed:
        token = tokens.get(call["jti"])
        if token is None:
            unknown.append(call["call_id"])
            continue
        rows.setdefault(call["call_id"], {
            **call,
            "audience": audience,
            "service_id": token.service_id,
            "token_kind": token.kind,
            "token_label": token.label,
            "client_id": token.client_id,
            "client_name": token.client.client_name if token.client else token.client_name_snapshot,
            "sub": token.sub,
        })
    new = ToolCallAdapter.record_many(db, audience, list(rows.values()))
    if new:
        service = ServiceAdapter.get_by_audience(db, audience)
        telemetry.tool_calls(service.name if service else None, new)
    accepted = len(new)
    duplicates = len(parsed) - len(unknown) - accepted
    # A batch of nothing but duplicates is a retry whose answer was lost: its gap is already in the audit log
    if dropped and not (parsed and duplicates == len(parsed)):
        AuditService.log(
            db=db, action=AuditAction.TOOL_CALLS_DROPPED, resource_type=ResourceType.SERVICE,
            status=AuditStatus.FAILURE, resource_id=audience, actor_type=ActorType.API, actor_id=caller.client_id,
            actor_name=caller.client_name, ip_address=ip, request_path=request_path, request_method="POST",
            details={"dropped": dropped},
        )
    return {"accepted": accepted, "duplicates": duplicates, "unknown": unknown}
