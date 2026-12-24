"""The built-in alert rules (#45).

A rule looks at the database and answers which things are wrong now: ``{key: details}``. The key names the thing (a
server, a tool, a caller), so the same problem keeps one alert (src/alerts/evaluate.py). Something that happened, like a
token replay, counts as "now" for EVENT_MINUTES.

Details name servers, tools and callers and hold numbers; never arguments, results, error messages or a tool's
description, which can carry text meant to fool whoever reads the alert.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Callable, NamedTuple, Optional

from db.models import SUBJECT_CLIENT, SUBJECT_PAT
from src.adapters import (
    AdminUserAdapter, AuditLogAdapter, MCPToolAdapter, OAuthClientAdapter, OAuthTokenAdapter, ServiceAdapter,
    ToolCallAdapter, ToolQuotaAdapter,
)
from src.audit import AuditAction, AuditStatus
from src.oauth.service import feed_status

EVENT_MINUTES = 60


class Limit(NamedTuple):
    default: int
    minimum: int
    maximum: int


class Rule(NamedTuple):
    find: Callable  # (db, now, settings) -> {key: details}
    limits: dict


def _server(service) -> dict:
    return {"service_id": str(service.id), "server": service.name}


def _by_audience(db) -> dict:
    return {s.effective_audience: s for s in ServiceAdapter.list_active(db)}


def _server_of(audience: str, servers: dict) -> dict:
    service = servers.get(audience)
    return _server(service) if service else {"service_id": None, "server": audience}


def _server_offline(db, now, settings) -> dict:
    return {str(s.id): _server(s) for s in ServiceAdapter.list_active(db) if s.health_status == "offline"}


def _feed_stale(db, now, settings) -> dict:
    """A server that read the policy feed before and no longer does: approvals, rules and quotas changed since then do
    not reach it. Not while it is offline: that has its own alert."""
    found = {}
    for service in ServiceAdapter.list_active(db):
        if service.health_status != "offline":
            status = feed_status(db, service.effective_audience, "policy_polled_at")
            if status["state"] == "stale":
                found[str(service.id)] = {**_server(service), "last_poll": status["last_poll"]}
    return found


def _calls_dropped(db, now, settings) -> dict:
    servers = _by_audience(db)
    return {audience: _server_of(audience, servers) for audience, _, _ in AuditLogAdapter.count_since(
        db, now - timedelta(minutes=EVENT_MINUTES), [AuditAction.TOOL_CALLS_DROPPED])}


def _tool_errors(db, now, settings) -> dict:
    """The console's error rate: errors among the calls that reached the tool."""
    tools: dict = {}
    for audience, tool, outcome, calls in ToolCallAdapter.outcomes_since(
            db, now - timedelta(minutes=settings["minutes"])):
        counts = tools.setdefault((audience, tool), {"calls": 0, "errors": 0})
        counts["calls"] += calls
        if outcome == "error":
            counts["errors"] += calls
    servers = _by_audience(db)
    return {f"{audience} {tool}": {**_server_of(audience, servers), "tool": tool, **counts}
            for (audience, tool), counts in tools.items()
            if counts["calls"] >= settings["min_calls"] and counts["errors"] * 100 >= settings["percent"] * counts["calls"]}


def _caller_label(db, kind: str, caller: str) -> Optional[str]:
    if kind == SUBJECT_PAT:
        token = OAuthTokenAdapter.get(db, caller)
        return token.label if token else None
    user = AdminUserAdapter.get_by_id(db, caller) if kind != SUBJECT_CLIENT else None
    if user is not None:
        return user.email
    client = OAuthClientAdapter.get(db, caller)  # a client's own token has the client_id as its sub
    return client.client_name if client else None


def _quota_used(db, now, percent: int) -> dict:
    found = {}
    for service in ServiceAdapter.list_active(db):
        quotas = {str(q.id): q for q in ToolQuotaAdapter.list_all(db, service) if q.per_day is not None}
        if not quotas:
            continue
        used = ToolQuotaAdapter.usage_today(db, service.effective_audience,
                                            ToolQuotaAdapter.for_server(db, service), now)["used"]
        for quota_id, callers in used.items():
            quota = quotas[quota_id]
            for caller, calls in callers.items():
                if calls * 100 >= percent * quota.per_day:
                    found[f"{quota_id} {caller}"] = {
                        **_server(service), "caller": _caller_label(db, quota.subject_kind, caller) or caller,
                        "calls": calls, "limit": quota.per_day, "tools": quota.tool_list()}
    return found


def _quota_near(db, now, settings) -> dict:
    return _quota_used(db, now, settings["percent"])


def _quota_reached(db, now, settings) -> dict:
    return _quota_used(db, now, 100)


def _tool_pending(db, now, settings) -> dict:
    servers = {s.id: s for s in ServiceAdapter.list_active(db)}
    return {str(service_id): {**_server(servers[service_id]), "count": count}
            for service_id, count in MCPToolAdapter.count_pending(db).items() if service_id in servers}


def _token_replay(db, now, settings) -> dict:
    return {client_id or "": {"caller": name or client_id, "count": count}
            for client_id, name, count in AuditLogAdapter.count_since(
                db, now - timedelta(minutes=EVENT_MINUTES),
                [AuditAction.OAUTH_CODE_REPLAY, AuditAction.OAUTH_REFRESH_REPLAY])}


def _signin_failures(db, now, settings) -> dict:
    """Together, not per account or address: both can be varied by whoever is guessing."""
    count = sum(n for _, _, n in AuditLogAdapter.count_since(
        db, now - timedelta(minutes=settings["minutes"]), [AuditAction.ADMIN_LOGIN], status=AuditStatus.FAILURE))
    return {"all": {"count": count}} if count >= settings["count"] else {}


def _calls_refused(db, now, settings) -> dict:
    """Calls over a quota are left out: quota_reached tells about those."""
    servers = _by_audience(db)
    return {f"{audience} {jti}": {**_server_of(audience, servers), "caller": label or client or jti, "count": count}
            for audience, jti, label, client, count in ToolCallAdapter.refused_since(
                db, now - timedelta(minutes=settings["minutes"]), at_least=settings["count"])}


MINUTES = Limit(15, 1, 1440)
RULES = {
    "server_offline": Rule(_server_offline, {}),
    "feed_stale": Rule(_feed_stale, {}),
    "calls_dropped": Rule(_calls_dropped, {}),
    "tool_errors": Rule(_tool_errors, {"percent": Limit(20, 1, 100), "min_calls": Limit(20, 1, 1_000_000),
                                       "minutes": MINUTES}),
    "quota_near": Rule(_quota_near, {"percent": Limit(80, 1, 99)}),
    "quota_reached": Rule(_quota_reached, {}),
    "tool_pending": Rule(_tool_pending, {}),
    "token_replay": Rule(_token_replay, {}),
    "signin_failures": Rule(_signin_failures, {"count": Limit(10, 1, 1_000_000), "minutes": MINUTES}),
    "calls_refused": Rule(_calls_refused, {"count": Limit(20, 1, 1_000_000), "minutes": MINUTES}),
}


def find(rule: str, db, now: datetime, settings: dict) -> dict:
    return RULES[rule].find(db, now, settings)
