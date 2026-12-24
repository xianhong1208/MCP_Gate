"""Alerts (#45): what each rule finds, how an alert opens, lasts and closes, and the API."""

import json
import uuid
from datetime import timedelta

import pytest

from db.models import AdminUser, Alert, AuditLog, MCPTool, OAuthClient, Service, ToolCall, local_now
from src.alerts import evaluate as engine_module
from src.alerts.evaluate import evaluate
from src.scheduler.cleanup_scheduler import CleanupScheduler
from tests.conftest import OWNER_EMAIL
from tests.test_offline_hooks import _issue_pat, _register_console, _resource_server

pytestmark = pytest.mark.usefixtures("owner_client")


@pytest.fixture
def server(service, db_session):
    row = db_session.query(Service).one()
    return {"service_id": str(row.id), "server": row.name}


def _calls(db, n=1, **fields):
    audience = db.query(Service).one().effective_audience
    for _ in range(n):
        db.add(ToolCall(**{"call_id": uuid.uuid4().hex, "audience": audience, "tool_name": "search", "outcome": "ok",
                           "started_at": local_now(), "jti": "j1", "token_kind": "access", "sub": "s1", **fields}))
    db.commit()


def _audit(db, action, n=1, **fields):
    for _ in range(n):
        db.add(AuditLog(**{"action": action, "resource_type": "token", "actor_type": "api", "status": "failure", **fields}))
    db.commit()


def _open(client):
    r = client.get("/api/alerts")
    assert r.status_code == 200, r.text
    assert r.json()["open_count"] == r.json()["total_count"] == len(r.json()["alerts"])
    return {a["rule"]: a["details"] for a in r.json()["alerts"]}


def _set(client, rule, enabled=True, status=200, **settings):
    r = client.put(f"/api/alerts/rules/{rule}", json={"enabled": enabled, "settings": settings})
    assert r.status_code == status, r.text
    return r.json()


# ---- what the rules find ----------------------------------------------------------------------------------------

def test_a_quiet_gate_has_no_alerts(owner_client, service, db_session):
    _calls(db_session, 50)
    assert evaluate(db_session) == ([], [])
    assert _open(owner_client) == {}


@pytest.mark.parametrize("status, alerts", [("online", False), ("error", False), ("unknown", False), ("offline", True)])
def test_a_server_is_down(owner_client, server, db_session, status, alerts):
    db_session.query(Service).update({"health_status": status})
    db_session.commit()
    evaluate(db_session)
    assert _open(owner_client) == ({"server_offline": server} if alerts else {})


def test_an_inactive_server_raises_nothing(owner_client, server, db_session):
    db_session.query(Service).update({"health_status": "offline", "is_active": False})
    db_session.commit()
    evaluate(db_session)
    assert _open(owner_client) == {}


@pytest.mark.parametrize("minutes, health, alerts", [(9, "online", False), (11, "online", True), (11, "offline", False)])
def test_a_server_that_stopped_polling(owner_client, service, server, db_session, minutes, health, alerts):
    rs = _resource_server(owner_client, service)
    evaluate(db_session)
    assert _open(owner_client) == {}  # it never polled: nothing stopped
    db_session.query(OAuthClient).filter_by(client_id=rs["client_id"]).update(
        {"policy_polled_at": local_now() - timedelta(minutes=minutes)})
    db_session.query(Service).update({"health_status": health})
    db_session.commit()
    evaluate(db_session)
    found = _open(owner_client)
    assert ("feed_stale" in found) is alerts
    if alerts:
        assert {**server, "last_poll": found["feed_stale"]["last_poll"]} == found["feed_stale"]


@pytest.mark.parametrize("ok, errors, cancelled, alerts", [
    (16, 4, 0, True),       # 20 % of 20
    (17, 4, 0, False),      # 19 % of 21
    (15, 4, 0, False),      # 21 %, but only 19 calls
    (80, 19, 1, False), (79, 20, 1, True)])  # a cancelled call is a call, not an error
def test_a_tool_fails_often(owner_client, server, db_session, ok, errors, cancelled, alerts):
    for outcome, n in (("ok", ok), ("error", errors), ("cancelled", cancelled)):
        _calls(db_session, n, outcome=outcome)
    _calls(db_session, 30, outcome="invalid_arguments")
    _calls(db_session, 30, tool_name="fine")
    evaluate(db_session)
    assert _open(owner_client) == ({"tool_errors": {**server, "tool": "search", "calls": ok + errors + cancelled,
                                                    "errors": errors}} if alerts else {})


def test_old_errors_do_not_count(owner_client, server, db_session):
    _calls(db_session, 30, outcome="error", started_at=local_now() - timedelta(minutes=16))
    evaluate(db_session)
    assert _open(owner_client) == {}


@pytest.mark.parametrize("calls, rules", [(7, set()), (8, {"quota_near"}), (10, {"quota_near", "quota_reached"})])
def test_a_caller_near_and_at_a_daily_quota(owner_client, service, server, db_session, calls, rules):
    owner = str(db_session.query(AdminUser).one().id)
    r = owner_client.post(f"/api/services/{service['id']}/quotas",
                          json={"subject": {"kind": "everyone"}, "tools": ["*"], "per_day": 10, "per_minute": 1})
    assert r.status_code == 201, r.text
    _calls(db_session, calls, sub=owner)
    _calls(db_session, 7, sub="someone-else")
    evaluate(db_session)
    details = {**server, "caller": OWNER_EMAIL, "calls": calls, "limit": 10, "tools": ["*"]}
    assert _open(owner_client) == {rule: details for rule in rules}


def test_the_caller_is_named_by_token_label_or_client_name(owner_client, service, db_session):
    pat = _issue_pat(owner_client, service)
    bot = _register_console(owner_client, client_name="Report bot", grant_types=["client_credentials"],
                            token_endpoint_auth_method="client_secret_post")
    for subject in ({"kind": "pat", "id": pat["jti"]}, {"kind": "client", "id": bot["client_id"]}):
        assert owner_client.post(f"/api/services/{service['id']}/quotas",
                                 json={"subject": subject, "tools": ["*"], "per_day": 1}).status_code == 201
    _calls(db_session, jti=pat["jti"])
    _calls(db_session, client_id=bot["client_id"], sub=bot["client_id"])
    opened, _ = evaluate(db_session)
    assert sorted(a.to_dict()["details"]["caller"] for a in opened if a.rule == "quota_reached") == ["Report bot", "test"]


def test_tools_waiting_for_approval_are_counted_not_named(owner_client, service, server, db_session):
    rs = _resource_server(owner_client, service)
    tools = [{"name": n, "inputSchema": {"type": "object"}} for n in ("a", "b", "c")]
    assert owner_client.post("/oauth/tool-report", data={**rs, "tools": json.dumps(tools)}).status_code == 200
    evaluate(db_session)
    assert _open(owner_client) == {"tool_pending": {**server, "count": 3}}
    for tool in db_session.query(MCPTool).all():
        action = "approve" if tool.name == "a" else "reject"
        r = owner_client.post(f"/api/services/{service['id']}/tools/{tool.id}/{action}", json={"hash": tool.current_hash})
        assert r.status_code == 200, r.text
    evaluate(db_session, local_now() + timedelta(minutes=6))
    assert _open(owner_client) == {}


@pytest.mark.parametrize("action", ["oauth_code_replay", "oauth_refresh_replay"])
def test_a_token_replay(owner_client, db_session, action):
    _audit(db_session, action, resource_id="c1", actor_name="Desktop app")
    evaluate(db_session)
    assert _open(owner_client) == {"token_replay": {"caller": "Desktop app", "count": 1}}
    evaluate(db_session, local_now() + timedelta(minutes=61))
    assert _open(owner_client) == {}


def test_repeated_failed_sign_ins_count_together_and_successful_ones_do_not(owner_client, db_session):
    _audit(db_session, "admin_login", 9, actor_name="a@example.org")
    _audit(db_session, "admin_login", 5, status="success")
    evaluate(db_session)
    assert _open(owner_client) == {}
    _audit(db_session, "admin_login", 1, actor_name="b@example.org")
    evaluate(db_session)
    assert _open(owner_client) == {"signin_failures": {"count": 10}}


def test_a_caller_that_is_refused_again_and_again(owner_client, server, db_session):
    _calls(db_session, 19, outcome="denied", reason="denied_by_rule", token_label="laptop")
    _calls(db_session, 30, outcome="denied", reason="quota_exceeded", token_label="laptop")
    evaluate(db_session)
    assert _open(owner_client) == {}
    _calls(db_session, 1, outcome="denied", token_label="laptop")
    evaluate(db_session)
    assert _open(owner_client) == {"calls_refused": {**server, "caller": "laptop", "count": 20}}


def test_dropped_calls(owner_client, service, server, db_session):
    rs = _resource_server(owner_client, service)
    assert owner_client.post("/oauth/calls", data={**rs, "calls": "[]", "dropped": "5"}).status_code == 200
    evaluate(db_session)
    assert _open(owner_client) == {"calls_dropped": server}


# ---- opening, lasting, closing ----------------------------------------------------------------------------------

def _health(db, status):
    db.query(Service).update({"health_status": status})
    db.commit()


def test_an_alert_opens_once_and_closes_after_five_quiet_minutes(owner_client, service, db_session):
    start = local_now()
    at = lambda minutes: evaluate(db_session, start + timedelta(minutes=minutes))  # noqa: E731
    _health(db_session, "offline")
    assert [len(x) for x in at(0)] == [1, 0]
    assert [len(x) for x in at(1)] == [0, 0]
    _health(db_session, "online")
    assert [len(x) for x in at(5)] == [0, 0]      # 4 minutes gone
    _health(db_session, "offline")
    assert [len(x) for x in at(5.5)] == [0, 0]    # back: still the same alert
    _health(db_session, "online")
    assert [len(x) for x in at(10.5)] == [0, 1]
    assert _open(owner_client) == {}
    _health(db_session, "offline")
    assert [len(x) for x in at(11)] == [1, 0]
    past = owner_client.get("/api/alerts", params={"state": "closed"}).json()
    assert (past["total_count"], past["open_count"]) == (1, 1) and past["alerts"][0]["closed_at"]
    assert owner_client.get("/api/alerts", params={"state": "all"}).json()["total_count"] == 2


def test_an_open_alert_shows_the_latest_numbers(owner_client, server, db_session):
    _calls(db_session, 20, outcome="error")
    evaluate(db_session)
    _calls(db_session, 5, outcome="error")
    assert evaluate(db_session) == ([], [])
    assert _open(owner_client)["tool_errors"]["errors"] == 25


def test_a_rule_that_fails_keeps_its_alerts_and_does_not_stop_the_others(owner_client, service, db_session, monkeypatch):
    _health(db_session, "offline")
    evaluate(db_session)
    real = engine_module.find

    def find(rule, *args):
        if rule == "server_offline":
            raise RuntimeError("boom")
        return real(rule, *args)
    monkeypatch.setattr(engine_module, "find", find)
    _audit(db_session, "oauth_code_replay", resource_id="c1")
    opened, closed = evaluate(db_session, local_now() + timedelta(minutes=30))
    assert [a.rule for a in opened] == ["token_replay"] and closed == []
    assert set(_open(owner_client)) == {"server_offline", "token_replay"}


# ---- settings ---------------------------------------------------------------------------------------------------

def test_the_rules_and_their_defaults(owner_client):
    rules = {r["rule"]: r for r in owner_client.get("/api/alerts/rules").json()["rules"]}
    assert set(rules) == {"server_offline", "feed_stale", "calls_dropped", "tool_errors", "quota_near", "quota_reached",
                          "tool_pending", "token_replay", "signin_failures", "calls_refused"}
    assert all(r["enabled"] for r in rules.values())
    assert {s["name"]: s["value"] for s in rules["tool_errors"]["settings"]} == {"percent": 20, "min_calls": 20, "minutes": 15}
    assert rules["quota_near"]["settings"] == [{"name": "percent", "value": 80, "default": 80, "min": 1, "max": 99}]


def test_changed_limits_apply_and_a_missing_one_is_the_default(owner_client, service, db_session):
    _calls(db_session, 5, outcome="error")
    assert {s["name"]: s["value"] for s in _set(owner_client, "tool_errors", min_calls=5)["settings"]} == {
        "percent": 20, "min_calls": 5, "minutes": 15}
    evaluate(db_session)
    assert set(_open(owner_client)) == {"tool_errors"}
    assert {s["name"]: s["value"] for s in _set(owner_client, "tool_errors")["settings"]}["min_calls"] == 20


def test_switching_a_rule_off_closes_its_alerts_at_once(owner_client, service, db_session):
    _health(db_session, "offline")
    evaluate(db_session)
    assert _set(owner_client, "server_offline", enabled=False)["enabled"] is False
    assert [a.rule for a in evaluate(db_session)[1]] == ["server_offline"]
    assert evaluate(db_session) == ([], [])


@pytest.mark.parametrize("rule, settings, status, error", [
    ("nope", {}, 404, "alerts.unknown_rule"), ("quota_near", {"count": 1}, 400, "alerts.unknown_setting"),
    ("quota_near", {"percent": 0}, 400, "alerts.invalid_setting"), ("quota_near", {"percent": 100}, 400, "alerts.invalid_setting")])
def test_a_wrong_setting_is_refused_and_changes_nothing(owner_client, db_session, rule, settings, status, error):
    before = owner_client.get("/api/alerts/rules").json()
    assert _set(owner_client, rule, status=status, **settings)["detail"]["error"] == error
    assert owner_client.get("/api/alerts/rules").json() == before
    assert db_session.query(AuditLog).filter_by(action="alert_rule_update").count() == 0


def test_a_change_is_audited(owner_client):
    _set(owner_client, "quota_near", enabled=False, percent=90)
    (entry,) = owner_client.get("/api/audit/logs", params={"action": "alert_rule_update"}).json()["logs"]
    assert entry["resource_id"] == "quota_near"
    assert entry["details"] == {"before": {"enabled": True, "percent": 80}, "after": {"enabled": False, "percent": 90}}


def test_alerts_need_a_console_session(owner_client):
    owner_client.cookies.clear()
    for method, url in (("GET", "/api/alerts"), ("GET", "/api/alerts/rules"), ("PUT", "/api/alerts/rules/quota_near")):
        assert owner_client.request(method, url, json={"enabled": True}).status_code == 401, url


# ---- the scheduler ----------------------------------------------------------------------------------------------

def test_the_scheduler_evaluates_the_rules_outside_the_event_loop(owner_client, service, db_session):
    import asyncio
    import inspect

    async def jobs():
        scheduler = CleanupScheduler()
        scheduler.health_check_enabled = False
        scheduler.start()
        try:
            return {j.id: j for j in scheduler.scheduler.get_jobs()}
        finally:
            scheduler.stop()
    job = asyncio.run(jobs())["evaluate_alerts"]
    assert job.trigger.interval == timedelta(minutes=1) and not inspect.iscoroutinefunction(job.func)
    _health(db_session, "offline")
    job.func()
    assert set(_open(owner_client)) == {"server_offline"}


def test_old_closed_alerts_are_deleted_and_open_ones_never(owner_client, db_session):
    old = local_now() - timedelta(days=91)
    db_session.add_all([Alert(rule="r", key="closed", opened_at=old, last_seen_at=old, closed_at=old),
                        Alert(rule="r", key="open", opened_at=old, last_seen_at=old),
                        Alert(rule="r", key="new", opened_at=old, last_seen_at=old, closed_at=local_now())])
    db_session.commit()
    assert owner_client.post("/api/system/cleanup/run").json()["results"]["old_alerts"] == 1
    db_session.expire_all()
    assert {a.key for a in db_session.query(Alert)} == {"open", "new"}
