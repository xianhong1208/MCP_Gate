"""Tool call reports, POST /oauth/calls (#41): who may report, what is stored, retries, dropped calls, retention."""

import base64
import json
import time
import uuid
from datetime import datetime, timedelta

import pytest

from db.models import AuditLog, OAuthClient, OAuthToken, ToolCall, local_now
from tests.test_oauth_flow import _authorize_and_consent, _exchange, _register
from tests.test_offline_hooks import _issue_pat, _resource_server


def _call(jti, **over):
    return {"call_id": uuid.uuid4().hex, "jti": jti, "tool": "search", "outcome": "ok",
            "started_at": time.time() - 5, "duration_ms": 120, **over}


def _report(client, rs, calls, **extra):
    raw = calls if isinstance(calls, str) else json.dumps(calls)
    return client.post("/oauth/calls", data={**rs, "calls": raw, **extra})


def _rows(db):
    db.expire_all()
    return db.query(ToolCall).order_by(ToolCall.started_at).all()


@pytest.fixture
def rs(owner_client, service):
    return _resource_server(owner_client, service)


@pytest.fixture
def pat(owner_client, service):
    return _issue_pat(owner_client, service)


@pytest.fixture
def other_service(owner_client):
    r = owner_client.post("/api/services", json={"name": "other-mcp", "host": "127.0.0.1", "port": 9200,
                                                 "protocol": "http", "mcp_path": "/mcp"})
    assert r.status_code == 201, r.text
    return r.json()


def test_a_call_is_stored_with_its_caller(owner_client, service, rs, pat, db_session):
    started = time.time() - 60
    r = _report(owner_client, rs, [_call(pat["jti"], outcome="error", reason="ValueError", started_at=started)])
    assert r.status_code == 200, r.text
    assert r.json() == {"accepted": 1, "duplicates": 0, "unknown": []}

    row, = _rows(db_session)
    token = db_session.get(OAuthToken, pat["jti"])
    assert (row.tool_name, row.outcome, row.reason, row.duration_ms) == ("search", "error", "ValueError", 120)
    assert (row.sub, row.client_id, row.token_kind, row.token_label) == (token.sub, token.client_id, "pat", "test")
    assert str(row.service_id) == service["id"] and row.audience == token.audience
    assert abs(row.started_at.timestamp() - started) < 1 and abs(row.received_at.timestamp() - time.time()) < 10


def test_a_call_with_an_oauth_token_names_the_client(owner_client, rs, db_session):
    reg = _register(owner_client)
    code, verifier = _authorize_and_consent(owner_client, reg["client_id"])
    token = _exchange(owner_client, reg["client_id"], code, verifier).json()["access_token"]
    payload = token.split(".")[1]
    jti = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["jti"]
    assert _report(owner_client, rs, [_call(jti)]).json()["accepted"] == 1
    row, = _rows(db_session)
    client = db_session.get(OAuthClient, reg["client_id"])
    assert (row.client_id, row.client_name, row.token_kind) == (client.client_id, client.client_name, "access")


def test_the_caller_outlives_the_token_record_and_the_server(owner_client, service, rs, pat, db_session):
    assert _report(owner_client, rs, [_call(pat["jti"])]).json()["accepted"] == 1
    sub = db_session.get(OAuthToken, pat["jti"]).sub
    db_session.query(OAuthToken).filter(OAuthToken.jti == pat["jti"]).delete()
    db_session.commit()
    assert owner_client.delete(f"/api/services/{service['id']}").status_code in (200, 204)
    row, = _rows(db_session)
    assert (row.sub, row.token_label, row.service_id) == (sub, "test", None)
    assert row.audience


def test_only_a_resource_server_may_report(owner_client, service, pat, db_session):
    public = _register(owner_client)
    r = _report(owner_client, {"client_id": public["client_id"]}, [_call(pat["jti"])])
    assert r.status_code == 403 and r.json()["error"] == "unauthorized_client"
    good = _resource_server(owner_client, service)
    assert _report(owner_client, {**good, "client_secret": "wrong"}, [_call(pat["jti"])]).status_code == 401
    assert _rows(db_session) == []


def test_calls_with_another_servers_token_are_unknown(owner_client, rs, pat, other_service, db_session):
    foreign = _issue_pat(owner_client, other_service)
    mine, theirs, nobody = _call(pat["jti"]), _call(foreign["jti"]), _call("nope")
    r = _report(owner_client, rs, [mine, theirs, nobody])
    assert r.json() == {"accepted": 1, "duplicates": 0, "unknown": [theirs["call_id"], nobody["call_id"]]}
    assert [row.call_id for row in _rows(db_session)] == [mine["call_id"]]


def test_two_servers_may_use_the_same_call_id(owner_client, rs, pat, other_service, db_session):
    rs2, pat2 = _resource_server(owner_client, other_service), _issue_pat(owner_client, other_service)
    assert _report(owner_client, rs, [_call(pat["jti"], call_id="same-call-id")]).json()["accepted"] == 1
    assert _report(owner_client, rs2, [_call(pat2["jti"], call_id="same-call-id")]).json()["accepted"] == 1
    assert len(_rows(db_session)) == 2


def test_a_report_sent_again_is_stored_once(owner_client, rs, pat, db_session):
    first, second = _call(pat["jti"], duration_ms=1), _call(pat["jti"])
    assert _report(owner_client, rs, [first, first]).json() == {"accepted": 1, "duplicates": 1, "unknown": []}
    r = _report(owner_client, rs, [{**first, "duration_ms": 999}, second])
    assert r.json() == {"accepted": 1, "duplicates": 1, "unknown": []}
    assert sorted((row.call_id, row.duration_ms) for row in _rows(db_session)) == \
        sorted([(first["call_id"], 1), (second["call_id"], 120)])


def test_the_same_batch_arriving_twice_at_once_is_stored_once(owner_client, rs, pat, db_session, monkeypatch):
    """The second request looked for known call_ids before the first one committed."""
    from db import crud

    call = _call(pat["jti"])
    real = crud.sqlite_insert, crud.pg_insert
    raced = []

    def race(insert):
        def build(model):
            if not raced:
                raced.append(True)
                assert _report(owner_client, rs, [call]).json()["accepted"] == 1
            return insert(model)
        return build

    monkeypatch.setattr(crud, "sqlite_insert", race(real[0]))
    monkeypatch.setattr(crud, "pg_insert", race(real[1]))
    assert _report(owner_client, rs, [call]).status_code == 200
    assert raced and len(_rows(db_session)) == 1


@pytest.mark.parametrize("bad", [
    {"call_id": "short"}, {"call_id": "has spaces in it"}, {"call_id": 12345678}, {"call_id": "a" * 65},
    {"jti": None}, {"jti": "x" * 65}, {"jti": "a\x00b"},
    {"tool": ""}, {"tool": 5},
    {"outcome": "great"}, {"outcome": None}, {"outcome": ["ok"]},
    {"reason": 5},
    {"duration_ms": -1}, {"duration_ms": "12"}, {"duration_ms": True}, {"duration_ms": float("nan")},
    {"started_at": None}, {"started_at": "now"}, {"started_at": True}, {"started_at": 1e300},
    {"started_at": float("inf")}, {"started_at": 10 ** 400},
])
def test_a_malformed_call_refuses_the_whole_batch(owner_client, rs, pat, db_session, bad):
    r = _report(owner_client, rs, [_call(pat["jti"]), {**_call(pat["jti"]), **bad}])
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    assert "calls[1]" in r.json()["error_description"]
    assert _rows(db_session) == []


@pytest.mark.parametrize("raw", ["{}", "null", "not json", "[1]", "[" * 100_000])
def test_a_report_that_is_not_a_list_of_calls_is_refused(owner_client, rs, raw):
    assert _report(owner_client, rs, raw).status_code == 400


def test_batch_size_limits(owner_client, rs, pat, db_session):
    assert _report(owner_client, rs, [_call(pat["jti"]) for _ in range(501)]).status_code == 400
    assert _report(owner_client, rs, "[" + " " * (1024 * 1024) + "]").status_code == 413
    # the longest names a full batch can carry still fit in the body limit
    r = _report(owner_client, rs, [_call(pat["jti"], tool="工" * 128) for _ in range(500)])
    assert r.status_code == 200 and r.json()["accepted"] == 500


@pytest.mark.parametrize("name", ["x" * 5000, "nul\x00name", "lone \ud800 surrogate"])
def test_an_odd_tool_name_does_not_block_the_batch(owner_client, rs, pat, db_session, name):
    """The name is whatever the caller asked for: refusing it would let one caller keep a whole batch out."""
    r = _report(owner_client, rs, [_call(pat["jti"], tool=name, outcome="not_found"), _call(pat["jti"])])
    assert r.status_code == 200 and r.json()["accepted"] == 2
    odd = next(row for row in _rows(db_session) if row.outcome == "not_found")
    assert 0 < len(odd.tool_name) <= 128 and "\x00" not in odd.tool_name


def test_extreme_numbers_are_stored_within_range(owner_client, rs, pat, db_session):
    r = _report(owner_client, rs, [_call(pat["jti"], duration_ms=1e15, started_at=time.time() + 3600)])
    assert r.status_code == 200, r.text
    row, = _rows(db_session)
    assert row.duration_ms == 2**31 - 1
    assert row.started_at <= datetime.now()  # a clock that runs ahead: recorded as now


def test_nothing_else_a_report_carries_is_stored(owner_client, rs, pat, db_session):
    call = _call(pat["jti"], arguments={"q": "private words"}, error="private words", sub="someone-else")
    assert _report(owner_client, rs, [call]).json()["accepted"] == 1
    row, = _rows(db_session)
    stored = [str(getattr(row, c.name)) for c in ToolCall.__table__.columns]
    assert not any("private words" in v or "someone-else" in v for v in stored)


def _dropped_entries(db):
    db.expire_all()
    return [json.loads(e.details)["dropped"] for e in
            db.query(AuditLog).filter(AuditLog.action == "tool_calls_dropped").all()]


def test_dropped_calls_go_to_the_audit_log_once(owner_client, rs, pat, db_session):
    calls = [_call(pat["jti"])]
    assert _report(owner_client, rs, calls, dropped="42").status_code == 200
    assert _dropped_entries(db_session) == [42]
    _report(owner_client, rs, calls, dropped="42")  # the answer was lost, the server sends it again
    assert _dropped_entries(db_session) == [42]
    _report(owner_client, rs, [], dropped="7")      # nothing left to send but the count
    assert sorted(_dropped_entries(db_session)) == [7, 42]
    _report(owner_client, rs, [_call(pat["jti"])], dropped="0")
    assert len(_dropped_entries(db_session)) == 2


@pytest.mark.parametrize("dropped", ["-1", "many", "1.5", "9" * 12])
def test_a_bad_dropped_count_is_refused(owner_client, rs, pat, db_session, dropped):
    assert _report(owner_client, rs, [_call(pat["jti"])], dropped=dropped).status_code == 400
    assert _rows(db_session) == []


def test_metadata_names_the_endpoint(owner_client):
    meta = owner_client.get("/.well-known/oauth-authorization-server").json()
    assert meta["tool_call_report_endpoint"] == "http://testserver/oauth/calls"


def test_old_calls_are_purged_after_the_retention(owner_client, rs, pat, db_session):
    from src.scheduler.cleanup_scheduler import CleanupScheduler

    old, recent = _call(pat["jti"]), _call(pat["jti"])
    assert _report(owner_client, rs, [old, recent]).json()["accepted"] == 2
    for call, days in ((old, 31), (recent, 29)):
        db_session.query(ToolCall).filter(ToolCall.call_id == call["call_id"]).update(
            {"started_at": local_now() - timedelta(days=days)})
    db_session.commit()
    scheduler = CleanupScheduler()
    scheduler.configure(tool_call_retention_days=30)
    assert scheduler._purge_old_tool_calls(db_session) == 1
    assert [row.call_id for row in _rows(db_session)] == [recent["call_id"]]


def test_the_retention_setting(monkeypatch):
    import os

    from src.config import Config
    from src.config.model import SchedulerConfig

    config_dir = os.path.join(os.path.dirname(__file__), "..", "config")
    monkeypatch.delenv("TOOL_CALL_RETENTION_DAYS", raising=False)
    assert SchedulerConfig().tool_call_retention_days == 90  # a system.yaml from before 1.7 has no such key
    assert Config._load_config(config_dir).scheduler.tool_call_retention_days == 90
    monkeypatch.setenv("TOOL_CALL_RETENTION_DAYS", "14")
    assert Config._load_config(config_dir).scheduler.tool_call_retention_days == 14
