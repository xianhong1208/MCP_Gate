"""Quotas on tool calls (#43): the console API, what the policy feed sends a server, and today's usage."""

import time
import uuid
from datetime import datetime, timedelta

import pytest

from db.models import AdminUser, ToolCall, UserGroup, UserGroupMember, local_now
from tests.conftest import OWNER_EMAIL
from tests.test_offline_hooks import _issue_pat, _resource_server
from tests.test_tool_access import tools  # noqa: F401  (fixture)

EVERYONE = {"kind": "everyone"}


@pytest.fixture
def pat(owner_client, service):
    return _issue_pat(owner_client, service)


@pytest.fixture
def rs(owner_client, service):
    return _resource_server(owner_client, service)


@pytest.fixture
def owner_id(db_session):
    return str(db_session.query(AdminUser).one().id)


def _url(service, quota=None):
    return f"/api/services/{service['id']}/quotas" + (f"/{quota['id']}" if quota else "")


def _add(client, service, subject=EVERYONE, tools=("*",), status=201, **limits):  # noqa: F811
    r = client.post(_url(service), json={"subject": subject, "tools": list(tools), **limits})
    assert r.status_code == status, r.text
    return r.json()


def _feed(client, rs, features="rules1 quotas1", **extra):
    r = client.post("/oauth/policy", data={**rs, "features": features, **extra})
    assert r.status_code == 200, r.text
    return r.json()


def _calls(db, audience, n=1, **fields):
    for _ in range(n):
        db.add(ToolCall(**{"call_id": uuid.uuid4().hex, "audience": audience, "tool_name": "search", "outcome": "ok",
                           "started_at": local_now(), "jti": "j1", "token_kind": "access", "sub": "s1", **fields}))
    db.commit()


def _group(db, *subs):
    group = UserGroup(name="Sales")
    db.add(group)
    db.flush()
    for sub in subs:
        db.add(UserGroupMember(group_id=group.id, user_id=uuid.UUID(sub)))
    db.commit()
    return str(group.id)


# ---- the console API --------------------------------------------------------------------------------------------

def test_needs_a_console_session(client, service):
    client.cookies.clear()
    assert client.get(_url(service)).status_code == 401


def test_create_change_delete_and_audit(owner_client, service, pat, tools):  # noqa: F811
    quota = _add(owner_client, service, {"kind": "pat", "id": pat["jti"]}, ["search", "read_file"], per_minute=5,
                 note=" agents ")
    assert quota["subject"] == {"kind": "pat", "id": pat["jti"], "label": "test"}
    assert (quota["tools"], quota["per_minute"], quota["per_day"], quota["note"]) == \
        (["search", "read_file"], 5, None, "agents")
    r = owner_client.put(_url(service, quota), json={"subject": EVERYONE, "tools": ["*"], "per_day": 100})
    assert r.status_code == 200
    listed, = owner_client.get(_url(service)).json()["quotas"]
    assert (listed["id"], listed["subject"], listed["tools"]) == \
        (quota["id"], {"kind": "everyone", "id": None, "label": None}, ["*"])
    assert (listed["per_minute"], listed["per_day"], listed["note"]) == (None, 100, None)
    assert owner_client.delete(_url(service, quota)).status_code == 200
    assert owner_client.get(_url(service)).json()["total"] == 0
    assert owner_client.delete(_url(service, quota)).status_code == 404
    for action in ("create", "update", "delete"):
        log, = owner_client.get("/api/audit/logs", params={"action": f"tool_quota_{action}"}).json()["logs"]
        assert log["resource_id"] == service["id"], action


@pytest.mark.parametrize("body, code", [
    ({"subject": EVERYONE, "tools": ["*"]}, "quotas.no_limit"),
    ({"subject": EVERYONE, "tools": ["*"], "per_day": 0}, "quotas.invalid_limit"),
    ({"subject": EVERYONE, "tools": ["*"], "per_minute": 1_000_000_001}, "quotas.invalid_limit"),
    ({"subject": {"kind": "everyone", "id": "x"}, "tools": ["*"], "per_day": 1}, "quotas.everyone_has_no_id"),
    ({"subject": {"kind": "robot", "id": "x"}, "tools": ["*"], "per_day": 1}, "quotas.invalid_subject_kind"),
    ({"subject": {"kind": "user", "id": "x"}, "tools": ["*"], "per_day": 1}, "access.subject_not_found"),
    ({"subject": {"kind": "user"}, "tools": ["*"], "per_day": 1}, "access.subject_not_found"),
    ({"subject": EVERYONE, "tools": [], "per_day": 1}, "access.no_tools"),
    ({"subject": EVERYONE, "tools": ["nope"], "per_day": 1}, "access.unknown_tool"),
])
def test_a_wrong_quota_is_refused(owner_client, service, body, code):
    r = owner_client.post(_url(service), json=body)
    assert r.status_code == 400 and r.json()["detail"]["error"] == code, r.text


@pytest.mark.parametrize("limit", ["5", 1.5, True])
def test_a_limit_is_a_whole_number(owner_client, service, limit):
    _add(owner_client, service, per_day=limit, status=422)


def test_a_group_with_a_quota_cannot_be_deleted(owner_client, service, db_session, owner_id):
    group = _group(db_session, owner_id)
    quota = _add(owner_client, service, {"kind": "group", "id": group}, per_day=5)
    r = owner_client.delete(f"/api/groups/{group}")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "groups.in_use_by_quotas"
    owner_client.delete(_url(service, quota))
    assert owner_client.delete(f"/api/groups/{group}").status_code == 200


def test_the_cap_counts_a_group_once_per_member(owner_client, service, db_session, owner_id, monkeypatch):
    from src.adapters import quota_adapter
    monkeypatch.setattr(quota_adapter, "MAX_QUOTAS_PER_SERVICE", 2)
    group = _group(db_session)
    first = _add(owner_client, service, {"kind": "group", "id": group}, per_day=5)
    _add(owner_client, service, per_day=5)
    full = _add(owner_client, service, per_day=6)  # the empty group sends nothing yet
    r = owner_client.put(f"/api/groups/{group}/members/{owner_id}")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "quotas.limit"
    assert _add(owner_client, service, per_day=7, status=409)["detail"]["error"] == "quotas.limit"
    # replacing one is not adding one
    for quota, subject in ((first, {"kind": "group", "id": group}), (full, EVERYONE)):
        r = owner_client.put(_url(service, quota), json={"subject": subject, "tools": ["*"], "per_day": 9})
        assert r.status_code == 200, r.text


def test_todays_use_names_the_callers_that_used_most(owner_client, service, rs, db_session, owner_id, pat):
    everyone = _add(owner_client, service, per_day=10)
    token = _add(owner_client, service, {"kind": "pat", "id": pat["jti"]}, per_day=10)
    _add(owner_client, service, per_minute=10)
    audience = _feed(owner_client, rs)["audience"]
    _calls(db_session, audience, 9, sub=owner_id, jti=pat["jti"])
    _calls(db_session, audience, 8, sub=rs["client_id"], client_id=rs["client_id"])
    for n in range(1, 6):
        _calls(db_session, audience, n, sub=f"gone-{n}")
    quotas = {q["id"]: q["usage_today"] for q in owner_client.get(_url(service)).json()["quotas"]}
    assert quotas.pop(everyone["id"]) == {"callers": 7, "top": [
        {"id": owner_id, "label": OWNER_EMAIL, "calls": 9},
        {"id": rs["client_id"], "label": "Resource server", "calls": 8},
        {"id": "gone-5", "label": None, "calls": 5}, {"id": "gone-4", "label": None, "calls": 4},
        {"id": "gone-3", "label": None, "calls": 3}]}
    assert quotas.pop(token["id"]) == {"callers": 1, "top": [{"id": pat["jti"], "label": "test", "calls": 9}]}
    assert list(quotas.values()) == [None]


def test_the_console_knows_whether_quotas_are_enforced(owner_client, service, rs):
    def enforced():
        return owner_client.get(f"/api/oauth/services/{service['id']}/policy-feed").json()["quotas_enforced"]
    assert enforced() is None
    for features, expected in (("rules1", False), ("rules1 quotas1", True)):
        _feed(owner_client, rs, features)
        assert enforced() is expected


# ---- the feed ---------------------------------------------------------------------------------------------------

def test_only_a_server_that_asks_gets_quotas(owner_client, service, rs):
    before = {f: _feed(owner_client, rs, f) for f in ("", "rules1")}
    _add(owner_client, service, per_day=5)
    for features, answer in before.items():
        after = _feed(owner_client, rs, features)
        assert {k: v for k, v in after.items() if k != "now"} == {k: v for k, v in answer.items() if k != "now"}
        assert not any("quota" in key for key in after)


def test_the_feed_sends_quotas_with_groups_expanded(owner_client, service, rs, db_session, owner_id):
    group = _group(db_session, owner_id)
    a = _add(owner_client, service, per_minute=3)
    b = _add(owner_client, service, {"kind": "group", "id": group}, per_day=5)
    body = _feed(owner_client, rs)
    assert body["format"] == 2 and body["quotas_version"] == 1 and body["rules"] == []
    assert body["quotas"] == [
        {"id": a["id"], "subject": {"kind": "everyone", "id": None}, "tools": ["*"], "per_minute": 3, "per_day": None},
        {"id": b["id"], "subject": {"kind": "user", "id": owner_id}, "tools": ["*"], "per_minute": None, "per_day": 5}]


def test_usage_comes_with_an_unchanged_answer_and_a_new_quota_changes_the_etag(owner_client, service, rs, db_session):
    quota = _add(owner_client, service, per_day=5)
    first = _feed(owner_client, rs)
    assert first["quota_usage"]["used"] == {}
    _calls(db_session, first["audience"], 2)
    again = _feed(owner_client, rs, etag=first["etag"])
    assert again["unchanged"] is True and "quotas" not in again
    assert again["quota_usage"]["used"] == {quota["id"]: {"s1": 2}}
    _add(owner_client, service, per_minute=5)
    assert _feed(owner_client, rs, etag=first["etag"])["unchanged"] is False


def test_the_day_is_the_calendar_day(owner_client, service, rs, db_session):
    quota = _add(owner_client, service, per_day=5)
    midnight = local_now().replace(hour=0, minute=0, second=0, microsecond=0)
    usage = _feed(owner_client, rs)["quota_usage"]
    assert usage["day_start"] == midnight.timestamp() and usage["day_end"] == (midnight + timedelta(1)).timestamp()
    assert usage["day_start"] <= time.time() < usage["day_end"]
    audience = _feed(owner_client, rs)["audience"]
    _calls(db_session, audience, started_at=midnight)
    _calls(db_session, audience, started_at=midnight - timedelta(seconds=1))
    assert _feed(owner_client, rs)["quota_usage"]["used"] == {quota["id"]: {"s1": 1}}


def test_a_day_with_a_clock_change_ends_at_the_next_midnight(db_session, monkeypatch):
    from src.adapters import ToolQuotaAdapter
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    try:
        usage = ToolQuotaAdapter.usage_today(db_session, "a", [], datetime(2026, 10, 25, 12))
    finally:
        monkeypatch.undo()
        time.tzset()
    assert usage["day_end"] - usage["day_start"] == 25 * 3600


def test_what_counts_for_whom(owner_client, service, rs, db_session, owner_id, pat, tools):  # noqa: F811
    everyone = _add(owner_client, service, per_day=100)
    search = _add(owner_client, service, tools=["search"], per_day=100)
    user = _add(owner_client, service, {"kind": "user", "id": owner_id}, per_day=100)
    token = _add(owner_client, service, {"kind": "pat", "id": pat["jti"]}, per_day=100)
    client = _add(owner_client, service, {"kind": "client", "id": rs["client_id"]}, per_day=100)
    _add(owner_client, service, per_minute=100)  # no daily limit: no usage to send
    audience = _feed(owner_client, rs)["audience"]
    _calls(db_session, audience, 2, sub=owner_id, jti=pat["jti"])
    _calls(db_session, audience, 3, sub=owner_id, tool_name="read_file", client_id=rs["client_id"])
    _calls(db_session, audience, 4)
    for outcome in ("error", "cancelled", "invalid_arguments"):  # these used the quota too
        _calls(db_session, audience, sub="s2", outcome=outcome)
    for outcome in ("denied", "not_found"):
        _calls(db_session, audience, 50, outcome=outcome)
    _calls(db_session, "https://other.test/mcp", 50)
    assert _feed(owner_client, rs)["quota_usage"]["used"] == {
        everyone["id"]: {owner_id: 5, "s1": 4, "s2": 3},
        search["id"]: {owner_id: 2, "s1": 4, "s2": 3},
        user["id"]: {owner_id: 5},
        token["id"]: {pat["jti"]: 2},
        client["id"]: {rs["client_id"]: 3},
    }
