"""GET /api/tool-calls (#41): the console's list of reported tool calls, its filters and who may read it."""

import json
import time
import uuid

import pytest

from db.models import AdminUser, OAuthClient, OAuthToken, ToolCall
from tests.conftest import OWNER_EMAIL
from tests.test_offline_hooks import _issue_pat, _resource_server
from tests.test_tool_calls import _call, _report


@pytest.fixture
def pat(owner_client, service):
    return _issue_pat(owner_client, service)


@pytest.fixture
def report(owner_client, service, pat):
    rs = _resource_server(owner_client, service)

    def send(*calls):
        body = [_call(pat["jti"], **c) for c in calls]
        assert _report(owner_client, rs, body).json()["accepted"] == len(calls)
    return send


def _get(client, **params):
    r = client.get("/api/tool-calls", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _tools(client, **params):
    return [c["tool_name"] for c in _get(client, **params)["calls"]]


def test_needs_a_console_session(client):
    assert client.get("/api/tool-calls").status_code == 401


def test_a_call_names_its_server_and_caller(owner_client, service, report, pat):
    started = time.time() - 60
    report({"tool": "search", "outcome": "error", "reason": "ValueError", "started_at": started, "duration_ms": 7})
    body = _get(owner_client)
    call, = body["calls"]
    assert (body["total_count"], body["page"]) == (1, 1)
    assert (call["tool_name"], call["outcome"], call["reason"], call["duration_ms"]) == \
        ("search", "error", "ValueError", 7)
    assert (call["service_id"], call["service_name"]) == (service["id"], service["name"])
    assert (call["user_email"], call["token_kind"], call["token_label"], call["jti"]) == \
        (OWNER_EMAIL, "pat", "test", pat["jti"])
    from datetime import datetime
    assert abs(datetime.fromisoformat(call["started_at"]).timestamp() - started) < 1


def test_newest_first_in_pages(owner_client, report):
    now = time.time()
    report(*({"tool": f"t{i}", "started_at": now - i} for i in (3, 1, 2, 0)))
    assert _tools(owner_client) == ["t0", "t1", "t2", "t3"]
    page = _get(owner_client, page=2, page_size=3)
    assert [c["tool_name"] for c in page["calls"]] == ["t3"] and page["total_count"] == 4


def test_calls_that_started_together_appear_once_across_pages(owner_client, report):
    same = time.time() - 5
    report(*({"tool": f"t{i}", "started_at": same} for i in range(9)))
    seen = [c for page in (1, 2, 3) for c in _get(owner_client, page=page, page_size=3)["calls"]]
    assert sorted(c["tool_name"] for c in seen) == [f"t{i}" for i in range(9)]
    ids = [c["id"] for c in seen]
    assert ids == sorted(ids)  # one fixed order: without it PostgreSQL may give a call on two pages


def test_filters(owner_client, service, report):
    report({"tool": "search_docs"}, {"tool": "delete", "outcome": "denied", "reason": "denied_by_rule"},
           {"tool": "old", "started_at": time.time() - 3 * 3600})
    assert _tools(owner_client, tool="SEARCH") == ["search_docs"]
    assert _tools(owner_client, tool="search%docs") == []  # % and _ are ordinary characters
    assert _tools(owner_client, tool="searchXdocs") == [] and _tools(owner_client, tool="h_d") == ["search_docs"]
    assert _tools(owner_client, outcome="denied") == ["delete"]
    assert _tools(owner_client, hours=1, outcome="ok") == ["search_docs"]
    assert "old" in _tools(owner_client, hours=4)
    assert len(_tools(owner_client, service_id=service["id"])) == 3
    assert _tools(owner_client, service_id=str(uuid.uuid4())) == []
    assert _get(owner_client, outcome="denied")["total_count"] == 1


@pytest.mark.parametrize("params", [{"outcome": "great"}, {"service_id": "x"}, {"hours": 0}, {"page": 0},
                                    {"page_size": 10001}])
def test_a_wrong_filter_is_refused_rather_than_ignored(owner_client, params):
    assert owner_client.get("/api/tool-calls", params=params).status_code == 422


def test_find_a_caller(owner_client, service, report, pat, db_session):
    report({"tool": "by_user"})
    # a client's own token (client_credentials): the sub is the client_id, no user behind it
    owner = db_session.query(AdminUser).one()
    owner.username = "Head Librarian"  # nothing of it in the email
    db_session.add(OAuthClient(client_id="mcpc_nightly", client_name="Nightly job", redirect_uris="[]",
                               token_endpoint_auth_method="client_secret_post", created_via="manual"))
    db_session.commit()
    token = db_session.get(OAuthToken, pat["jti"])
    db_session.add(ToolCall(call_id="by-client", audience=token.audience, tool_name="by_client", outcome="ok",
                            started_at=token.issued_at, jti="other", token_kind="access", client_id="mcpc_nightly",
                            client_name="Nightly job", sub="mcpc_nightly", service_id=token.service_id))
    db_session.commit()
    for caller in (OWNER_EMAIL.upper(), "librarian", "TEST"):  # email, name, token label
        assert _tools(owner_client, caller=caller) == ["by_user"], caller
    for caller in ("nightly job", "mcpc_night"):
        assert _tools(owner_client, caller=caller) == ["by_client"], caller
    for caller in ("nobody", "%", "nightly_job"):  # % and _ are ordinary characters
        assert _tools(owner_client, caller=caller) == [], caller
    by_client, = _get(owner_client, caller="nightly")["calls"]
    assert by_client["user_email"] is None and by_client["client_name"] == "Nightly job"


def test_calls_of_a_deleted_server_stay_readable(owner_client, service, report):
    report({"tool": "search"})
    audience = _get(owner_client)["calls"][0]["audience"]
    assert owner_client.delete(f"/api/services/{service['id']}").status_code in (200, 204)
    call, = _get(owner_client)["calls"]
    assert (call["service_id"], call["service_name"], call["audience"]) == (None, None, audience)
    json.dumps(call)


@pytest.mark.parametrize("locale", ["en", "zh-TW"])
def test_the_console_has_a_label_for_every_outcome_and_reason(locale):
    """These keys are built at run time, so frontend/tests/i18nKeys.test.mjs cannot see a missing one."""
    import pathlib
    import re

    from db.models import TOOL_CALL_OUTCOMES
    from tests.test_offline_hooks import _load_hooks_module

    root = pathlib.Path(__file__).resolve().parents[1]
    labels = json.loads((root / f"frontend/src/i18n/locales/{locale}.json").read_text("utf-8"))["toolCalls"]
    assert set(labels["outcome"]) == set(TOOL_CALL_OUTCOMES)
    source = pathlib.Path(_load_hooks_module().__file__).read_text("utf-8")
    refusals = set(re.findall(r'_access_verdict\(ACCESS_(?:HIDDEN|NEEDS_SCOPE), "(\w+)"', source))
    refusals |= set(re.findall(r'_refused\(\w+, "denied", "(\w+)"\)', source))
    assert len(refusals) == 6 and set(labels["reason"]) == refusals
