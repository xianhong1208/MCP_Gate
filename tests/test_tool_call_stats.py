"""GET /api/tool-calls/stats (#42): error rate and latency per tool."""

import time

import pytest

from src.api import tool_call_routes
from tests.test_tool_calls_api import pat, report  # noqa: F401  (fixtures)

URL = "/api/tool-calls/stats"


def _stats(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _calls(tool, *durations, **fields):
    return [{"tool": tool, "duration_ms": d, **fields} for d in durations]


def test_needs_a_console_session(client):
    assert client.get(URL).status_code == 401


def test_nothing_reported(owner_client):
    assert _stats(owner_client) == {"tools": [], "total_count": 0}


def test_counts_error_rate_and_server(owner_client, service, report):  # noqa: F811
    report(*_calls("search", 10, 10, 10, 10, 10, 10), *_calls("search", 10, 10, outcome="error"),
           *_calls("search", 10, 10, outcome="cancelled"), *_calls("search", 10, outcome="invalid_arguments"),
           *_calls("search", 0, 0, 0, outcome="denied", reason="denied_by_rule"))
    row, = _stats(owner_client)["tools"]
    assert (row["service_id"], row["service_name"], row["tool_name"]) == (service["id"], service["name"], "search")
    assert {k: row[k] for k in ("calls", "ok", "error", "cancelled", "invalid_arguments", "denied")} == \
        {"calls": 14, "ok": 6, "error": 2, "cancelled": 2, "invalid_arguments": 1, "denied": 3}
    assert row["error_rate"] == pytest.approx(0.2)  # 2 of the 10 calls that reached the tool


@pytest.mark.parametrize("durations, p50, p95", [
    ([7], 7, 7),
    ([30, 10, 20], 20, 30),
    ([4, 1, 3, 2], 2, 4),                      # the lower middle: a real call, not an average
    (range(20, 0, -1), 10, 19),
    (range(1, 102), 51, 96),
])
def test_percentiles_are_durations_of_real_calls(owner_client, report, durations, p50, p95):  # noqa: F811
    report(*_calls("t", *durations))
    row, = _stats(owner_client)["tools"]
    assert (row["p50_ms"], row["p95_ms"]) == (p50, p95)


def test_latency_counts_only_calls_that_reached_the_tool(owner_client, report):  # noqa: F811
    report(*_calls("t", 100, 200), *_calls("t", 300, outcome="error"), *_calls("t", 30000, outcome="cancelled"),
           *_calls("t", *[0] * 9, outcome="denied"), *_calls("t", *[1] * 9, outcome="invalid_arguments"))
    row, = _stats(owner_client)["tools"]
    assert (row["p50_ms"], row["p95_ms"]) == (200, 30000)


def test_a_tool_whose_calls_were_all_refused_has_no_rate(owner_client, report):  # noqa: F811
    report(*_calls("t", 0, 0, outcome="denied"))
    row, = _stats(owner_client)["tools"]
    assert (row["calls"], row["error_rate"], row["p50_ms"], row["p95_ms"]) == (2, None, None, None)


def test_unknown_tools_are_left_out(owner_client, report):  # noqa: F811
    report(*_calls("made_up", 1, outcome="not_found"), *_calls("real", 1), *_calls("real", 1, outcome="not_found"))
    body = _stats(owner_client)
    assert [(t["tool_name"], t["calls"]) for t in body["tools"]] == [("real", 1)] and body["total_count"] == 1


def test_filters(owner_client, service, report):  # noqa: F811
    report(*_calls("search_docs", 5), *_calls("old", 5, started_at=time.time() - 3 * 3600))

    def tools(**params):
        return sorted(t["tool_name"] for t in _stats(owner_client, **params)["tools"])
    assert tools() == ["old", "search_docs"]
    assert tools(hours=1) == ["search_docs"]
    assert tools(tool="SEARCH") == ["search_docs"]
    assert tools(caller="nobody") == []
    assert tools(service_id=service["id"]) == ["old", "search_docs"]
    assert tools(service_id="00000000-0000-0000-0000-000000000000") == []
    assert owner_client.get(URL, params={"hours": 0}).status_code == 422


def test_most_called_first_and_a_cap_that_is_told(owner_client, report, monkeypatch):  # noqa: F811
    report(*_calls("once", 1), *_calls("often", 1, 1, 1), *_calls("twice", 1, 1))
    monkeypatch.setattr(tool_call_routes, "MAX_TOOLS", 2)
    body = _stats(owner_client)
    assert [t["tool_name"] for t in body["tools"]] == ["often", "twice"] and body["total_count"] == 3


def test_same_tool_name_on_two_servers_and_after_one_is_deleted(owner_client, service, report, db_session):  # noqa: F811
    from db.models import ToolCall
    report(*_calls("search", 10))
    call = db_session.query(ToolCall).one()
    copy = {c.name: getattr(call, c.name) for c in ToolCall.__table__.columns if c.name != "id"}
    # two more servers, both deleted since: only the audience tells them apart
    for n, audience in enumerate(("https://a.test/mcp", "https://b.test/mcp")):
        db_session.add(ToolCall(**{**copy, "audience": audience, "service_id": None, "duration_ms": 20 + n}))
    db_session.commit()
    rows = _stats(owner_client)["tools"]
    assert sorted((r["service_name"] or r["audience"], r["calls"], r["p50_ms"]) for r in rows) == \
        sorted([(service["name"], 1, 10), ("https://a.test/mcp", 1, 20), ("https://b.test/mcp", 1, 21)])
