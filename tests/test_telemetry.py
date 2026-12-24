"""OpenTelemetry export (#44), checked at a collector: a local HTTP server that decodes what arrives."""

import http.server
import json
import sys
import threading
import time
import uuid
from datetime import datetime
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from src import telemetry
from tests.conftest import OWNER_EMAIL
from tests.test_offline_hooks import _issue_pat, _register_console, _resource_server


def _value(any_value):
    return getattr(any_value, any_value.WhichOneof("value"))


def _attributes(item):
    return {a.key: _value(a.value) for a in item.attributes}


class Collector:
    def __init__(self):
        self.traces, self.metrics, self.raw = [], [], b""
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                outer.raw += body
                if self.path == "/v1/traces":
                    outer.traces.append(ExportTraceServiceRequest.FromString(body))
                elif self.path == "/v1/metrics":
                    outer.metrics.append(ExportMetricsServiceRequest.FromString(body))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def spans(self):
        return [s for t in self.traces for r in t.resource_spans for sc in r.scope_spans for s in sc.spans]

    def points(self, name):
        """[(attributes, point)] of a metric in the last export (cumulative, so it has everything)."""
        found = [m for r in self.metrics[-1].resource_metrics for sc in r.scope_metrics for m in sc.metrics if m.name == name]
        return [(_attributes(p), p) for m in found for p in getattr(m, m.WhichOneof("data")).data_points]

    def resource(self):
        return _attributes(self.metrics[-1].resource_metrics[0].resource)


@pytest.fixture()
def otel_env(monkeypatch):
    import os
    for name in [n for n in os.environ if n.startswith("OTEL_")]:
        monkeypatch.delenv(name)
    yield monkeypatch
    telemetry.stop()


@pytest.fixture()
def collector(otel_env):
    c = Collector()
    otel_env.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", c.url)
    yield c
    c.server.shutdown()
    c.server.server_close()


def _report(client, rs, calls):
    r = client.post("/oauth/calls", data={**rs, "calls": json.dumps(calls)})
    assert r.status_code == 200, r.text
    return r.json()


def _call(jti, tool="search", outcome="ok", **more):
    return {"call_id": uuid.uuid4().hex, "jti": jti, "tool": tool, "outcome": outcome,
            "started_at": time.time() - 3600, "duration_ms": 250, **more}


@pytest.fixture()
def rs(owner_client, service):
    return _resource_server(owner_client, service)


@pytest.fixture()
def pat(owner_client, service):
    return _issue_pat(owner_client, service)


# ---- tool calls -------------------------------------------------------------------------------------------------

def test_a_reported_call_becomes_a_span_with_its_real_time_and_ids_only(owner_client, service, rs, pat, collector):
    telemetry.start("9.9")
    call = _call(pat["jti"], outcome="error", reason="TimeoutError")
    _report(owner_client, rs, [call])
    telemetry.stop()
    (span,) = collector.spans()
    assert span.name == "tools/call search"
    assert abs(span.start_time_unix_nano / 1e9 - call["started_at"]) < 0.001
    assert span.end_time_unix_nano - span.start_time_unix_nano == 250_000_000
    attributes = _attributes(span)
    assert uuid.UUID(attributes.pop("user.id"))
    assert attributes.pop("mcp_gate.client.id")
    assert attributes == {
        "mcp.method.name": "tools/call", "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "search",
        "mcp_gate.server.name": service["name"], "mcp_gate.outcome": "error", "error.type": "TimeoutError",
        "mcp_gate.token.id": pat["jti"]}
    assert span.status.code == span.status.STATUS_CODE_ERROR and not span.status.message
    assert OWNER_EMAIL.encode() not in collector.raw


def test_a_refused_call_has_its_reason_and_is_not_an_error_of_the_tool(owner_client, rs, pat, collector):
    telemetry.start("9.9")
    _report(owner_client, rs, [_call(pat["jti"], outcome="denied", reason="quota_exceeded")])
    telemetry.stop()
    (span,) = collector.spans()
    attributes = _attributes(span)
    assert (attributes["error.type"], attributes["mcp_gate.reason"]) == ("denied", "quota_exceeded")
    assert span.status.code == span.status.STATUS_CODE_UNSET


def test_call_metrics_count_by_server_tool_and_outcome_without_a_caller(owner_client, service, rs, pat, collector):
    telemetry.start("9.9")
    _report(owner_client, rs, [_call(pat["jti"]), _call(pat["jti"]), _call(pat["jti"], outcome="error", reason="ValueError"),
                               _call(pat["jti"], tool="made-up-1", outcome="not_found"),
                               _call(pat["jti"], tool="made-up-2", outcome="not_found")])
    telemetry.stop()
    points = {(a["gen_ai.tool.name"], a["mcp_gate.outcome"]): (a, p) for a, p in collector.points("mcp.server.operation.duration")}
    assert {k: p.count for k, (_, p) in points.items()} == {
        ("search", "ok"): 2, ("search", "error"): 1, ("_OTHER", "not_found"): 2}
    attributes, point = points["search", "ok"]
    assert point.sum == 0.5
    assert attributes == {"mcp.method.name": "tools/call", "gen_ai.operation.name": "execute_tool",
                          "gen_ai.tool.name": "search", "mcp_gate.server.name": service["name"], "mcp_gate.outcome": "ok"}
    assert points["search", "error"][0]["error.type"] == "error"


def test_a_call_reported_twice_is_exported_once(owner_client, rs, pat, collector):
    telemetry.start("9.9")
    first, second = _call(pat["jti"]), _call(pat["jti"])
    _report(owner_client, rs, [first])
    assert _report(owner_client, rs, [first, second]) == {"accepted": 1, "duplicates": 1, "unknown": []}
    telemetry.stop()
    assert len(collector.spans()) == 2
    assert [p.count for _, p in collector.points("mcp.server.operation.duration")] == [2]


# ---- MCP Gate's own work ----------------------------------------------------------------------------------------

def test_token_requests_are_counted_by_grant_and_error(owner_client, service, collector):
    telemetry.start("9.9")
    bot = _register_console(owner_client, client_name="Bot", grant_types=["client_credentials"],
                            token_endpoint_auth_method="client_secret_post")
    creds = {"client_id": bot["client_id"], "client_secret": bot["client_secret"], "resource": service["effective_audience"]}
    assert owner_client.post("/oauth/token", data={**creds, "grant_type": "client_credentials"}).status_code == 200
    assert owner_client.post("/oauth/token", data={**creds, "grant_type": "refresh_token"}).status_code == 400
    assert owner_client.post("/oauth/token", data={**creds, "grant_type": "made-up"}).status_code == 400
    telemetry.stop()
    assert sorted((a["mcp_gate.oauth.grant_type"], a.get("error.type"), p.as_int)
                  for a, p in collector.points("mcp_gate.oauth.token.requests")) == [
        ("_OTHER", "unauthorized_client", 1), ("client_credentials", None, 1), ("refresh_token", "unauthorized_client", 1)]


def test_a_failed_sign_in_is_counted_and_not_named(owner_client, collector):
    telemetry.start("9.9")
    owner_client.post("/api/session/login", json={"email": "someone@example.org", "password": "wrong-password"})
    telemetry.stop()
    assert [(a, p.as_int) for a, p in collector.points("mcp_gate.audit.events")] == [
        ({"mcp_gate.audit.action": "admin_login", "mcp_gate.audit.status": "failure"}, 1)]
    assert b"someone@example.org" not in collector.raw


def test_http_requests_are_labelled_with_the_route_not_the_path(owner_client, service, collector):
    telemetry.start("9.9")
    owner_client.get(f"/api/services/{service['id']}")
    owner_client.get("/api/no-such-thing")
    owner_client.request("MADEUP", "/health")
    telemetry.stop()
    points = [(a["http.request.method"], a.get("http.route"), a["http.response.status_code"], p.count)
              for a, p in collector.points("http.server.request.duration")]
    assert ("GET", "/api/services/{service_id}", 200, 1) in points
    assert any(method == "GET" and status == 404 for method, _, status, _ in points)
    assert any(method == "_OTHER" for method, *_ in points)
    assert service["id"].encode() not in collector.raw and b"no-such-thing" not in collector.raw


# ---- settings ---------------------------------------------------------------------------------------------------

def _something_happens():
    telemetry.audit_event("admin_login", "failure")
    telemetry.tool_calls("s", [{"outcome": "ok", "tool_name": "t", "duration_ms": 1, "sub": "u", "jti": "j",
                                "client_id": None, "reason": None, "started_at": datetime.now()}])


def test_nothing_is_sent_without_an_endpoint(otel_env, monkeypatch):
    monkeypatch.setitem(sys.modules, "opentelemetry.sdk.resources", None)  # not even imported
    telemetry.start("9.9")
    assert telemetry._exporter is None


@pytest.mark.parametrize("signal, traces, metrics", [("TRACES", False, True), ("METRICS", True, False)])
def test_one_signal_can_be_left_out(client, collector, monkeypatch, signal, traces, metrics):
    monkeypatch.setenv(f"OTEL_{signal}_EXPORTER", "none")
    telemetry.start("9.9")
    _something_happens()
    client.get("/health")
    telemetry.stop()
    assert (bool(collector.traces), bool(collector.metrics)) == (traces, metrics)


def test_an_endpoint_for_one_signal_sends_only_that_one(client, collector, monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", collector.url + "/v1/metrics")
    telemetry.start("9.9")
    _something_happens()
    telemetry.stop()
    assert collector.metrics and not collector.traces


@pytest.mark.parametrize("setting", [{"OTEL_SDK_DISABLED": "true"}, {"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"},
                                     {"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "http/json"}])
def test_a_setting_that_turns_it_off_or_cannot_work_sends_nothing(client, collector, monkeypatch, setting):
    for name, value in setting.items():
        monkeypatch.setenv(name, value)
    telemetry.start("9.9")
    _something_happens()
    telemetry.stop()
    assert not collector.raw


def test_missing_packages_do_not_stop_mcp_gate(client, collector, monkeypatch):
    monkeypatch.setitem(sys.modules, "opentelemetry.sdk.resources", None)
    telemetry.start("9.9")
    _something_happens()
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize("env, name", [({}, "mcp-gate"), ({"OTEL_SERVICE_NAME": "gate-eu"}, "gate-eu"),
                                       ({"OTEL_RESOURCE_ATTRIBUTES": "service.name=gate-us,env=prod"}, "gate-us")])
def test_the_service_name_can_be_changed(client, collector, monkeypatch, env, name):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    telemetry.start("9.9")
    _something_happens()
    telemetry.stop()
    resource = collector.resource()
    assert (resource["service.name"], resource["service.version"]) == (name, "9.9")


def test_the_app_starts_it_and_sends_the_rest_when_it_stops(client, collector, monkeypatch):
    import main
    monkeypatch.setattr(main, "get_scheduler", MagicMock())
    monkeypatch.setattr(main, "start_managed_reconcile", MagicMock())
    with TestClient(client.app) as running:
        assert running.get("/health").status_code == 200
        assert not collector.metrics  # the first periodic export is a minute away
    assert collector.points("http.server.request.duration")


def test_a_collector_that_is_away_fails_no_report(owner_client, rs, pat, otel_env):
    otel_env.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    telemetry.start("9.9")
    assert _report(owner_client, rs, [_call(pat["jti"])])["accepted"] == 1


def test_stopping_does_not_wait_for_a_collector_that_hangs(collector, monkeypatch):
    monkeypatch.setattr(telemetry, "STOP_SECONDS", 0.2)
    telemetry.start("9.9")
    never = threading.Event()
    for provider in telemetry._exporter._providers:
        monkeypatch.setattr(provider, "shutdown", never.wait)
    telemetry.stop()  # hangs here without the limit
    assert not never.is_set() and telemetry._exporter is None
    never.set()
