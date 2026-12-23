"""OpenTelemetry export (#44): the tool calls servers report, and MCP Gate's own work, sent over OTLP/HTTP.

Off unless OTEL_EXPORTER_OTLP_ENDPOINT (or its _TRACES_ / _METRICS_ variant) is set; the standard OTEL_* variables
configure the rest, and OTEL_TRACES_EXPORTER=none or OTEL_METRICS_EXPORTER=none leaves one signal out. The packages
are the optional extra ``otel``. Sending happens on background threads, so a collector that is slow or away delays
no request.

Names follow the OpenTelemetry conventions for MCP and HTTP where they have one. Metrics never name a caller; a call's
span has ids only (client, user, token). No arguments, results or error messages: MCP Gate does not have them.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Iterable, Optional

from src.logging import get_logger

logger = get_logger("telemetry")

ENDPOINT = "OTEL_EXPORTER_OTLP_ENDPOINT"
# The conventions' buckets, in seconds
CALL_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300)
HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10)
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
GRANT_TYPES = {"authorization_code", "refresh_token", "client_credentials"}
STOP_SECONDS = 5
OTHER = "_OTHER"  # the conventions' value for one that a caller made up

_exporter: Optional["_Exporter"] = None


def _enabled(signal: str) -> bool:
    return bool(os.environ.get(ENDPOINT) or os.environ.get(f"OTEL_EXPORTER_OTLP_{signal}_ENDPOINT")) \
        and os.environ.get(f"OTEL_{signal}_EXPORTER", "otlp").strip().lower() != "none"


def _protocol(signal: str) -> str:
    return os.environ.get(f"OTEL_EXPORTER_OTLP_{signal}_PROTOCOL") \
        or os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL") or "http/protobuf"


def start(version: str) -> None:
    """Start exporting if the environment asks for it. A setting that cannot work is logged as an error and exports
    nothing: MCP Gate issues tokens with or without a collector."""
    global _exporter
    signals = [s for s in ("TRACES", "METRICS") if _enabled(s)]
    if not signals:
        return
    wrong = {_protocol(s) for s in signals} - {"http/protobuf"}
    if wrong:
        logger.error(f"OpenTelemetry export is off: MCP Gate sends http/protobuf (usually port 4318), not {', '.join(sorted(wrong))}")
        return
    try:
        _exporter = _Exporter(version, traces="TRACES" in signals, metrics="METRICS" in signals)
    except ImportError:
        logger.error("OpenTelemetry export is off: the packages are missing (uv sync --extra otel)")
        return
    logger.info(f"OpenTelemetry export: {' and '.join(s.lower() for s in signals)}")


def stop() -> None:
    """Send what is waiting and stop. An unreachable collector is given up after STOP_SECONDS: the SDK alone retries for
    over 10 seconds, which is when `docker stop` kills the process."""
    global _exporter
    exporter, _exporter = _exporter, None
    if exporter is not None:
        exporter.shutdown()


def tool_calls(server_name: Optional[str], calls: Iterable[dict]) -> None:
    """Calls a server reported, as rows of ``tool_calls`` that were not stored before."""
    if _exporter is not None:
        for call in calls:
            _exporter.tool_call(server_name, call)


def token_request(grant_type: Optional[str], error: Optional[str] = None) -> None:
    """One request to the token endpoint; ``error`` is the OAuth error code of a refused one."""
    if _exporter is not None:
        attributes = {"mcp_gate.oauth.grant_type": grant_type if grant_type in GRANT_TYPES else OTHER}
        if error:
            attributes["error.type"] = error
        _exporter.count("token_requests", attributes)


def audit_event(action: str, status: str) -> None:
    if _exporter is not None:
        _exporter.count("audit_events", {"mcp_gate.audit.action": action, "mcp_gate.audit.status": status})


class HTTPMetricsMiddleware:
    """http.server.request.duration for every request, labelled with the route and never with the path."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or _exporter is None:
            return await self.app(scope, receive, send)
        started, status = time.perf_counter(), 500  # what the server answers when the app raises

        async def watch(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            exporter = _exporter
            if exporter is not None:
                exporter.http_request(scope, status, time.perf_counter() - started)


class _Exporter:
    """The providers are its own, not the process-wide ones, so nothing else in the process starts exporting."""

    def __init__(self, version: str, *, traces: bool, metrics: bool):
        from opentelemetry.sdk.resources import Resource

        attributes = {"service.version": version}
        if not os.environ.get("OTEL_SERVICE_NAME") and "service.name=" not in os.environ.get("OTEL_RESOURCE_ATTRIBUTES", ""):
            attributes["service.name"] = "mcp-gate"
        resource = Resource.create(attributes)
        self._providers = []
        self._tracer = self._call_duration = self._http_duration = None
        self._counters = {}
        if traces:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            provider = TracerProvider(resource=resource, shutdown_on_exit=False)
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
            self._tracer = provider.get_tracer("mcp-gate", version)
            self._providers.append(provider)
        if metrics:
            from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
            from opentelemetry.sdk.metrics import MeterProvider
            from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

            provider = MeterProvider([PeriodicExportingMetricReader(OTLPMetricExporter())], resource=resource,
                                     shutdown_on_exit=False)
            meter = provider.get_meter("mcp-gate", version)
            self._call_duration = meter.create_histogram(
                "mcp.server.operation.duration", unit="s", description="Duration of the tool calls servers reported",
                explicit_bucket_boundaries_advisory=CALL_BUCKETS)
            self._http_duration = meter.create_histogram(
                "http.server.request.duration", unit="s", description="Duration of requests to MCP Gate",
                explicit_bucket_boundaries_advisory=HTTP_BUCKETS)
            self._counters = {
                "token_requests": meter.create_counter("mcp_gate.oauth.token.requests", unit="{request}",
                                                       description="Requests to the token endpoint"),
                "audit_events": meter.create_counter("mcp_gate.audit.events", unit="{event}",
                                                     description="Entries written to the audit log")}
            self._providers.append(provider)

    def tool_call(self, server_name: Optional[str], call: dict) -> None:
        outcome, tool = call["outcome"], call["tool_name"]
        common = {"mcp.method.name": "tools/call", "gen_ai.operation.name": "execute_tool", "mcp_gate.outcome": outcome}
        if server_name:
            common["mcp_gate.server.name"] = server_name
        if outcome != "ok":
            common["error.type"] = outcome
        seconds = (call["duration_ms"] or 0) / 1000
        if self._call_duration is not None:
            self._call_duration.record(seconds, {**common, "gen_ai.tool.name": OTHER if outcome == "not_found" else tool})
        if self._tracer is not None:
            from opentelemetry.trace import SpanKind, StatusCode

            attributes = {**common, "gen_ai.tool.name": tool, "user.id": call["sub"], "mcp_gate.token.id": call["jti"]}
            if call["client_id"]:
                attributes["mcp_gate.client.id"] = call["client_id"]
            if call["reason"]:
                attributes["error.type" if outcome == "error" else "mcp_gate.reason"] = call["reason"]
            started = int(call["started_at"].timestamp() * 1e9)
            name = "tools/call" if outcome == "not_found" else f"tools/call {tool}"
            span = self._tracer.start_span(name, kind=SpanKind.SERVER, attributes=attributes, start_time=started)
            if outcome == "error":
                span.set_status(StatusCode.ERROR)
            span.end(started + int(seconds * 1e9))

    def count(self, counter: str, attributes: dict) -> None:
        if counter in self._counters:
            self._counters[counter].add(1, attributes)

    def http_request(self, scope, status: int, seconds: float) -> None:
        if self._http_duration is None:
            return
        attributes = {"http.request.method": scope["method"] if scope["method"] in HTTP_METHODS else OTHER,
                      "http.response.status_code": status, "url.scheme": scope["scheme"]}
        route = getattr(scope.get("route"), "path", None)
        if route:
            attributes["http.route"] = route
        if status >= 500:
            attributes["error.type"] = str(status)
        self._http_duration.record(seconds, attributes)

    def shutdown(self) -> None:
        threads = [threading.Thread(target=p.shutdown, name="telemetry-stop", daemon=True) for p in self._providers]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + STOP_SECONDS
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            logger.warning(f"OpenTelemetry export: the collector did not answer within {STOP_SECONDS} s; the last data is lost")
