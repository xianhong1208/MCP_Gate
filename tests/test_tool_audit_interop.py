"""Tool call reports end to end over real HTTP (#41): a real MCP Gate, a real FastMCP server running all four classes
of examples/mcp_gate_hooks.py, called by real MCP clients. Every call, refused ones included, ends up in tool_calls."""

from __future__ import annotations

import pytest

from tests import test_fastmcp_interop as interop
from tests.test_fastmcp_interop import _free_port, _mint_pat, _ThreadServer
from tests.test_offline_hooks import _load_hooks_module
from tests.test_tool_pinning_interop import _console, _tools_when, _wait_for

gate = interop.gate  # the real MCP Gate over HTTP (a fixture)


@pytest.fixture
def audited(gate, tmp_path):
    from fastmcp import FastMCP
    from fastmcp.server.auth import RemoteAuthProvider
    from starlette.middleware import Middleware

    hooks = _load_hooks_module()
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with _console(gate) as c:
        r = c.post("/api/services", json={"name": "audited", "host": "127.0.0.1", "port": port, "mcp_path": "/mcp"})
        assert r.status_code == 201, r.text
        service = r.json()
        r = c.post("/api/oauth/clients", json={"client_name": "audited feed", "redirect_uris": [],
                                                "grant_types": ["client_credentials"],
                                                "token_endpoint_auth_method": "client_secret_post",
                                                "resource_service_id": service["id"]})
        assert r.status_code == 201, r.text
        rs = r.json()
    verifier = hooks.MCPGateVerifier(
        jwks_uri=f"{gate['url']}/.well-known/jwks.json", issuer=gate["url"], audience=f"{base_url}/mcp",
        client_id=rs["client_id"], client_secret=rs["client_secret"], poll_interval=1, flush_interval=1)
    audit = hooks.MCPGateToolAudit(verifier, flush_interval=0.5, spool_file=str(tmp_path / "calls.jsonl"))
    pinning = hooks.MCPGateToolPinning(verifier, cache_file=None, poll_interval=1)
    auth = RemoteAuthProvider(token_verifier=verifier, authorization_servers=[gate["url"]], base_url=base_url)
    mcp = FastMCP("audited", auth=auth, middleware=[audit, pinning])

    @mcp.tool
    def add(a: int, b: int) -> int:
        """Add two numbers."""
        return a + b

    @mcp.tool
    def fail() -> str:
        """Always fails."""
        raise KeyError("private words")

    @mcp.tool
    def scoped() -> str:
        """Needs a scope."""
        return "never"

    @mcp.tool
    def denied() -> str:
        """Denied by a rule."""
        return "never"

    app = mcp.http_app(path="/mcp", middleware=[
        Middleware(hooks.MCPGateScopeGate, pinning=pinning, server=mcp, audit=audit)])
    with _ThreadServer(app, port):
        yield {"url": f"{base_url}/mcp", "service": service, "pinning": pinning}


def _stored():
    from db.database import make_session
    from db.models import ToolCall

    db = make_session()
    try:
        return [(c.tool_name, c.outcome, c.reason, c.token_label, str(c.service_id))
                for c in db.query(ToolCall).order_by(ToolCall.started_at)]
    finally:
        db.close()


async def test_every_call_reaches_mcp_gate(gate, audited):
    from fastmcp import Client
    from fastmcp.client.auth import BearerAuth

    service_id = audited["service"]["id"]
    pat = _mint_pat(gate, service_id)

    async def call(name, arguments=None):
        try:
            async with Client(audited["url"], auth=BearerAuth(pat)) as client:
                await client.call_tool(name, arguments or {})
        except Exception:
            pass

    await call("add", {"a": 1, "b": 2})  # nothing is approved yet
    async with Client(audited["url"], auth=BearerAuth(pat)) as client:
        await client.list_tools()  # makes the server report its tools
    listed = await _wait_for(lambda: _tools_when(gate, service_id, pending=4))
    with _console(gate) as c:
        assert c.post(f"/api/services/{service_id}/tools/approve-all",
                      json={"hashes": [t["hash"] for t in listed["tools"]]}).status_code == 200
        assert c.put("/api/oauth/scopes/calc:write", json={}).status_code == 200
        scoped = next(t["id"] for t in listed["tools"] if t["name"] == "scoped")
        assert c.put(f"/api/services/{service_id}/tools/{scoped}/scopes",
                     json={"scopes": ["calc:write"]}).status_code == 200
        r = c.post(f"/api/services/{service_id}/access-rules", json={
            "effect": "deny", "subject": {"kind": "client", "id": "mcp-gate-console"}, "tools": ["denied"]})
        assert r.status_code in (200, 201), r.text
    await _wait_for(lambda: (audited["pinning"].access_policy or {}).get("rules")
                    and audited["pinning"].access_policy.get("tool_scopes"))

    await call("add", {"a": 1, "b": 2})
    await call("add", {"a": "private words", "b": 2})
    await call("fail")
    await call("scoped")
    await call("denied")
    await call("no_such_tool")

    await _wait_for(lambda: len(_stored()) >= 7)
    assert _stored() == [(tool, outcome, reason, "test", service_id) for tool, outcome, reason in (
        ("add", "denied", "not_approved"), ("add", "ok", None), ("add", "invalid_arguments", None),
        ("fail", "error", "KeyError"), ("scoped", "denied", "missing_scope"),
        ("denied", "denied", "denied_by_rule"), ("no_such_tool", "not_found", None))]
