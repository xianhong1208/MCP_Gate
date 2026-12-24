"""A host name with several addresses: the next one is tried when a connection cannot be made (#100)."""

import asyncio
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from src.discovery import scanner as scanner_mod
from src.discovery.scanner import MCPScanner, ScannerSSRFError
from src.oauth import client_assertion, client_metadata
from src.oauth.errors import OAuthError
from src.utils.addresses import first_connected

V6, V4 = "2606:4700::1", "52.1.1.1"
URL = "https://client.example/doc.json"


def _resolve_to(monkeypatch, *addresses):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: (
        [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in addresses]
        if host in ("localhost", "client.example") else real(host, *a, **k)))


@pytest.fixture
def ipv4_server():
    """An MCP server that listens on 127.0.0.1 only."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            call = json.loads(self.rfile.read(int(self.headers["content-length"])))
            info = {"serverInfo": {"name": "demo", "version": "1"}, "capabilities": {"tools": {}}}
            result = {"server/discover": {"supportedVersions": ["2026-07-28"], **info},
                      "initialize": {"protocolVersion": "2025-06-18", **info},
                      "tools/list": {"tools": [{"name": "hello", "inputSchema": {"type": "object"}}]}}
            body = json.dumps({"jsonrpc": "2.0", "id": call.get("id"), "result": result.get(call["method"], {})}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


# ---- the scanner --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("addresses", [("::1", "127.0.0.1"), ("127.0.0.1", "::1")])
async def test_a_server_on_one_of_the_addresses_is_found(monkeypatch, ipv4_server, addresses):
    _resolve_to(monkeypatch, *addresses)
    scanner = MCPScanner()
    assert await scanner.scan_ports("localhost", [ipv4_server]) == [ipv4_server]
    result = await scanner.verify_mcp_service("localhost", ipv4_server)
    assert result.success, result.error
    assert [tool.name for tool in await scanner.get_tools_list("localhost", ipv4_server)] == ["hello"]


async def test_one_forbidden_address_refuses_the_name(monkeypatch, ipv4_server):
    async def no_connect(*args, **kwargs):
        raise AssertionError("connected")
    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", no_connect)
    _resolve_to(monkeypatch, "127.0.0.1", "169.254.169.254")
    scanner = MCPScanner()
    result = await scanner.verify_mcp_service("localhost", ipv4_server)
    assert not result.success and "disallowed address" in result.error
    for attempt in (scanner.scan_ports("localhost", [ipv4_server]), scanner.get_tools_list("localhost", ipv4_server)):
        with pytest.raises(ScannerSSRFError):
            await attempt


async def test_a_silent_address_leaves_time_for_the_next(monkeypatch, ipv4_server):
    real = asyncio.open_connection

    async def connect(host, port, **kwargs):
        if host == V6:
            await asyncio.sleep(60)
        return await real(host, port, **kwargs)
    monkeypatch.setattr(scanner_mod.asyncio, "open_connection", connect)
    _resolve_to(monkeypatch, V6, "127.0.0.1")
    started = time.monotonic()
    assert (await MCPScanner(timeout=0.4).verify_mcp_service("localhost", ipv4_server)).success
    assert time.monotonic() - started < 10  # timing: the silent address would take 60 s


# ---- fetching a client's documents --------------------------------------------------------------------------------

@pytest.mark.parametrize("error", [httpx.ConnectError("no route"), httpx.ConnectTimeout("silent")])
def test_no_connection_moves_on_to_the_next_address(error):
    tried = []

    def fetch(address, timeout):
        tried.append(address)
        if address == V6:
            raise error
        return "answer"
    assert first_connected([V6, V4], fetch, timeout=5) == "answer"
    assert tried == [V6, V4]


@pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("odd"), ValueError("too large")])
def test_any_other_error_is_the_answer(error):
    tried = []

    def fetch(address, timeout):
        tried.append(address)
        raise error
    with pytest.raises(type(error)):
        first_connected([V6, V4], fetch, timeout=5)
    assert tried == [V6]


def test_the_last_address_reports_its_error_and_all_share_the_time():
    budgets = []

    def fetch(address, timeout):
        budgets.append((timeout.connect, timeout.read))
        raise httpx.ConnectError(address)
    with pytest.raises(httpx.ConnectError, match=V4):
        first_connected([V6, "2606:4700::2", V4], fetch, timeout=6)
    assert [connect for connect, _ in budgets] == pytest.approx([2, 3, 6], abs=0.5)
    assert all(read <= 6 for _, read in budgets)


@pytest.fixture
def ipv6_unreachable(monkeypatch):
    """client.example has an IPv6 and an IPv4 address, and this machine reaches only the second."""
    tried = []

    def handler(request):
        tried.append(request.url.host)
        if request.url.host == V6:
            raise httpx.ConnectError("Network is unreachable")
        return httpx.Response(200, json={"keys": [], "client_id": URL})
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: real(transport=httpx.MockTransport(handler)))
    _resolve_to(monkeypatch, V6, V4)
    client_assertion.reset_caches()
    yield tried
    client_assertion.reset_caches()


def test_a_client_document_is_fetched_over_ipv4(ipv6_unreachable):
    assert client_metadata.fetch_document(URL)[0]["client_id"] == URL
    assert ipv6_unreachable == [V6, V4]


def test_client_keys_are_fetched_over_ipv4(ipv6_unreachable, monkeypatch):
    monkeypatch.setattr(client_assertion, "validate_jwks_document", lambda doc: doc)
    assert client_assertion.fetch_jwks(URL)["client_id"] == URL
    assert ipv6_unreachable == [V6, V4]


def test_a_private_address_among_public_ones_is_refused(ipv6_unreachable, monkeypatch):
    _resolve_to(monkeypatch, V4, "10.0.0.5")
    with pytest.raises(client_metadata.MetadataError, match="non-public"):
        client_metadata.fetch_document(URL)
    with pytest.raises(OAuthError):
        client_assertion.fetch_jwks(URL)
    assert ipv6_unreachable == []


def test_the_order_of_the_resolver_is_kept(monkeypatch):
    _resolve_to(monkeypatch, V4, V6, V4)
    assert client_metadata._pinned_addresses(URL) == [V4, V6]
    assert client_assertion._pinned_addresses(URL, allow_loopback=False) == [V4, V6]
