"""Searching the official MCP registry (#46): what is offered, and that nothing in an entry is trusted."""

import copy

import httpx
import pytest

from src.marketplace import registry
from src.marketplace.registry import RegistryError

NPM = {"registryType": "npm", "identifier": "@scope/server", "version": "1.2.3", "transport": {"type": "stdio"}}
PYPI = {"registryType": "pypi", "identifier": "a-server", "version": "2.0", "transport": {"type": "stdio"}}


def entry(*packages, status="active", **server):
    return {"server": {"name": "io.github.x/srv", "description": "Does things", "version": "9", "packages": list(packages), **server},
            "_meta": {"io.modelcontextprotocol.registry/official": {"status": status, "publishedAt": "2026-11-28T09:02:57.33Z"}}}


@pytest.fixture
def web(monkeypatch):
    """The registry as a list of pages; records what was asked."""
    class Web:
        pages, asked, status = [[]], [], 200

        def get(self, url, params, **kw):
            assert url == "https://registry.modelcontextprotocol.io/v0.1/servers"
            self.asked.append(params)
            n = int(params.get("cursor", 0))
            more = {"nextCursor": str(n + 1)} if n + 1 < len(self.pages) else {}
            return httpx.Response(self.status, json={"servers": self.pages[n], "metadata": {"count": 0, **more}})
    web = Web()
    web.asked = []
    monkeypatch.setattr(registry.httpx, "get", web.get)
    monkeypatch.setattr(registry, "_cache", type(registry._cache)())
    return web


def only(web, *packages, **kw):
    web.pages = [[entry(*packages, **kw)]]
    found = registry.search("x")
    assert len(found.servers) + found.not_runnable == 1
    return found.servers[0] if found.servers else None


@pytest.mark.parametrize("package,command,args", [
    (NPM, "npx", ["-y", "@scope/server@1.2.3"]),
    ({**NPM, "registryBaseUrl": "https://registry.npmjs.org", "runtimeHint": "npx"}, "npx", ["-y", "@scope/server@1.2.3"]),
    ({**NPM, "runtimeArguments": [{"type": "positional", "value": "-y"}]}, "npx", ["-y", "@scope/server@1.2.3"]),
    ({**NPM, "runtimeArguments": [{"type": "named", "name": "-y"}]}, "npx", ["-y", "@scope/server@1.2.3"]),
    (PYPI, "uvx", ["a-server==2.0"]),
    ({**PYPI, "runtimeArguments": [{"type": "named", "name": "--python", "value": "3.12"}]}, "uvx", ["--python", "3.12", "a-server==2.0"]),
])
def test_launch_line(web, package, command, args):
    found = only(web, package)
    assert (found.command, found.args) == (command, args)
    assert (found.package_type, found.package_name, found.version) == (package["registryType"], package["identifier"], package["version"])


@pytest.mark.parametrize("change", [
    {"registryType": "oci"}, {"registryType": "mcpb"},
    {"transport": {"type": "streamable-http", "url": "http://localhost"}},
    {"registryBaseUrl": "https://registry.npmjs.org.evil.example"}, {"registryBaseUrl": "https://npm.example"},
    {"runtimeHint": "node"}, {"runtimeHint": "bash"},
    {"runtimeArguments": [{"type": "named", "name": "--package", "value": "other"}]},
    {"runtimeArguments": [{"type": "named", "name": "-y", "value": "other"}]},
    {"runtimeArguments": [{"type": "positional", "value": "other"}]},
    {"runtimeArguments": [{"type": "named", "name": "--registry", "value": "https://npm.example"}]},
    {**PYPI, "runtimeArguments": [{"type": "named", "name": "--with", "value": "other"}]},   # installs one more package
    {"identifier": "-c"}, {"identifier": "a;b"}, {"identifier": "git+https://x/y"}, {"identifier": "a@2.0.0 b"}, {"identifier": "x@npm:other"},
    {"version": "1 2"}, {"version": ""}, {"version": None}, {"version": "1.0.0;x"},
    {"packageArguments": [{"type": "positional", "value": "a b"}]}, {"packageArguments": [{"type": "named", "name": "--x;y"}]},
    {"packageArguments": [{"type": "named", "name": "--key", "isSecret": True}]},
    {"packageArguments": [{"type": "named", "name": "--url", "value": "{url}", "variables": {"url": {}}}]},
    {"environmentVariables": [{"name": "A", "value": "{x}", "variables": {"x": {}}}]},
    {"environmentVariables": "none"}, {"identifier": 5}, {"transport": None},
])
def test_what_we_do_not_understand_is_counted_not_offered(web, change):
    assert only(web, {**copy.deepcopy(NPM), **change}) is None
    assert registry.search("x").not_runnable == 1


def test_the_first_package_we_can_run_is_taken(web):
    assert only(web, {**NPM, "registryType": "oci"}, PYPI, NPM).package_name == "a-server"
    web.pages, registry._cache = [[entry(), {"server": None}, {"server": {"name": "x"}}]], type(registry._cache)()
    assert registry.search("remote").not_runnable == 3


def test_arguments_and_environment(web):
    found = only(web, {**NPM, "packageArguments": [
        {"type": "positional", "value": "mcp"},
        {"type": "named", "name": "--tier", "description": "Which", "default": "low", "choices": ["low", "high"], "isRequired": True},
    ], "environmentVariables": [
        {"name": "KEY", "description": "The key", "isRequired": True, "isSecret": True},
        {"name": "MODE", "value": "stdio", "default": "x"}, {"name": "N", "default": 5},
    ]})
    fixed, tier = found.arguments
    assert (fixed.flag, fixed.value) == (None, "mcp")
    assert (tier.flag, tier.value, tier.default, tier.help, tier.required, tier.choices) == ("--tier", None, "low", "Which", True, ["low", "high"])
    assert [(e.name, e.default, e.required, e.secret) for e in found.env] == [("KEY", None, True, True), ("MODE", "stdio", False, False), ("N", "5", False, False)]


def test_deleted_is_gone_and_deprecated_is_marked(web):
    web.pages = [[entry(NPM, status="deleted"), entry(NPM, status="deprecated"), entry(NPM)]]
    found = registry.search("x")
    assert [s.deprecated for s in found.servers] == [True, False] and found.not_runnable == 0


@pytest.mark.parametrize("repository,website,url", [
    ("https://github.com/x/y", "https://y.example", "https://github.com/x/y"),
    ("javascript:alert(1)", "https://y.example", "https://y.example"),
    ("http://y.example", "data:text/html,x", None),
    (None, None, None),
])
def test_only_https_links(web, repository, website, url):
    assert only(web, NPM, repository={"url": repository}, websiteUrl=website).url == url


def test_asks_for_more_pages_until_there_is_enough(web):
    web.pages = [[entry()] * 3, [entry(NPM)] * 19, [entry(NPM)], [entry(NPM)] * 50]
    first = registry.search("mem")
    assert (len(first.servers), first.not_runnable, first.next_cursor) == (20, 3, "3")
    assert web.asked[0] == {"search": "mem", "version": "latest", "limit": 100}
    rest = registry.search("mem", first.next_cursor)
    assert (len(rest.servers), rest.next_cursor) == (50, None)
    web.pages, web.asked = [[entry()]] * 9, []
    assert registry.search("remote only").next_cursor == "4" and len(web.asked) == 4


def test_answers_are_kept_for_a_few_minutes(web, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(registry.time, "monotonic", lambda: now[0])
    registry.search("a")
    registry.search("A")
    assert len(web.asked) == 1
    registry.search("a", "0")
    assert len(web.asked) == 2
    now[0] += 301
    registry.search("a")
    assert len(web.asked) == 3
    for i in range(300):
        registry.search(f"q{i}")
    assert len(registry._cache) == 200


def test_a_failure_is_not_kept(web, monkeypatch):
    web.status = 503
    with pytest.raises(RegistryError, match="503"):
        registry.search("x")
    web.status = 200
    assert registry.search("x").servers == []
    monkeypatch.setattr(registry.httpx, "get", lambda *a, **kw: httpx.Response(200, json=[]))
    with pytest.raises(RegistryError):
        registry.search("y")

    def no_network(*a, **kw):
        raise httpx.ConnectError("no route")
    monkeypatch.setattr(registry.httpx, "get", no_network)
    with pytest.raises(RegistryError, match="no route"):
        registry.search("z")


def test_the_route(client, owner_client, web):
    web.pages = [[entry(NPM), entry()]]
    r = owner_client.get("/api/registry/servers", params={"search": " srv "})
    assert r.status_code == 200 and web.asked[0]["search"] == "srv"
    body = r.json()
    assert (body["servers"][0]["args"], body["not_runnable"], body["next_cursor"]) == (["-y", "@scope/server@1.2.3"], 1, None)
    assert owner_client.get("/api/registry/servers").status_code == 422
    web.status = 500
    r = owner_client.get("/api/registry/servers", params={"search": "other"})
    assert (r.status_code, r.json()["detail"]["error"]) == (502, "managed.registry_failed")
    assert owner_client.get("/api/marketplace").status_code == 200          # the built-in catalog does not need it
    owner_client.cookies.clear()
    assert client.get("/api/registry/servers", params={"search": "x"}).status_code == 401


def test_an_offered_launch_line_can_be_created_and_pinned(owner_client, web, monkeypatch):
    from src.marketplace import package_index

    monkeypatch.setattr(package_index, "resolve", lambda ref: package_index.Resolved(ref.requested or "9.9.9", "2026-12-24T00:00:00Z"))
    for i, package in enumerate((NPM, {**PYPI, "runtimeArguments": [{"type": "named", "name": "--python", "value": "3.12"}]})):
        web.pages = [[entry(package)]]
        found = registry.search(f"x{i}").servers[0]
        r = owner_client.post("/api/byo-mcp", json={"name": f"n{i}", "command": found.command, "args": found.args, "env_schema": []})
        assert r.status_code == 200, r.text
        assert r.json()["pinned"]["version"] == package["version"]
