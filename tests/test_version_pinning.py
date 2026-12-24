"""Custom servers start with the version they were created with (#47)."""

import httpx
import pytest

from db.models import McpServerVersion, UserMcpDefinition
from src.marketplace import package_index
from src.marketplace.package_index import PackageIndexError, PackageNotFoundError, Resolved
from src.marketplace.package_spec import (
    NO_PACKAGE, NOT_IN_INDEX, SEVERAL_PACKAGES, UNKNOWN_OPTION, PackageRef, find_package, pinned_launch,
)
from tests.test_orchestrator_runtime import fake_orchestrator  # noqa: F401  (fixture)

AS_OF = "2026-03-01T00:00:00Z"
_real_resolve = package_index.resolve


# ---------------------------------------------------------------------------
# reading and rewriting the command
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("command,args,pinned,env", [
    ("npx", ["-y", "@scope/server"], ["-y", "@scope/server@1.2.3"], "NPM_CONFIG_BEFORE"),
    ("npx", ["server@latest", "--port", "1"], ["server@1.2.3", "--port", "1"], "NPM_CONFIG_BEFORE"),
    ("npx", ["-y", "--package=@scope/server@1", "run-it"], ["-y", "--package=@scope/server@1.2.3", "run-it"],
     "NPM_CONFIG_BEFORE"),
    ("npx", ["-p", "server", "run-it", "x@y"], ["-p", "server@1.2.3", "run-it", "x@y"], "NPM_CONFIG_BEFORE"),
    ("uvx", ["mcp-server-time"], ["mcp-server-time==1.2.3"], "UV_EXCLUDE_NEWER"),
    ("uvx", ["mcp-server-time@latest", "--tz", "UTC"], ["mcp-server-time==1.2.3", "--tz", "UTC"], "UV_EXCLUDE_NEWER"),
    ("uvx", ["--python", "3.13", "--with", "other", "--from", "pkg==1.0", "prog"],
     ["--python", "3.13", "--with", "other", "--from", "pkg==1.2.3", "prog"], "UV_EXCLUDE_NEWER"),
])
def test_pinning_changes_only_the_package_argument(command, args, pinned, env):
    before = list(args)
    assert pinned_launch(command, args, "1.2.3", AS_OF) == (pinned, {env: AS_OF})
    assert args == before


@pytest.mark.parametrize("command,args,reason", [
    ("node", ["server.js"], NO_PACKAGE),
    ("python", ["-m", "server"], NO_PACKAGE),
    ("npx", ["-y"], NO_PACKAGE),
    ("uvx", ["--from"], NO_PACKAGE),
    ("npx", ["-c", "server"], UNKNOWN_OPTION),
    ("uvx", ["--exclude-newer", "2026-01-01", "pkg"], UNKNOWN_OPTION),
    ("npx", ["-p", "one", "-p", "two", "run"], SEVERAL_PACKAGES),
    ("npx", ["github:owner/repo"], NOT_IN_INDEX),
    ("npx", ["owner/repo"], NOT_IN_INDEX),
    ("npx", ["./server"], NOT_IN_INDEX),
    ("uvx", ["--from", "git+https://example.com/x.git", "x"], NOT_IN_INDEX),
])
def test_commands_that_cannot_be_pinned_say_why(command, args, reason):
    assert find_package(command, args) == reason
    with pytest.raises(ValueError):
        pinned_launch(command, args, "1.2.3", AS_OF)


# ---------------------------------------------------------------------------
# asking the index
# ---------------------------------------------------------------------------
def _index(monkeypatch, status=200, body=None, headers=None, error=None):
    asked = []

    def get(url, **kwargs):
        asked.append(url)
        if error:
            raise error
        return httpx.Response(status, json=body, headers=headers or {"date": "Sun, 01 Mar 2026 00:00:00 GMT"})
    monkeypatch.setattr(package_index.httpx, "get", get)
    return asked


@pytest.mark.parametrize("ref,body,url", [
    (PackageRef("npm", "@scope/server", None, 0), {"version": "2.0.0"}, "https://registry.npmjs.org/@scope%2Fserver/latest"),
    (PackageRef("npm", "server", "next", 0), {"version": "2.0.0"}, "https://registry.npmjs.org/server/next"),
    (PackageRef("pypi", "server", "latest", 0), {"info": {"version": "2.0.0"}}, "https://pypi.org/pypi/server/json"),
    (PackageRef("pypi", "server", "2.0.0", 0), {"info": {"version": "2.0.0"}}, "https://pypi.org/pypi/server/2.0.0/json"),
])
def test_index_answers_version_and_its_own_time(monkeypatch, ref, body, url):
    asked = _index(monkeypatch, body=body)
    assert _real_resolve(ref) == Resolved("2.0.0", AS_OF)
    assert asked == [url]


def test_time_of_a_cached_answer_is_when_it_was_given(monkeypatch):
    _index(monkeypatch, body={"version": "2.0.0"}, headers={"date": "Sun, 01 Mar 2026 00:00:00 GMT", "age": "90"})
    assert _real_resolve(PackageRef("npm", "server", None, 0)).as_of == "2026-03-01T00:01:30Z"


@pytest.mark.parametrize("answer,error", [
    ({"status": 404, "body": "Not Found"}, PackageNotFoundError),
    ({"status": 503, "body": {}}, PackageIndexError),
    ({"body": {"name": "server"}}, PackageIndexError),
    ({"body": ["server"]}, PackageIndexError),
    ({"body": {"version": "1.0 --registry=http://evil"}}, PackageIndexError),
    ({"body": {"version": "--flag"}}, PackageIndexError),
    ({"error": httpx.ConnectError("no route")}, PackageIndexError),
])
def test_bad_answers_never_become_a_version(monkeypatch, answer, error):
    _index(monkeypatch, **answer)
    with pytest.raises(PackageIndexError) as e:
        _real_resolve(PackageRef("npm", "server", None, 0))
    assert type(e.value) is error


# ---------------------------------------------------------------------------
# API: create, pin, start
# ---------------------------------------------------------------------------
def _index_has(monkeypatch, version, as_of=AS_OF):
    monkeypatch.setattr(package_index, "resolve", lambda ref: Resolved(version, as_of))


def _create(client, name="srv", command="npx", args=("-y", "@scope/server")):
    r = client.post("/api/byo-mcp", json={"name": name, "command": command, "args": list(args), "env_schema": [
        {"name": "NPM_CONFIG_BEFORE", "required": False}, {"name": "KEY", "required": False}]})
    assert r.status_code == 200, r.text
    return r.json()


def _launched(rt):
    return [c[1] for c in rt.calls if c[0] == "launch"][-1]


def test_server_keeps_starting_with_the_version_it_was_created_with(owner_client, fake_orchestrator, monkeypatch):  # noqa: F811
    _, rt = fake_orchestrator
    _index_has(monkeypatch, "1.2.3")
    d = _create(owner_client)
    assert d["pinned"]["version"] == "1.2.3" and d["pinned"]["as_of"] == AS_OF and d["pin_blocked"] is None
    assert d["args"] == ["-y", "@scope/server"]                       # the command stays as it was written

    _index_has(monkeypatch, "9.9.9", "2026-12-01T00:00:00Z")          # a newer release appears
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/deploy", json={
        "env_vars": {"KEY": "k", "NPM_CONFIG_BEFORE": "2030-01-01"}}).json()
    assert r["success"] is True
    for _ in range(2):
        request = _launched(rt)
        assert request.stdio_command == ["npx", "-y", "@scope/server@1.2.3"]
        assert request.env == {"KEY": "k", "NPM_CONFIG_BEFORE": AS_OF}  # the pin wins over the server's own value
        owner_client.post(f"/api/managed/{r['process']['id']}/stop")
        assert owner_client.post(f"/api/managed/{r['process']['id']}/start").status_code == 200


def test_unreachable_index_does_not_stop_an_install(owner_client, fake_orchestrator, monkeypatch):  # noqa: F811
    _, rt = fake_orchestrator
    d = _create(owner_client)
    assert d["pinned"] is None and d["pin_blocked"] is None
    assert owner_client.post(f"/api/byo-mcp/{d['id']}/deploy", json={}).json()["success"] is True
    assert _launched(rt).stdio_command == ["npx", "-y", "@scope/server"] and _launched(rt).env == {}

    _index_has(monkeypatch, "1.2.3")
    pinned = owner_client.post(f"/api/byo-mcp/{d['id']}/pin")
    assert pinned.status_code == 200 and pinned.json()["pinned"]["version"] == "1.2.3"
    assert owner_client.get("/api/byo-mcp").json()["definitions"][0]["pinned"]["version"] == "1.2.3"

    again = owner_client.post(f"/api/byo-mcp/{d['id']}/pin")
    assert again.status_code == 409 and again.json()["detail"]["error"] == "byo.already_pinned"
    assert owner_client.get("/api/byo-mcp").json()["definitions"][0]["pinned"]["version"] == "1.2.3"


def test_pin_refusals(owner_client, monkeypatch):
    d = _create(owner_client, "by-hand", "node", ["server.js"])
    assert d["pinned"] is None and d["pin_blocked"] == "no_package"
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/pin")
    assert (r.status_code, r.json()["detail"]["error"]) == (400, "byo.not_pinnable")

    d = _create(owner_client, "pkg")
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/pin")
    assert (r.status_code, r.json()["detail"]["error"]) == (502, "byo.package_index_failed")

    def missing(ref):
        raise PackageNotFoundError("no")
    monkeypatch.setattr(package_index, "resolve", missing)
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/pin")
    assert (r.status_code, r.json()["detail"]["error"]) == (404, "byo.package_not_found")
    r = owner_client.post("/api/byo-mcp/00000000-0000-0000-0000-000000000000/pin")
    assert (r.status_code, r.json()["detail"]["error"]) == (404, "byo.definition_not_found")


def test_pinning_needs_a_login(client):
    assert client.post("/api/byo-mcp/00000000-0000-0000-0000-000000000000/pin").status_code == 401


def test_deleting_a_server_deletes_its_versions(owner_client, monkeypatch, db_session):
    _index_has(monkeypatch, "1.2.3")
    d = _create(owner_client)
    assert db_session.query(McpServerVersion).count() == 1
    assert owner_client.delete(f"/api/byo-mcp/{d['id']}").status_code == 200
    db_session.expire_all()
    assert db_session.query(McpServerVersion).count() == 0 and db_session.query(UserMcpDefinition).count() == 0
