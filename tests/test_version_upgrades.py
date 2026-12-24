"""Newer versions of custom servers: found once a day, applied by a person, one step back (#47)."""

import json

import httpx
import pytest

from db.models import AuditLog, McpServerVersion, UserMcpDefinition
from src.adapters import BYODefinitionAdapter
from src.adapters.exceptions import ConflictError
from src.marketplace import package_index
from src.marketplace.package_index import PackageIndexError, Resolved
from src.marketplace.package_spec import PackageRef
from src.scheduler.cleanup_scheduler import CleanupScheduler
from tests.test_orchestrator_runtime import fake_orchestrator  # noqa: F401  (fixture)

_real_published_at = package_index.published_at


class Index:
    """npm as the tests see it: a tag -> version map and publication dates."""

    def __init__(self, monkeypatch):
        self.tags = {None: "1.0.0"}
        self.dates = {"0.9.0": "2025-12-01T00:00:00Z", "1.0.0": "2026-01-01T00:00:00Z", "2.0.0": "2026-02-01T00:00:00Z",
                      "2.1.0": "2026-03-01T00:00:00Z"}
        self.down = False
        monkeypatch.setattr(package_index, "resolve", self.resolve)
        monkeypatch.setattr(package_index, "published_at", self.published_at)

    def resolve(self, ref):
        if self.down:
            raise PackageIndexError("down")
        version = self.tags.get(ref.requested, ref.requested)
        return Resolved(version, f"2026-06-0{version[0]}T00:00:00Z")

    def published_at(self, ref, version):
        if version not in self.dates:
            raise PackageIndexError("no date")
        return self.dates[version]


@pytest.fixture
def index(monkeypatch):
    return Index(monkeypatch)


@pytest.fixture
def server(owner_client, fake_orchestrator, index):  # noqa: F811
    """A deployed server on 1.0.0."""
    d = _create(owner_client)
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/deploy", json={"env_vars": {}}).json()
    assert r["success"] is True
    return {"id": d["id"], "process": r["process"]["id"]}


def _create(client, name="srv", args=("-y", "@scope/server")):
    r = client.post("/api/byo-mcp", json={"name": name, "command": "npx", "args": list(args), "env_schema": []})
    assert r.status_code == 200, r.text
    return r.json()


def _info(client, definition_id):
    return next(d for d in client.get("/api/byo-mcp").json()["definitions"] if d["id"] == definition_id)


def _versions(info):
    return tuple(info[k] and info[k]["version"] for k in ("pinned", "available", "previous"))


def _check(client, definition_id):
    r = client.post(f"/api/byo-mcp/{definition_id}/check")
    assert r.status_code == 200, r.text
    return _versions(r.json())


def _upgrade(client, definition_id, version):
    return client.post(f"/api/byo-mcp/{definition_id}/upgrade", json={"version": version})


def _launches(rt):
    return [(c[1].stdio_command[-1], c[1].env["NPM_CONFIG_BEFORE"]) for c in rt.calls if c[0] == "launch"]


def _fail_to_start(rt, *specs):
    """Launching one of these package specs fails."""
    launch = rt.launch

    def picky(request, progress):
        if request.stdio_command[-1] in specs:
            rt.calls.append(("launch", request))
            raise RuntimeError("boom")
        launch(request, progress)
    rt.launch = picky


# ---- when a version was published --------------------------------------------------------------------------------

@pytest.mark.parametrize("ref,body,url,expected", [
    (PackageRef("npm", "@scope/server", None, 0), {"time": {"1.0.0": "2026-01-02T03:04:05.678Z"}},
     "https://registry.npmjs.org/@scope%2Fserver", "2026-01-02T03:04:05Z"),
    (PackageRef("pypi", "server", None, 0),
     {"urls": [{"upload_time_iso_8601": "2026-01-02T05:00:00.5Z"}, {"upload_time_iso_8601": "2026-01-02T03:04:05.1Z"}]},
     "https://pypi.org/pypi/server/1.0.0/json", "2026-01-02T03:04:05Z"),
])
def test_publication_date_comes_from_the_index(monkeypatch, ref, body, url, expected):
    asked = []
    monkeypatch.setattr(package_index.httpx, "get", lambda u, **kw: asked.append(u) or httpx.Response(200, json=body))
    assert _real_published_at(ref, "1.0.0") == expected
    assert asked == [url]


@pytest.mark.parametrize("ref,body", [
    (PackageRef("npm", "server", None, 0), {"time": {"9.9.9": "2026-01-02T03:04:05Z"}}),
    (PackageRef("npm", "server", None, 0), {"time": {"1.0.0": "yesterday"}}),
    (PackageRef("npm", "server", None, 0), ["server"]),
    (PackageRef("pypi", "server", None, 0), {"urls": []}),
])
def test_no_publication_date_is_an_error_not_a_guess(monkeypatch, ref, body):
    monkeypatch.setattr(package_index.httpx, "get", lambda u, **kw: httpx.Response(200, json=body))
    with pytest.raises(PackageIndexError):
        _real_published_at(ref, "1.0.0")


# ---- looking for newer versions ----------------------------------------------------------------------------------

def test_a_newer_version_is_shown_and_not_installed(owner_client, server, index, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    assert _check(owner_client, server["id"]) == ("1.0.0", None, None)
    index.tags[None] = "2.0.0"
    assert _check(owner_client, server["id"]) == ("1.0.0", "2.0.0", None)
    offer = _info(owner_client, server["id"])["available"]
    assert offer["published_at"] == "2026-02-01T00:00:00Z" and offer["found_at"] and offer["applied_at"] is None
    assert len(_launches(rt)) == 1                                       # nothing restarted

    index.tags[None] = "2.1.0"                                           # only the newest is on offer
    assert _check(owner_client, server["id"]) == ("1.0.0", "2.1.0", None)
    index.tags[None] = "1.0.0"                                           # 2.1.0 was withdrawn
    assert _check(owner_client, server["id"]) == ("1.0.0", None, None)
    index.tags[None] = "0.9.0"                                           # an older release is no upgrade
    assert _check(owner_client, server["id"]) == ("1.0.0", None, None)


def test_a_version_without_a_known_date_is_offered(owner_client, server, index):
    index.tags[None] = "3.0.0"
    assert _check(owner_client, server["id"]) == ("1.0.0", "3.0.0", None)
    assert _info(owner_client, server["id"])["available"]["published_at"] is None


def test_an_offer_stays_as_it_was_found(owner_client, server, index):
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    before = _info(owner_client, server["id"])["available"]
    index.dates["2.0.0"] = "2026-05-05T00:00:00Z"
    _check(owner_client, server["id"])
    assert _info(owner_client, server["id"])["available"] == before


@pytest.mark.parametrize("written,pinned,offered", [
    ("@scope/server@1.0.0", "1.0.0", "2.0.0"),       # a version in the command: where it started
    ("@scope/server@latest", "2.0.0", None),
    ("@scope/server@next", "1.0.0", "2.1.0"),        # a tag is followed
])
def test_what_the_command_names_decides_what_is_looked_for(owner_client, index, written, pinned, offered):
    index.tags.update({None: "2.0.0", "latest": "2.0.0", "next": "1.0.0"})
    d = _create(owner_client, args=("-y", written))
    assert d["pinned"]["version"] == pinned
    index.tags["next"] = "2.1.0"
    assert _check(owner_client, d["id"]) == (pinned, offered, None)


def test_daily_job_covers_every_pinned_server(owner_client, index, monkeypatch, db_session):
    a, b = _create(owner_client, "a"), _create(owner_client, "b", ("-y", "broken"))
    index.down = True
    c = _create(owner_client, "c")                                       # created while npm was away: not pinned
    index.down = False
    index.tags[None] = "2.0.0"
    resolve = index.resolve

    def one_fails(ref):
        if ref.name == "broken":
            raise PackageIndexError("HTTP 500")
        return resolve(ref)
    monkeypatch.setattr(package_index, "resolve", one_fails)
    CleanupScheduler.check_versions()
    found = {d["name"]: _versions(d) for d in owner_client.get("/api/byo-mcp").json()["definitions"]}
    assert found == {"a": ("1.0.0", "2.0.0", None), "b": ("1.0.0", None, None), "c": (None, None, None)}
    assert {a["id"], b["id"], c["id"]} == {str(d.id) for d in db_session.query(UserMcpDefinition)}


@pytest.mark.asyncio
async def test_daily_job_is_scheduled_and_runs_soon_after_the_start():
    from datetime import datetime, timedelta, timezone

    scheduler = CleanupScheduler()
    scheduler.start()
    try:
        job = scheduler.scheduler.get_job("check_versions")
        assert job.trigger.interval == timedelta(days=1)
        assert timedelta(0) < job.next_run_time - datetime.now(timezone.utc) <= timedelta(minutes=5)
    finally:
        scheduler.stop()


def test_check_refusals(owner_client, index):
    index.down = True
    d = _create(owner_client)
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/check")
    assert (r.status_code, r.json()["detail"]["error"]) == (409, "byo.not_pinned")
    index.down = False
    assert owner_client.post(f"/api/byo-mcp/{d['id']}/pin").status_code == 200
    index.down = True
    r = owner_client.post(f"/api/byo-mcp/{d['id']}/check")
    assert (r.status_code, r.json()["detail"]["error"]) == (502, "byo.package_index_failed")


# ---- upgrade and back --------------------------------------------------------------------------------------------

def test_upgrade_and_back(owner_client, server, index, fake_orchestrator, db_session):  # noqa: F811
    _, rt = fake_orchestrator
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    r = _upgrade(owner_client, server["id"], "2.0.0")
    assert r.status_code == 200, r.text
    assert r.json()["restarted"] is True and _versions(r.json()["definition"]) == ("2.0.0", None, "1.0.0")
    assert _launches(rt)[-1] == ("@scope/server@2.0.0", "2026-06-02T00:00:00Z")
    process = owner_client.get(f"/api/managed/{server['process']}").json()
    assert process["actual_state"] == "running"

    r = owner_client.post(f"/api/byo-mcp/{server['id']}/rollback")
    assert r.status_code == 200, r.text
    assert _versions(r.json()["definition"]) == ("1.0.0", "2.0.0", None)  # the way forward stays open
    assert _launches(rt)[-1] == ("@scope/server@1.0.0", "2026-06-01T00:00:00Z")
    r = owner_client.post(f"/api/byo-mcp/{server['id']}/rollback")
    assert (r.status_code, r.json()["detail"]["error"]) == (409, "byo.no_previous_version")

    details = [json.loads(a.details) if isinstance(a.details, str) else a.details for a in db_session.query(AuditLog)]
    moves = [(d["action"], d["from"], d["to"]) for d in details if d and "from" in d]
    assert sorted(moves) == [("rollback_byo_version", "2.0.0", "1.0.0"), ("upgrade_byo_version", "1.0.0", "2.0.0")]


def test_only_one_step_back_is_kept(owner_client, server, index, db_session):
    for version in ("2.0.0", "2.1.0"):
        index.tags[None] = version
        _check(owner_client, server["id"])
        assert _upgrade(owner_client, server["id"], version).status_code == 200
    assert _versions(_info(owner_client, server["id"])) == ("2.1.0", None, "2.0.0")
    assert db_session.query(McpServerVersion).count() == 2


def test_a_version_that_does_not_start_is_taken_back(owner_client, server, index, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    before = _info(owner_client, server["id"])
    _fail_to_start(rt, "@scope/server@2.0.0")
    r = _upgrade(owner_client, server["id"], "2.0.0")
    assert (r.status_code, r.json()["detail"]["error"]) == (500, "byo.version_change_failed")
    assert r.json()["detail"]["params"]["kept"] == "1.0.0" and "boom" in r.json()["detail"]["params"]["reason"]
    assert [spec for spec, _ in _launches(rt)][-2:] == ["@scope/server@2.0.0", "@scope/server@1.0.0"]
    assert _info(owner_client, server["id"]) == before
    process = owner_client.get(f"/api/managed/{server['process']}").json()
    assert process["actual_state"] == "running" and not process["last_error"]


def test_when_the_old_version_does_not_come_back_either(owner_client, server, index, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    _fail_to_start(rt, "@scope/server@2.0.0", "@scope/server@1.0.0")
    r = _upgrade(owner_client, server["id"], "2.0.0")
    assert (r.status_code, r.json()["detail"]["error"]) == (500, "byo.version_change_stuck")
    assert _versions(_info(owner_client, server["id"])) == ("1.0.0", "2.0.0", None)
    process = owner_client.get(f"/api/managed/{server['process']}").json()
    assert process["actual_state"] == "failed" and "boom" in process["last_error"]


def test_a_stopped_server_stays_stopped(owner_client, server, index, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    assert owner_client.post(f"/api/managed/{server['process']}/stop").status_code == 200
    r = _upgrade(owner_client, server["id"], "2.0.0").json()
    assert r["restarted"] is False and r["tools_pending"] is None and _versions(r["definition"]) == ("2.0.0", None, "1.0.0")
    assert len(_launches(rt)) == 1
    assert owner_client.post(f"/api/managed/{server['process']}/start").status_code == 200
    assert _launches(rt)[-1][0] == "@scope/server@2.0.0"


def test_only_the_version_the_person_saw_is_applied(owner_client, server, index, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    r = _upgrade(owner_client, server["id"], "2.0.0")                     # nothing on offer
    assert (r.status_code, r.json()["detail"]["error"]) == (409, "byo.version_not_offered")
    index.tags[None] = "2.1.0"
    _check(owner_client, server["id"])
    r = _upgrade(owner_client, server["id"], "2.0.0")                     # the page still showed 2.0.0
    assert (r.status_code, r.json()["detail"]["error"]) == (409, "byo.version_not_offered")
    assert _versions(_info(owner_client, server["id"])) == ("1.0.0", "2.1.0", None) and len(_launches(rt)) == 1


def test_two_requests_cannot_both_switch(owner_client, index, db_session):
    d = _create(owner_client)
    index.tags[None] = "2.0.0"
    _check(owner_client, d["id"])
    definition = BYODefinitionAdapter.get_by_id(db_session, d["id"])
    target = definition.available_version
    seen = target.state, definition.current_version.id
    assert _upgrade(owner_client, d["id"], "2.0.0").status_code == 200
    assert seen[0] == "available"
    with pytest.raises(ConflictError):                                    # this session still sees the old states
        BYODefinitionAdapter.switch_version(db_session, definition, target, demote_to="previous", actor="x")
    assert _versions(_info(owner_client, d["id"])) == ("2.0.0", None, "1.0.0")


def test_an_upgrade_during_a_check_is_not_offered_again(owner_client, server, index, monkeypatch):
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    index.tags[None] = "2.1.0"
    asked = []

    def slow_date(ref, version):
        if not asked:                                                     # meanwhile: another check, and its upgrade
            asked.append(version)
            _check(owner_client, server["id"])
            assert _upgrade(owner_client, server["id"], "2.1.0").status_code == 200
        return index.dates[version]
    monkeypatch.setattr(package_index, "published_at", slow_date)
    assert _check(owner_client, server["id"]) == ("2.1.0", None, "1.0.0")


def test_new_tools_wait_for_approval_after_an_upgrade(owner_client, server, index, monkeypatch):
    from src.api import managed_routes
    from src.discovery.scanner import MCPToolInfo

    class Scanner:
        async def get_tools_list(self, **kw):
            return [MCPToolInfo(name="read", description="Read.", input_schema={"type": "object"})]
    monkeypatch.setattr(managed_routes, "get_scanner", Scanner)
    index.tags[None] = "2.0.0"
    _check(owner_client, server["id"])
    assert _upgrade(owner_client, server["id"], "2.0.0").json()["tools_pending"] == 1
    service_id = owner_client.get(f"/api/managed/{server['process']}").json()["service_id"]
    tools = owner_client.get(f"/api/services/{service_id}/tools").json()
    assert [t["name"] for t in tools["tools"]] == ["read"] and tools["pending_count"] == 1


def test_the_service_description_names_no_version(owner_client, server):
    service = next(s for s in owner_client.get("/api/services").json()["services"])
    assert service["description"] == "Custom MCP (BYO): npx -y @scope/server"    # it would be wrong after an upgrade


@pytest.mark.parametrize("path", ["check", "upgrade", "rollback"])
def test_login_and_unknown_server(client, owner_client, path):
    url = f"/api/byo-mcp/00000000-0000-0000-0000-000000000000/{path}"
    r = owner_client.post(url, json={"version": "1"})
    assert (r.status_code, r.json()["detail"]["error"]) == (404, "byo.definition_not_found")
    owner_client.cookies.clear()
    assert client.post(url, json={"version": "1"}).status_code == 401


def test_a_pin_keeps_its_publication_date(owner_client, index):
    d = _create(owner_client)
    assert d["pinned"]["published_at"] == "2026-01-01T00:00:00Z"
    del index.dates["1.0.0"]                                              # no date: pinned all the same
    assert _create(owner_client, "two")["pinned"]["published_at"] is None
