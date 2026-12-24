"""Managed servers in real containers (#49, #47). Needs a Docker daemon, the mcp-runtime image and the network, so it runs
only with MCP_GATE_DOCKER_TESTS=1 (CI job docker-runtime; MCP_RUNTIME_IMAGE names the image)."""

import os
import time
from dataclasses import asdict

import pytest

from src.marketplace import package_index
from src.orchestrator import manager
from src.orchestrator.docker_runtime import DockerRuntime
from src.orchestrator.limits import DEFAULTS

pytestmark = pytest.mark.skipif(os.environ.get("MCP_GATE_DOCKER_TESTS") != "1", reason="MCP_GATE_DOCKER_TESTS is not 1")

_real_resolve, _real_published_at = package_index.resolve, package_index.published_at


@pytest.fixture
def docker_gate(owner_client, monkeypatch):
    """The API with a real Docker runtime and the real package indexes; removes the containers it started."""
    rt = DockerRuntime()
    orch = manager.Orchestrator(runtime=rt)
    monkeypatch.setattr(manager, "_orchestrator", orch)
    monkeypatch.setattr(package_index, "resolve", _real_resolve)
    monkeypatch.setattr(package_index, "published_at", _real_published_at)
    before = {c.id for c in rt._client().containers.list(all=True)}
    yield owner_client, rt
    for container in rt._client().containers.list(all=True, filters={"label": "mcp-gate.process"}):
        if container.id not in before:
            container.remove(force=True)


def _deploy(client, name, command, args):
    d = client.post("/api/byo-mcp", json={"name": name, "command": command, "args": args, "env_schema": []}).json()
    r = client.post(f"/api/byo-mcp/{d['id']}/deploy", json={"env_vars": {}}).json()
    assert r["success"], r
    return d, r["process"]


def _container(rt, process_id):
    return next(c for c in rt._client().containers.list(filters={"label": f"mcp-gate.process={process_id}"}))


def _in(container, script):
    code, out = container.exec_run(["sh", "-c", script])
    assert code == 0, out
    return out.decode().strip()


@pytest.mark.parametrize("command,args", [("npx", ["-y", "@modelcontextprotocol/server-memory"]), ("uvx", ["mcp-server-time"])])
def test_a_limited_container_runs_a_real_server(docker_gate, command, args):
    client, rt = docker_gate
    _, process = _deploy(client, "real", command, args)
    assert process["actual_state"] == "running" and process["limits"] == asdict(DEFAULTS)
    c = _container(rt, process["id"])
    # as the kernel sees it, not as Docker was told
    assert _in(c, "cat /sys/fs/cgroup/memory.max") == str(2048 * 1024 ** 2)
    assert _in(c, "cat /sys/fs/cgroup/memory.swap.max") == "0"
    assert _in(c, "cat /sys/fs/cgroup/cpu.max") == "100000 100000"
    assert _in(c, "cat /sys/fs/cgroup/pids.max") == "512"
    status = _in(c, "cat /proc/1/status")
    assert "CapBnd:\t0000000000000000" in status and "NoNewPrivs:\t1" in status

    r = client.put(f"/api/managed/{process['id']}/limits", json={"memory_mb": 1024, "cpus": 0.5, "pids": 200})
    assert r.status_code == 200, r.text
    c = _container(rt, process["id"])
    assert (_in(c, "cat /sys/fs/cgroup/memory.max"), _in(c, "cat /sys/fs/cgroup/pids.max")) == (str(1024 ** 3), "200")


def test_reaching_the_memory_limit_is_in_the_logs(docker_gate):
    client, rt = docker_gate
    _, process = _deploy(client, "hog", "npx", ["-y", "@modelcontextprotocol/server-memory"])
    # npx, the bridge and the server need about 220 MB together at the start: 256 MB was enough on some runs only
    r = client.put(f"/api/managed/{process['id']}/limits", json={"memory_mb": 512, "cpus": 1, "pids": 200})
    assert r.status_code == 200, r.text
    c = _container(rt, process["id"])
    c.exec_run(["python3", "-c", "x = bytearray(600 * 1024 ** 2)"])
    deadline = time.monotonic() + 30
    while "memory limit" not in (logs := client.get(f"/api/managed/{process['id']}/logs").json()["logs"]):
        assert time.monotonic() < deadline, logs[:300]
        time.sleep(0.5)


def test_a_start_with_too_little_memory_says_so(docker_gate):
    client, _ = docker_gate
    _, process = _deploy(client, "small", "npx", ["-y", "@modelcontextprotocol/server-memory"])
    r = client.put(f"/api/managed/{process['id']}/limits", json={"memory_mb": 128, "cpus": 1, "pids": 200})
    assert r.status_code == 500, r.text
    after = client.get(f"/api/managed/{process['id']}").json()
    assert after["actual_state"] == "failed" and "memory limit" in after["last_error"], after["last_error"]


def test_upgrade_and_back_in_a_container(docker_gate, db_session):
    from db.models import McpServerVersion

    client, rt = docker_gate
    d = client.post("/api/byo-mcp", json={"name": "up", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"],
                                          "env_schema": []}).json()
    newest = d["pinned"]["version"]
    db_session.query(McpServerVersion).update({"version": "2025.4.25", "as_of": "2025-05-01T00:00:00Z", "published_at": None})
    db_session.commit()
    process = client.post(f"/api/byo-mcp/{d['id']}/deploy", json={"env_vars": {}}).json()["process"]
    command = lambda: " ".join(_container(rt, process["id"]).attrs["Config"]["Cmd"])     # noqa: E731
    assert "server-memory@2025.4.25" in command()
    assert client.post(f"/api/byo-mcp/{d['id']}/check").json()["available"]["version"] == newest
    r = client.post(f"/api/byo-mcp/{d['id']}/upgrade", json={"version": newest})
    assert r.status_code == 200 and r.json()["restarted"] and f"server-memory@{newest}" in command(), r.text
    assert r.json()["tools_pending"] > 0
    assert client.post(f"/api/byo-mcp/{d['id']}/rollback").status_code == 200
    assert "server-memory@2025.4.25" in command()
