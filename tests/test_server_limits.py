"""What a managed container may use, and how to change it per server (#49)."""

import pytest

from src.marketplace.argv_policy import ArgvPolicyError, validate_docker_args
from src.orchestrator.docker_runtime import DockerRuntime
from src.orchestrator.limits import Limits, limits_of, with_limits
from src.orchestrator.runtime import LaunchRequest
from tests.test_orchestrator_runtime import fake_orchestrator  # noqa: F401  (fixture)

DEFAULT = Limits(memory_mb=2048, cpus=1.0, pids=512)


@pytest.mark.parametrize("flags,expected", [
    ([], DEFAULT),
    (["--rm", "--network", "none"], DEFAULT),
    (["--memory", "512m", "--cpus=1.5", "--pids-limit", "64"], Limits(512, 1.5, 64)),
    (["--memory=3g"], Limits(3072, 1.0, 512)),
    (["--memory=1048576k"], Limits(1024, 1.0, 512)),
    (["--memory=1073741824"], Limits(1024, 1.0, 512)),
    (["--memory=1000000b"], Limits(1, 1.0, 512)),            # rounded up, never to 0
    (["--memory=0", "--cpus=0", "--pids-limit=0"], DEFAULT),  # Docker's "unlimited"
    (["--memory=0g", "--cpus", "0.0"], DEFAULT),
])
def test_limits_of_flags(flags, expected):
    assert limits_of(validate_docker_args(flags)) == expected


@pytest.mark.parametrize("flags", [["--pids-limit=-1"], ["--pids-limit", "-1"], ["--memory=-1"], ["--memory-swap=-1"],
                                   ["--cap-add=ALL"], ["--security-opt=seccomp=unconfined"]])
def test_no_flag_lifts_a_limit(flags):
    with pytest.raises(ArgvPolicyError):
        validate_docker_args(flags)


def test_new_limits_replace_the_old_and_keep_the_rest():
    flags = with_limits(["--init", "--memory", "512m", "--network=none", "--cpus=4"], Limits(1024, 0.5, 100))
    assert flags == ["--init", "--network=none", "--memory=1024m", "--cpus=0.5", "--pids-limit=100"]
    assert limits_of(validate_docker_args(flags)) == Limits(1024, 0.5, 100)


class _Docker:
    """Records containers.run."""

    def __init__(self):
        self.containers, self.kwargs = self, None

    def get(self, name):
        from docker.errors import NotFound
        raise NotFound("none")

    def run(self, image, **kwargs):
        self.kwargs = kwargs


@pytest.mark.parametrize("transport", ["http", "stdio"])
@pytest.mark.parametrize("flags,memory,cpus,pids", [(["--rm"], "2048m", 1_000_000_000, 512),
                                                    (["--init", "--memory=4g", "--cpus=2.5", "--pids-limit=99"], "4096m", 2_500_000_000, 99)])
def test_every_container_is_limited_and_unprivileged(transport, flags, memory, cpus, pids):
    rt = DockerRuntime()
    rt._docker = _Docker()
    rt.launch(LaunchRequest(name="x", transport=transport, image_ref="img:1", run_flags=flags, entrypoint_args=[],
                            stdio_command=["npx", "a"], env={}, host_port=1, container_port=2), lambda *a: None)
    got = rt._docker.kwargs
    assert (got["mem_limit"], got["memswap_limit"], got["nano_cpus"], got["pids_limit"]) == (memory, memory, cpus, pids)
    assert got["cap_drop"] == ["ALL"] and got["security_opt"] == ["no-new-privileges:true"]


@pytest.mark.parametrize("killed", [True, False])
def test_logs_say_when_the_memory_limit_was_reached(killed):
    class Container:
        status, attrs = "exited", {"State": {"OOMKilled": killed}}

        def logs(self, **kw):
            return b"last words"

    class Client:
        class containers:
            get = staticmethod(lambda name: Container())
    rt = DockerRuntime()
    rt._docker = Client()
    assert ("memory limit" in rt.logs("x")) is killed


# ---- per server ---------------------------------------------------------------------------------------------------

NEW = {"memory_mb": 4096, "cpus": 2.0, "pids": 1000}


@pytest.fixture
def server(owner_client, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    rt.name = "docker"
    d = owner_client.post("/api/byo-mcp", json={"name": "srv", "command": "npx", "args": ["-y", "a"], "env_schema": []}).json()
    return owner_client.post(f"/api/byo-mcp/{d['id']}/deploy", json={"env_vars": {}}).json()["process"]


def _launches(rt):
    return [limits_of(c[1].run_flags) for c in rt.calls if c[0] == "launch"]


def test_change_limits_of_a_running_server(owner_client, server, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    assert server["limits"] == {"memory_mb": 2048, "cpus": 1.0, "pids": 512}
    r = owner_client.put(f"/api/managed/{server['id']}/limits", json=NEW)
    assert r.status_code == 200, r.text
    assert r.json()["process"]["limits"] == NEW and r.json()["process"]["actual_state"] == "running"
    assert _launches(rt) == [DEFAULT, Limits(4096, 2.0, 1000)]
    assert "--init" in [c for c in rt.calls if c[0] == "launch"][-1][1].run_flags


def test_a_stopped_server_uses_them_at_its_next_start(owner_client, server, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    owner_client.post(f"/api/managed/{server['id']}/stop")
    assert owner_client.put(f"/api/managed/{server['id']}/limits", json=NEW).json()["process"]["actual_state"] == "stopped"
    assert len(_launches(rt)) == 1
    owner_client.post(f"/api/managed/{server['id']}/start")
    assert _launches(rt)[-1] == Limits(4096, 2.0, 1000)


def test_a_server_that_does_not_start_with_them_is_reported(owner_client, server, fake_orchestrator, db_session):  # noqa: F811
    from db.models import AuditLog

    _, rt = fake_orchestrator
    launch = rt.launch

    def refuse(request, progress):
        raise RuntimeError("Range of CPUs is from 0.01 to 2.00")
    rt.launch = refuse
    r = owner_client.put(f"/api/managed/{server['id']}/limits", json={**NEW, "cpus": 64})
    assert (r.status_code, r.json()["detail"]["error"]) == (500, "managed.limits_restart_failed")
    assert "Range of CPUs" in r.json()["detail"]["params"]["reason"]
    process = owner_client.get(f"/api/managed/{server['id']}").json()
    assert process["actual_state"] == "failed" and process["limits"]["cpus"] == 64
    assert db_session.query(AuditLog).filter(AuditLog.status == "failure").count() == 1
    rt.launch = launch
    assert owner_client.put(f"/api/managed/{server['id']}/limits", json=NEW).status_code == 200


@pytest.mark.parametrize("bad", [{"memory_mb": 0}, {"memory_mb": 63}, {"cpus": 0}, {"pids": 0}, {"pids": -1}, {"cpus": "nan"}])
def test_limits_cannot_be_lifted(owner_client, server, bad, fake_orchestrator):  # noqa: F811
    assert owner_client.put(f"/api/managed/{server['id']}/limits", json={**NEW, **bad}).status_code == 422
    assert len(_launches(fake_orchestrator[1])) == 1


def test_without_docker_there_are_no_limits(owner_client, server, fake_orchestrator):  # noqa: F811
    _, rt = fake_orchestrator
    rt.name = "process"
    r = owner_client.put(f"/api/managed/{server['id']}/limits", json=NEW)
    assert (r.status_code, r.json()["detail"]["error"]) == (409, "managed.limits_need_docker")
    assert len(_launches(rt)) == 1


def test_login_and_unknown_server(client, owner_client):
    url = "/api/managed/00000000-0000-0000-0000-000000000000/limits"
    r = owner_client.put(url, json=NEW)
    assert (r.status_code, r.json()["detail"]["error"]) == (404, "managed.process_not_found")
    owner_client.cookies.clear()
    assert client.put(url, json=NEW).status_code == 401
