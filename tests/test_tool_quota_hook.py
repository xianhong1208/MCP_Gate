"""Quotas in examples/mcp_gate_hooks.py (#43): which calls are refused, for how long, and that a day's calls are
counted once although they reach MCP Gate late, twice or never."""

import asyncio
import json
import time
from urllib.parse import parse_qs

import httpx
import pytest

from tests.test_offline_hooks import _load_hooks_module

AUDIENCE = "http://127.0.0.1:8123/mcp"
ANN = {"jti": "t-ann", "sub": "ann", "client_id": "app"}
BOB = {"jti": "t-bob", "sub": "bob", "client_id": "app"}
DAY = 86400


@pytest.fixture(scope="module")
def hooks():
    return _load_hooks_module()


class Clock:
    """Stands in for the hooks file's ``time`` module."""

    def __init__(self):
        self.now = 1_800_000_000.0

    def time(self):
        return self.now

    def monotonic(self):
        return self.now - 1_700_000_000

    perf_counter = monotonic


@pytest.fixture
def clock(hooks, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(hooks, "time", clock)
    return clock


def _quota(id="q", kind="everyone", subject=None, tools=("*",), **limits):
    return {"id": id, "subject": {"kind": kind, "id": subject}, "tools": list(tools),
            "per_minute": limits.get("per_minute"), "per_day": limits.get("per_day")}


def _usage(clock, used=None, day=0):
    start = clock.now - 3600 + day * DAY
    return {"day_start": start, "day_end": start + DAY, "used": used or {}}


# ---- the limits -------------------------------------------------------------------------------------------------

def test_per_minute_is_the_last_60_seconds(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_minute=2)]
    assert quotas.take(q, ANN, "a") is None
    clock.now += 40
    assert quotas.take(q, ANN, "b") is None
    refusal = quotas.take(q, ANN, "a")
    assert "2 calls per minute" in refusal and "in 20 s" in refusal
    assert quotas.take(q, BOB, "a") is None  # each caller has the whole limit
    clock.now += 20
    assert quotas.take(q, ANN, "a") is None  # the first call is a minute old; the refused one did not count
    assert quotas.take(q, ANN, "a") is not None


def test_per_day_adds_what_mcp_gate_counted_and_starts_again_the_next_day(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_day=5)]
    quotas.sync(_usage(clock, {"q": {"ann": 3}}), [])
    assert [quotas.take(q, ANN, "a") is None for _ in range(3)] == [True, True, False]
    assert "5 calls per day" in quotas.take(q, ANN, "a") and "in 23 h 0 min" in quotas.take(q, ANN, "a")
    clock.now += DAY - 3600  # midnight, MCP Gate not asked since
    assert [quotas.take(q, ANN, "a") is None for _ in range(6)] == [True] * 5 + [False]
    clock.now += 3 * DAY
    assert quotas.take(q, ANN, "a") is None


@pytest.mark.parametrize("quota, counted", [
    (_quota(kind="user", subject="ann", per_day=1), [ANN]),
    (_quota(kind="pat", subject="t-bob", per_day=1), [BOB]),
    (_quota(kind="client", subject="app", per_day=1), [ANN, BOB]),
    (_quota(kind="client", subject="other", per_day=1), []),
])
def test_who_a_quota_is_for(hooks, clock, quota, counted):
    for claims in (ANN, BOB):
        quotas = hooks.ToolQuotas()
        assert quotas.take([quota], claims, "a") is None
        assert (quotas.take([quota], claims, "a") is not None) == (claims in counted)


def test_a_clients_users_share_its_quota(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(kind="client", subject="app", per_minute=1)]
    assert quotas.take(q, ANN, "a") is None and quotas.take(q, BOB, "a") is not None


def test_a_limit_is_over_its_tools_together(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(tools=["a", "b"], per_day=2)]
    assert quotas.take(q, ANN, "a") is None and quotas.take(q, ANN, "b") is None
    assert quotas.take(q, ANN, "a") is not None and quotas.take(q, ANN, "c") is None


def test_a_refused_call_uses_no_other_quota(hooks, clock):
    quotas = hooks.ToolQuotas()
    wide, narrow = _quota("wide", per_minute=3, per_day=3), _quota("narrow", tools=["a"], per_minute=1)
    assert quotas.take([wide, narrow], ANN, "a") is None
    for _ in range(5):
        assert quotas.take([wide, narrow], ANN, "a") is not None
    assert [quotas.take([wide, narrow], ANN, "b") is None for _ in range(3)] == [True, True, False]


# ---- MCP Gate's count and this process's own --------------------------------------------------------------------

def _counted(hooks, quotas, q, claims=ANN):
    """One call let through under MCPGateToolAudit."""
    call = hooks._CountedCall()
    token = hooks._current_call.set(call)
    try:
        assert quotas.take(q, claims, "a") is None
    finally:
        hooks._current_call.reset(token)
    return call


def _left(quotas, q, limit):
    """How many more calls fit (and use them)."""
    return next(n for n in range(limit + 1) if quotas.take(q, ANN, "a") is not None)


def test_a_reported_call_moves_to_mcp_gates_count(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_day=10)]
    quotas.sync(_usage(clock), [])
    calls = [_counted(hooks, quotas, q) for _ in range(4)]
    for call in calls[:3]:
        call.state = "reported"
    before = quotas.reported()
    calls[3].state = "reported"  # its report arrived while MCP Gate was being asked: it may be missing from the answer
    quotas.sync(_usage(clock, {"q": {"ann": 3}}), before)
    assert _left(quotas, q, 10) == 6


def test_a_lost_report_still_counts_here(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_day=10)]
    quotas.sync(_usage(clock), [])
    for _ in range(4):
        _counted(hooks, quotas, q).state = "lost"
    for _ in range(2):
        quotas.sync(_usage(clock), quotas.reported())
    assert quotas._open == []  # nothing kept for calls that will never be reported
    assert _left(quotas, q, 10) == 6


def test_a_new_day_from_mcp_gate_clears_the_own_count(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_day=2)]
    quotas.sync(_usage(clock), [])
    assert _left(quotas, q, 2) == 2
    clock.now += DAY - 3600 - 5  # just before midnight here, just after it at MCP Gate
    start = clock.now - 1
    quotas.sync({"day_start": start, "day_end": start + DAY, "used": {}}, [])
    assert _left(quotas, q, 2) == 2


def test_yesterdays_usage_is_not_taken_over(hooks, clock):
    quotas, q = hooks.ToolQuotas(), [_quota(per_day=2)]
    usage = _usage(clock, {"q": {"ann": 2}})
    quotas.sync(usage, [])
    clock.now += DAY - 3600 + 1  # midnight has passed here; MCP Gate's clock is a little behind
    assert quotas.take(q, ANN, "a") is None
    quotas.sync(usage, [])
    assert quotas.take(q, ANN, "a") is None
    assert quotas.take(q, ANN, "a") is not None  # today's first call was not forgotten


# ---- in the middleware ------------------------------------------------------------------------------------------

class FakeGate:
    """The policy feed and the call reports of MCP Gate, counting like the real one."""

    def __init__(self, quotas):
        self.quotas, self.calls, self.down, self.features = quotas, {}, False, set()
        self.refuse_reports = self.unknown_tokens = False
        self.day_start = int(time.time()) - 3600  # fixed, as midnight is: another start means a new day

    def verifier(self, hooks):
        return hooks.MCPGateVerifier(
            jwks_uri="http://gate/jwks", issuer="http://gate", audience=AUDIENCE, client_id="c", client_secret="s",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self._handle)))

    async def _handle(self, request):
        if self.down:
            raise httpx.ConnectError("down", request=request)
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if request.url.path == "/oauth/calls":
            if self.refuse_reports:
                return httpx.Response(400, json={"error": "invalid_request"})
            if self.unknown_tokens:
                return httpx.Response(200, json={"unknown": [c["call_id"] for c in json.loads(form["calls"])]})
            self.calls.update({c["call_id"]: c for c in json.loads(form["calls"])})
            return httpx.Response(200, json={"accepted": 0, "duplicates": 0, "unknown": []})
        self.features.add(form["features"])
        used = {}
        for call in self.calls.values():
            if call["outcome"] != "denied":
                used["ann"] = used.get("ann", 0) + 1
        body = {"format": 1, "hash_version": 1, "audience": AUDIENCE, "tools": {}, "etag": "e"}
        if self.quotas is not None:
            body.update(quotas_version=1, quotas=self.quotas)
        return httpx.Response(200, json={**body, "quota_usage": {
            "day_start": self.day_start, "day_end": self.day_start + DAY, "used": {"q": used}}})


@pytest.fixture
def server(hooks, monkeypatch):
    """Build one process of a server: its MCP client, pinning and audit."""
    from fastmcp import FastMCP

    monkeypatch.setattr(hooks.MCPGateToolPinning, "_token_claims", staticmethod(lambda: dict(ANN)))
    monkeypatch.setattr(hooks.MCPGateToolPinning, "is_allowed", lambda self, digest: True)

    def build(gate, **pinning):
        verifier = gate.verifier(hooks)
        audit = hooks.MCPGateToolAudit(verifier, flush_interval=1000)
        pin = hooks.MCPGateToolPinning(verifier, **{"cache_file": None, "poll_interval": 1000, "report": False,
                                                    **pinning})
        mcp = FastMCP("s", middleware=[audit, pin])

        @mcp.tool
        async def work(fail: bool = False) -> str:
            await asyncio.sleep(0)
            if fail:
                raise ValueError("no")
            return "done"
        return mcp, pin, audit
    return build


async def _run(mcp, n=1, **arguments):
    """The outcomes of n calls made at the same time."""
    from fastmcp import Client

    async with Client(mcp) as client:
        results = await asyncio.gather(*(client.call_tool("work", arguments, raise_on_error=False) for _ in range(n)))
    return ["quota" if r.is_error and "Quota reached" in r.content[0].text else "error" if r.is_error else "ok"
            for r in results]


async def test_calls_arriving_together_do_not_pass_the_limit_together(server):
    gate = FakeGate([_quota(per_day=3)])
    mcp, _, audit = server(gate)
    assert sorted(await _run(mcp, 10)) == ["ok"] * 3 + ["quota"] * 7
    await audit.flush()
    refused = [c for c in gate.calls.values() if c["outcome"] == "denied"]
    assert len(refused) == 7 and {c["reason"] for c in refused} == {"quota_exceeded"}
    assert gate.features == {"rules1 quotas1"}


async def test_a_call_that_failed_counts(server):
    mcp, _, _ = server(FakeGate([_quota(per_day=2)]))
    assert await _run(mcp, 2, fail=True) == ["error", "error"] and await _run(mcp) == ["quota"]


async def test_two_processes_share_a_day_through_mcp_gate(server):
    gate = FakeGate([_quota(per_day=5)])
    (one, pin1, audit1), (two, pin2, audit2) = server(gate), server(gate)
    assert await _run(one, 3) == ["ok"] * 3 and await _run(two) == ["ok"]
    for audit in (audit1, audit2):
        await audit.flush()
    for pin in (pin1, pin2, pin1):  # polling again changes nothing
        await pin.poll_policy()
    assert await _run(two, 1) == ["ok"]
    assert await _run(two, 1) == ["quota"]


@pytest.mark.parametrize("why", ["refuse_reports", "unknown_tokens", "queue full"])
async def test_calls_mcp_gate_never_gets_still_count(server, why):
    gate = FakeGate([_quota(per_day=3)])
    mcp, pin, audit = server(gate)
    if why == "queue full":
        audit.queue_size = 0
    else:
        setattr(gate, why, True)
    assert await _run(mcp, 2) == ["ok"] * 2
    await audit.flush()
    await pin.poll_policy()
    assert pin.quotas._open == [] and audit._counted == {}  # nothing is kept waiting for a report that will not come
    assert sorted(await _run(mcp, 2)) == ["ok", "quota"]


async def test_limits_hold_while_mcp_gate_is_away_and_after_a_restart(server, tmp_path):
    gate, cache = FakeGate([_quota(per_day=2)]), str(tmp_path / "policy.json")
    mcp, _, _ = server(gate, cache_file=cache)
    assert await _run(mcp) == ["ok"]
    gate.down = True
    assert await _run(mcp) == ["ok"] and await _run(mcp) == ["quota"]
    again, pin, _ = server(gate, cache_file=cache)
    assert sorted(await _run(again, 3)) == ["ok", "ok", "quota"]  # the count starts at zero, the limit is known
    assert pin.state == "cache"


async def test_an_older_mcp_gate_sends_no_quotas(server):
    mcp, pin, _ = server(FakeGate(None))
    assert await _run(mcp, 5) == ["ok"] * 5 and pin.state == "feed"


@pytest.mark.parametrize("change", [
    {"quotas_version": 2}, {"quotas": None}, {"quotas": [{}]}, {"quotas": [_quota()]},
    {"quotas": [_quota(per_day=0)]}, {"quotas": [_quota(per_day=True)]}, {"quotas": [_quota(kind="robot", per_day=1)]},
    {"quotas": [_quota(kind="user", per_day=1)]},
])
async def test_quotas_it_cannot_apply_exactly_are_refused_and_the_last_ones_kept(hooks, server, change):
    gate = FakeGate([_quota(per_day=1)])
    mcp, pin, _ = server(gate)
    assert await _run(mcp) == ["ok"]
    parse = pin._parse
    pin._parse = lambda data, origin: parse({**data, **change}, origin=origin)
    with pytest.raises(hooks.PolicyUnavailable):
        await pin.poll_policy()
    assert await _run(mcp) == ["quota"]
