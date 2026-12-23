"""MCPGateToolAudit in examples/mcp_gate_hooks.py (#41): what it reports for each way a call can end, and that no
call is lost, sent for ever or allowed to fail because MCP Gate is away."""

import asyncio
import json
import os
import stat

import httpx
import pytest

from tests.test_offline_hooks import _load_hooks_module

AUDIENCE = "http://127.0.0.1:8123/mcp"
CLAIMS = {"jti": "token-1"}


@pytest.fixture(scope="module")
def hooks():
    return _load_hooks_module()


class FakeGate:
    """MCP Gate's /oauth/calls: stores by call_id; ``status`` makes it fail, ``lose_answer`` after storing."""

    def __init__(self):
        self.calls, self.reports, self.dropped = {}, [], 0
        self.status, self.lose_answer, self.during = 200, False, None

    def verifier(self, hooks):
        return hooks.MCPGateVerifier(
            jwks_uri="http://gate/jwks", issuer="http://gate", audience=AUDIENCE, client_id="c", client_secret="s",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self._handle)))

    async def _handle(self, request):
        from urllib.parse import parse_qs

        assert request.url.path == "/oauth/calls"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        batch = json.loads(form["calls"])
        self.reports.append(batch)
        if self.during:
            await self.during()
        if self.status == 0:
            raise httpx.ConnectError("down", request=request)
        if self.status != 200:
            return httpx.Response(self.status, json={"error": "x"})
        new = [c for c in batch if c["call_id"] not in self.calls]
        self.calls.update({c["call_id"]: c for c in new})
        self.dropped += int(form["dropped"])
        if self.lose_answer:
            raise httpx.ReadTimeout("no answer", request=request)
        return httpx.Response(200, json={"accepted": len(new), "duplicates": len(batch) - len(new), "unknown": []})

    @property
    def tools(self):
        return [c["tool"] for c in self.calls.values()]


@pytest.fixture
def fake():
    return FakeGate()


def _audit(hooks, fake, **kw):
    return hooks.MCPGateToolAudit(fake.verifier(hooks), flush_interval=1000, **kw)


def _record(audit, *names):
    for name in names:
        audit.record(CLAIMS, name, "ok")


async def test_each_way_a_call_can_end(hooks, fake, monkeypatch):
    import pydantic
    from fastmcp import Client, FastMCP
    from fastmcp.exceptions import ToolError

    monkeypatch.setattr(hooks.MCPGateToolPinning, "_token_claims", staticmethod(lambda: dict(CLAIMS)))
    audit = _audit(hooks, fake)
    mcp = FastMCP("audited", middleware=[audit])

    @mcp.tool
    def fine(a: int = 0) -> int:
        return a

    @mcp.tool
    def broken():
        raise ValueError("private words")

    @mcp.tool
    def refuses():
        raise ToolError("private words")

    @mcp.tool
    def broken_model():
        pydantic.TypeAdapter(int).validate_python("private words")

    @mcp.tool
    async def slow():
        await asyncio.sleep(30)

    async with Client(mcp) as client:
        for name, arguments in (("fine", {"a": 1}), ("broken", {}), ("refuses", {}), ("broken_model", {}),
                                ("fine", {"a": "private words"}), ("no_such_tool", {})):
            try:
                await client.call_tool(name, arguments, raise_on_error=False)
            except Exception:
                pass
        with pytest.raises(Exception):
            await client.call_tool("slow", {}, timeout=0.3)
    await audit.flush()

    assert [(c["tool"], c["outcome"], c.get("reason")) for c in fake.calls.values()] == [
        ("fine", "ok", None), ("broken", "error", "ValueError"), ("refuses", "error", "ToolError"),
        ("broken_model", "error", "ValidationError"), ("fine", "invalid_arguments", None),
        ("no_such_tool", "not_found", None), ("slow", "cancelled", None)]
    assert list(fake.calls.values())[-1]["duration_ms"] >= 250
    assert "private words" not in json.dumps(fake.reports)
    await audit.close()


async def test_calls_without_a_caller_are_left_out(hooks, fake):
    audit = _audit(hooks, fake)
    audit.record(None, "a", "ok")
    audit.record({"sub": "x"}, "b", "ok")
    audit.record({"jti": "t", hooks.PROBE_CLAIM: True}, "c", "ok")
    await audit.flush()
    assert fake.reports == []


@pytest.mark.parametrize("status", [0, 500, 401, 429])
async def test_calls_wait_while_mcp_gate_is_away(hooks, fake, status):
    audit = _audit(hooks, fake)
    _record(audit, "a", "b")
    fake.status = status
    with pytest.raises(httpx.HTTPError):
        await audit.flush()
    _record(audit, "c")
    fake.status = 200
    await audit.flush()
    assert fake.tools == ["a", "b", "c"] and fake.dropped == 0


async def test_a_lost_answer_is_sent_again_with_the_same_ids(hooks, fake):
    audit = _audit(hooks, fake)
    _record(audit, "a")
    fake.lose_answer = True
    with pytest.raises(httpx.HTTPError):
        await audit.flush()
    fake.lose_answer = False
    await audit.flush()
    assert len(fake.reports) == 2 and fake.tools == ["a"]


async def test_the_oldest_calls_are_dropped_and_counted(hooks, fake):
    audit = _audit(hooks, fake, queue_size=3)
    _record(audit, *"abcde")
    await audit.flush()
    assert fake.tools == ["c", "d", "e"] and fake.dropped == 2
    _record(audit, "f")
    await audit.flush()
    assert fake.dropped == 2  # told once


async def test_calls_made_while_a_report_is_on_its_way_are_kept(hooks, fake):
    audit = _audit(hooks, fake, queue_size=2)
    _record(audit, "a", "b")
    fake.status = 500

    async def more():
        _record(audit, "c", "d")
    fake.during = more
    with pytest.raises(httpx.HTTPError):
        await audit.flush()
    fake.status, fake.during = 200, None
    await audit.flush()
    assert fake.tools == ["c", "d"] and fake.dropped == 2


async def test_a_long_queue_goes_out_in_reports_mcp_gate_accepts(hooks, fake):
    from src.oauth.tool_calls import MAX_REPORTED_CALLS

    audit = _audit(hooks, fake)
    _record(audit, *(f"t{i}" for i in range(1201)))
    await audit.flush()
    assert max(map(len, fake.reports)) <= MAX_REPORTED_CALLS and len(fake.calls) == 1201


async def test_a_refused_report_does_not_block_the_next(hooks, fake):
    audit = _audit(hooks, fake)
    _record(audit, "bad")
    fake.status = 400
    await asyncio.wait_for(audit.flush(), 5)  # and does not retry for ever
    fake.status = 200
    _record(audit, "good")
    await audit.flush()
    assert fake.tools == ["good"]


@pytest.mark.parametrize("status", [404, 405])  # MCP Gate 1.6 answers 405
async def test_an_older_mcp_gate_is_logged_once_and_tried_again(hooks, fake, caplog, status):
    audit = _audit(hooks, fake)
    fake.status = status
    for name in "ab":
        _record(audit, name)
        await audit.flush()
    assert len([r for r in caplog.records if "older than 1.7" in r.getMessage()]) == 1
    fake.status = 200  # upgraded while this server kept running
    await audit.flush()
    assert fake.tools == ["a", "b"]


async def test_the_background_task_sends_without_help_and_survives_failures(hooks, fake):
    audit = hooks.MCPGateToolAudit(fake.verifier(hooks), flush_interval=0.02)
    fake.status = 500
    _record(audit, "a")
    async with asyncio.timeout(10):
        while len(fake.reports) < 2:
            await asyncio.sleep(0.01)
        fake.status = 200
        while not fake.calls:
            await asyncio.sleep(0.01)
    await audit.close()
    assert fake.tools == ["a"]


async def test_close_sends_what_is_waiting(hooks, fake):
    audit = _audit(hooks, fake)
    _record(audit, "a")
    await audit.close()
    assert fake.tools == ["a"]


# ---- the spool file ---------------------------------------------------------------------------------------------

async def test_waiting_calls_survive_a_restart(hooks, fake, tmp_path):
    path = tmp_path / "calls.jsonl"
    first = _audit(hooks, fake, spool_file=str(path), queue_size=3)
    _record(first, "sent")
    await first.flush()
    fake.status = 0
    _record(first, *"abcd")
    with pytest.raises(httpx.HTTPError):
        await first.flush()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with open(path, "a") as f:
        f.write('{"call_id": "cut sho')  # the process died while writing

    fake.status = 200
    second = _audit(hooks, fake, spool_file=str(path), queue_size=3)  # the first one never closed: a crash
    await second.flush()
    assert fake.tools == ["sent", "b", "c", "d"] and fake.dropped == 1

    third = _audit(hooks, fake, spool_file=str(path))
    before = len(fake.reports)
    await third.flush()
    assert len(fake.reports) == before  # nothing is sent twice


async def test_a_crash_while_a_report_is_on_its_way_keeps_it(hooks, fake, tmp_path):
    path = tmp_path / "calls.jsonl"
    first = _audit(hooks, fake, spool_file=str(path), queue_size=2)
    _record(first, "a")
    crashed = []

    async def crash():
        first._rewrite_spool()  # as when the file is compacted at that moment
        crashed.append(path.read_text())
    fake.during = crash
    await first.flush()
    path.write_text(crashed[0])
    fake.during, fake.calls = None, {}
    await _audit(hooks, fake, spool_file=str(path)).flush()
    assert fake.tools == ["a"]


async def test_the_spool_does_not_grow_during_an_outage(hooks, fake, tmp_path):
    path = tmp_path / "calls.jsonl"
    audit = _audit(hooks, fake, spool_file=str(path), queue_size=10)
    _record(audit, *(f"t{i}" for i in range(5000)))
    assert len(path.read_text().splitlines()) < 1100
    await audit.flush()
    assert fake.tools == [f"t{i}" for i in range(4990, 5000)] and fake.dropped == 4990


async def test_an_unwritable_spool_does_not_stop_the_calls(hooks, fake, tmp_path, caplog):
    audit = _audit(hooks, fake, spool_file=str(tmp_path / "missing" / "calls.jsonl"))
    _record(audit, "a")
    await audit.flush()
    assert fake.tools == ["a"]
    assert any("in memory only" in r.getMessage() for r in caplog.records)
