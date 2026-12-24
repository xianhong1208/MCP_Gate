"""Alert channels (#45): where alerts are sent, what a message says, and what happens when a channel fails."""

import base64
import hashlib
import hmac
import json
import logging
import socket
import threading
import time
import uuid
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from db.models import Alert, AlertChannel, AlertDelivery, AuditLog, Service, local_now
from src.alerts import deliver as sender
from src.alerts import messages
from src.alerts.deliver import deliver
from src.alerts.evaluate import evaluate
from src.alerts.rules import RULES
from src.logging.logger import intercept_stdlib_logging
from src.scheduler.cleanup_scheduler import CleanupScheduler

pytestmark = pytest.mark.usefixtures("owner_client")

SECRET_PART = "tok-S3CR3T-abcd"
CHAT_URL = f"https://chat.example.com/hooks/{SECRET_PART}"


class Net:
    """Stands in for the network: what was sent, and what the next answers are."""

    def __init__(self):
        self.requests, self.answers, self.default = [], [], 204

    def __call__(self, request):
        self.requests.append(request)
        answer = self.answers.pop(0) if self.answers else self.default
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer)

    @property
    def bodies(self):
        return [json.loads(r.content) for r in self.requests]


@pytest.fixture
def net(monkeypatch):
    net = Net()
    monkeypatch.setattr(sender, "_client", lambda: httpx.Client(transport=httpx.MockTransport(net)))
    monkeypatch.setattr(sender, "_resolve_validated_ips", lambda host: ["203.0.113.7"])
    return net


@pytest.fixture
def log():
    """Everything MCP Gate logs with its own set-up at the most detailed level (httpx logs each URL at INFO)."""
    from loguru import logger
    root = logging.getLogger()
    before = root.handlers, root.level
    intercept_stdlib_logging("DEBUG")
    lines = []
    sink = logger.add(lines.append, level="TRACE")
    yield lines
    logger.remove(sink)
    root.handlers = before[0]
    root.setLevel(before[1])


def _add(client, type="webhook", url=CHAT_URL, name="ops", status=201, **fields):
    r = client.post("/api/alerts/channels", json={"name": name, "type": type, "url": url, **fields})
    assert r.status_code == status, r.text
    return r.json()


def _channels(client):
    return client.get("/api/alerts/channels").json()["channels"]


def _health(db, status):
    db.query(Service).update({"health_status": status})
    db.commit()


def _alert(db, rule="server_offline", now=None, **details):
    """Open an alert the way a round does, so its deliveries are queued."""
    from src.adapters import AlertAdapter
    now = now or local_now()
    opened, _ = AlertAdapter.apply(db, rule, {uuid.uuid4().hex: details or {"server": "files"}}, now=now,
                                   close_before=now - timedelta(days=9))
    return opened[0]


def _waiting(db):
    db.expire_all()
    return db.query(AlertDelivery).count()


# ---- the API ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("type", ["discord", "slack", "teams", "webhook"])
def test_a_channel_url_is_stored_encrypted_and_never_shown(owner_client, db_session, type):
    created = _add(owner_client, type)
    assert created["url"] == "chat.example.com …abcd"
    assert ("secret" in created) == (type == "webhook")
    owner_client.put(f"/api/alerts/channels/{created['id']}", json={"name": "new", "enabled": False})
    owner_client.put(f"/api/alerts/channels/{created['id']}", json={"name": "new", "enabled": True, "url": CHAT_URL})
    listed = owner_client.get("/api/alerts/channels").text
    owner_client.delete(f"/api/alerts/channels/{created['id']}")
    assert _channels(owner_client) == []
    audit = db_session.query(AuditLog).filter(AuditLog.action.like("alert_channel_%")).order_by(AuditLog.created_at).all()
    assert [a.action for a in audit] == ["alert_channel_create", "alert_channel_update", "alert_channel_update",
                                         "alert_channel_delete"]
    for text in (json.dumps({k: v for k, v in created.items() if k != "secret"}), listed, *(str(a.details) for a in audit)):
        assert SECRET_PART not in text and "whsec_" not in text


def test_the_url_and_secret_are_not_readable_in_the_database(owner_client, db_session):
    secret = _add(owner_client)["secret"]
    row = db_session.query(AlertChannel).one()
    assert SECRET_PART not in row.url_encrypted and secret not in row.secret_encrypted


@pytest.mark.parametrize("type, url", [
    ("discord", "http://chat.example.com/x"), ("slack", "http://chat.example.com/x"), ("teams", "http://a.example/x"),
    ("webhook", "ftp://a.example/x"), ("webhook", "a.example/x"), ("webhook", ""), ("webhook", "https://"),
    ("webhook", "https://user:pw@a.example/x"), ("webhook", "https://@a.example/x"), ("webhook", "https://a.example/x#y"),
    ("webhook", "https://a.example:99999/x"), ("webhook", "https://a.example:0/x"), ("webhook", "https://a b.example/x"),
    ("webhook", "https://a.example/x y"), ("webhook", "https://a.example/\r\nx"), ("webhook", "https://a.example/\tx"), ("webhook", "https://[::1/x"),
    ("webhook", "https://a.example/" + "x" * 2048),
])
def test_a_bad_url_is_refused(owner_client, type, url):
    assert _add(owner_client, type, url, status=400)["detail"]["error"] == "alerts.invalid_url"
    channel = _add(owner_client, type)
    r = owner_client.put(f"/api/alerts/channels/{channel['id']}", json={"name": "x", "enabled": True, "url": url})
    assert r.status_code == 400 and _channels(owner_client)[0]["name"] == "ops"


@pytest.mark.parametrize("url, shown", [("http://10.0.0.5:8080/hook", "10.0.0.5:8080 …hook"),
                                        ("https://alerts.lan/abcdef", "alerts.lan …cdef")])
def test_a_webhook_may_be_on_the_local_network(owner_client, url, shown):
    assert _add(owner_client, "webhook", url)["url"] == shown


def test_bad_requests(owner_client, client):
    for body in ({"name": " ", "type": "slack", "url": CHAT_URL}, {"name": "x", "type": "mail", "url": CHAT_URL},
                 {"name": "x" * 65, "type": "slack", "url": CHAT_URL}):
        assert owner_client.post("/api/alerts/channels", json=body).status_code == 422
    missing = f"/api/alerts/channels/{uuid.uuid4()}"
    assert owner_client.put(missing, json={"name": "x", "enabled": True}).status_code == 404
    assert owner_client.delete(missing).status_code == 404
    assert owner_client.post(missing + "/test").status_code == 404


def test_there_is_a_limit_on_channels(owner_client):
    for i in range(20):
        _add(owner_client, name=str(i))
    assert _add(owner_client, status=409)["detail"]["error"] == "alerts.too_many_channels"


def test_channels_need_a_console_session(app, owner_client):
    from fastapi.testclient import TestClient
    channel = _add(owner_client)
    anonymous = TestClient(app)
    path = f"/api/alerts/channels/{channel['id']}"
    for method, url in (("GET", "/api/alerts/channels"), ("POST", "/api/alerts/channels"), ("PUT", path),
                        ("DELETE", path), ("POST", path + "/test")):
        assert anonymous.request(method, url, json={}).status_code in (401, 403), (method, url)
    assert len(_channels(owner_client)) == 1


# ---- when a message is sent -------------------------------------------------------------------------------------

def test_one_message_when_an_alert_opens_and_one_when_it_closes(owner_client, service, db_session, net):
    _add(owner_client)
    _health(db_session, "offline")
    start = local_now()
    for minutes in range(3):
        evaluate(db_session, start + timedelta(minutes=minutes))
        deliver(db_session)
    assert [b["type"] for b in net.bodies] == ["alert.opened"]
    _health(db_session, "online")
    for minutes in (5, 8, 9):
        evaluate(db_session, start + timedelta(minutes=minutes))
        deliver(db_session)
    assert [b["type"] for b in net.bodies] == ["alert.opened", "alert.closed"]
    assert net.bodies[0]["alert"]["id"] == net.bodies[1]["alert"]["id"]


def test_every_channel_that_is_on_gets_the_message(owner_client, db_session, net):
    _add(owner_client, "slack", "https://a.example.com/1")
    _add(owner_client, "discord", "https://b.example.com/2")
    _add(owner_client, "teams", "https://c.example.com/3", enabled=False)
    _alert(db_session)
    deliver(db_session)
    assert sorted(r.headers["host"] for r in net.requests) == ["a.example.com", "b.example.com"]
    assert _waiting(db_session) == 0


def test_a_new_channel_does_not_get_what_happened_before(owner_client, db_session, net):
    _alert(db_session)
    _add(owner_client)
    deliver(db_session)
    assert net.requests == []


def test_switching_a_rule_off_sends_nothing(owner_client, service, db_session, net):
    _add(owner_client)
    _health(db_session, "offline")
    evaluate(db_session)
    deliver(db_session)
    owner_client.put("/api/alerts/rules/server_offline", json={"enabled": False, "settings": {}})
    assert len(evaluate(db_session)[1]) == 1
    deliver(db_session)
    assert len(net.requests) == 1


def test_something_that_only_happened_is_not_resolved_later(owner_client, db_session, net):
    _add(owner_client)
    db_session.add(AuditLog(action="oauth_code_replay", resource_type="token", actor_type="api", status="failure",
                            resource_id="c1", actor_name="ci"))
    db_session.commit()
    evaluate(db_session)
    later = local_now() + timedelta(hours=2)
    assert len(evaluate(db_session, later)[1]) == 1
    deliver(db_session, later)
    assert [b["type"] for b in net.bodies] == ["alert.opened"]


def test_the_scheduler_job_evaluates_and_sends(owner_client, service, db_session, net):
    _add(owner_client)
    _health(db_session, "offline")
    CleanupScheduler.evaluate_alerts()
    assert len(net.requests) == 1


def test_messages_are_sent_even_when_the_evaluation_fails(owner_client, db_session, net, monkeypatch):
    from src.scheduler import cleanup_scheduler
    _add(owner_client)
    _alert(db_session)

    def evaluate(db):
        raise RuntimeError("broken")
    monkeypatch.setattr(cleanup_scheduler, "evaluate", evaluate)
    CleanupScheduler.evaluate_alerts()
    assert len(net.requests) == 1


# ---- a channel that fails ---------------------------------------------------------------------------------------

def test_a_failed_message_waits_longer_each_time_and_is_sent_once(owner_client, db_session, net):
    _add(owner_client)
    start = local_now()
    _alert(db_session, now=start)
    net.default = 500
    tries = []
    for minute in range(0, 260):
        before = len(net.requests)
        deliver(db_session, start + timedelta(minutes=minute))
        if len(net.requests) > before:
            tries.append(minute)
    assert tries == [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]
    failing = _channels(owner_client)[0]
    assert failing["last_error"] == "http_500" and failing["last_error_at"] and failing["last_sent_at"] is None
    net.default = 200
    for minute in (303, 304, 305):
        deliver(db_session, start + timedelta(minutes=minute))
    assert len(net.requests) == 11 and _waiting(db_session) == 0
    assert len({r.headers["webhook-id"] for r in net.requests}) == 1
    working = _channels(owner_client)[0]
    assert working["last_error"] is None and working["last_error_at"] is None and working["last_sent_at"]
    net.default = 500
    _alert(db_session)
    deliver(db_session)
    db_session.expire_all()
    assert db_session.query(AlertChannel).one().failures == 1  # counted from zero again


def test_a_round_that_comes_a_moment_early_still_tries_again(owner_client, db_session, net):
    _add(owner_client)
    start = local_now()
    _alert(db_session, now=start)
    net.default = 500
    deliver(db_session, start)
    deliver(db_session, start + timedelta(seconds=30))
    assert len(net.requests) == 1
    deliver(db_session, start + timedelta(seconds=59))
    assert len(net.requests) == 2


def test_one_failing_channel_does_not_hold_up_another(owner_client, db_session, net, monkeypatch):
    _add(owner_client, "slack", "https://bad.example.com/1", name="bad")
    _add(owner_client, "slack", "https://good.example.com/2", name="good")
    real = sender.post
    monkeypatch.setattr(sender, "post", lambda url, r: 1 / 0 if "bad" in url else real(url, r))
    _alert(db_session)
    deliver(db_session)
    assert {c["name"]: c["last_error"] for c in _channels(owner_client)} == {"bad": "internal", "good": None}
    assert _waiting(db_session) == 1


def test_a_webhook_continues_after_the_last_event_it_took(owner_client, db_session, net):
    _add(owner_client)
    now = local_now()
    for i in range(3):
        _alert(db_session, now=now + timedelta(seconds=i), server=f"s{i}")
    net.answers = [200, 503]
    deliver(db_session, now)
    assert _waiting(db_session) == 2
    deliver(db_session, now + timedelta(minutes=2))
    assert [b["alert"]["details"]["server"] for b in net.bodies] == ["s0", "s1", "s1", "s2"]


def test_a_slow_webhook_gets_the_rest_in_the_next_round(owner_client, db_session, net, monkeypatch):
    _add(owner_client)
    for _ in range(3):
        _alert(db_session)
    monkeypatch.setattr(sender, "CHANNEL_SECONDS", -1)
    deliver(db_session)
    assert len(net.requests) == 1 and _waiting(db_session) == 2
    assert _channels(owner_client)[0]["last_error"] is None


def test_what_cannot_be_delivered_within_a_day_is_dropped(owner_client, db_session, net):
    _add(owner_client)
    now = local_now()
    _alert(db_session, now=now - timedelta(hours=25), server="old")
    _alert(db_session, now=now - timedelta(hours=23), server="recent")
    deliver(db_session, now)
    assert [b["alert"]["details"]["server"] for b in net.bodies] == ["recent"] and _waiting(db_session) == 0


@pytest.mark.parametrize("change, left", [({"enabled": False}, 0), ({"enabled": True}, 1)])
def test_switching_a_channel_off_drops_what_waits(owner_client, db_session, net, change, left):
    channel = _add(owner_client)
    _alert(db_session)
    owner_client.put(f"/api/alerts/channels/{channel['id']}", json={"name": "ops", **change})
    assert _waiting(db_session) == left


def test_a_new_url_is_tried_at_once(owner_client, db_session, net):
    channel = _add(owner_client)
    _alert(db_session)
    net.answers = [404]
    deliver(db_session)
    path = f"/api/alerts/channels/{channel['id']}"
    owner_client.put(path, json={"name": "renamed", "enabled": True})
    deliver(db_session)
    assert len(net.requests) == 1
    changed = owner_client.put(path, json={"name": "ops", "enabled": True, "url": "https://new.example.com/x"}).json()
    assert changed["last_error"] is None
    deliver(db_session)
    assert net.requests[-1].headers["host"] == "new.example.com" and _waiting(db_session) == 0


@pytest.mark.parametrize("meanwhile", ["deleted", "new url"])
def test_a_channel_changed_while_it_is_being_sent_to(owner_client, db_session, net, monkeypatch, meanwhile):
    channel = _add(owner_client)
    _alert(db_session)
    path = f"/api/alerts/channels/{channel['id']}"

    def post(url, request):
        if meanwhile == "deleted":
            assert owner_client.delete(path).status_code == 200
        else:
            assert owner_client.put(path, json={"name": "ops", "enabled": True, "url": "https://n.example/x"}).status_code == 200
        return "timeout"
    monkeypatch.setattr(sender, "post", post)
    deliver(db_session)
    channels = _channels(owner_client)
    assert channels == [] if meanwhile == "deleted" else channels[0]["last_error"] is None
    assert _waiting(db_session) == (0 if meanwhile == "deleted" else 1)


def test_deleting_an_old_alert_deletes_its_messages(owner_client, db_session):
    _add(owner_client)
    alert = _alert(db_session)
    db_session.query(Alert).filter(Alert.id == alert.id).delete()
    db_session.commit()
    assert _waiting(db_session) == 0


# ---- the test button --------------------------------------------------------------------------------------------

def test_a_test_message(owner_client, db_session, net):
    channel = _add(owner_client, enabled=False)
    path = f"/api/alerts/channels/{channel['id']}/test"
    net.answers = [403, 200]
    assert owner_client.post(path).json() == {"error": "http_403"}
    assert _channels(owner_client)[0]["last_error"] == "http_403"
    assert owner_client.post(path).json() == {"error": None}
    assert _channels(owner_client)[0]["last_error"] is None
    assert net.bodies[1]["type"] == "test" and "alert" not in net.bodies[1]
    _verify(net.requests[1], channel["secret"])


def test_a_test_that_works_ends_the_wait(owner_client, db_session, net):
    channel = _add(owner_client)
    _alert(db_session)
    net.answers = [500]
    deliver(db_session)
    owner_client.post(f"/api/alerts/channels/{channel['id']}/test")
    deliver(db_session)
    assert _waiting(db_session) == 0


# ---- the connection ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raised, code", [
    (httpx.ConnectTimeout(CHAT_URL), "timeout"), (httpx.ReadTimeout(CHAT_URL), "timeout"),
    (httpx.ConnectError(CHAT_URL), "connection_failed"), (httpx.RemoteProtocolError(CHAT_URL), "connection_failed"),
    (RuntimeError(CHAT_URL), "internal"), (301, "http_301"), (404, "http_404"), (429, "http_429")])
def test_errors_are_codes_and_never_contain_the_url(owner_client, db_session, net, log, raised, code):
    channel = _add(owner_client)
    _alert(db_session)
    net.answers = [raised, raised]
    deliver(db_session)
    result = owner_client.post(f"/api/alerts/channels/{channel['id']}/test")
    assert result.json() == {"error": code} and _channels(owner_client)[0]["last_error"] == code
    assert code in "".join(log)
    assert SECRET_PART not in "".join(log)


@pytest.mark.parametrize("host, code", [("169.254.169.254", "address_refused"), ("0.0.0.0", "address_refused"),
                                        ("no-such-host.invalid", "host_not_found")])
def test_addresses_that_are_not_connected_to(owner_client, monkeypatch, host, code):
    def client():
        raise AssertionError("connected")
    monkeypatch.setattr(sender, "_client", client)
    channel = _add(owner_client, "webhook", f"http://{host}/latest")
    assert owner_client.post(f"/api/alerts/channels/{channel['id']}/test").json() == {"error": code}


def test_the_connection_goes_to_the_checked_address(owner_client, net):
    channel = _add(owner_client, "slack", "https://chat.example.com:8443/hook?x=1")
    owner_client.post(f"/api/alerts/channels/{channel['id']}/test")
    request = net.requests[0]
    assert str(request.url) == "https://203.0.113.7:8443/hook?x=1"
    assert request.headers["host"] == "chat.example.com:8443"
    assert request.extensions["sni_hostname"] == "chat.example.com"


def _resolve_to(monkeypatch, name, *addresses):
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: (
        [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in addresses]
        if host == name else real(host, *a, **k)))


@pytest.mark.parametrize("failure, tried, code", [
    (httpx.ConnectError(CHAT_URL), ["2001:db8::7", "203.0.113.7"], None),
    (httpx.ConnectTimeout(CHAT_URL), ["2001:db8::7", "203.0.113.7"], None),
    (httpx.ReadTimeout(CHAT_URL), ["2001:db8::7"], "timeout"),  # it may have the message: no second copy
    (httpx.RemoteProtocolError(CHAT_URL), ["2001:db8::7"], "connection_failed")])
def test_the_next_address_is_tried_only_when_no_connection_was_made(owner_client, monkeypatch, failure, tried, code):
    hosts = []

    def answer(request):
        hosts.append(request.url.host)
        if len(hosts) == 1:
            raise failure
        return httpx.Response(200)
    monkeypatch.setattr(sender, "_client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    _resolve_to(monkeypatch, "chat.example.com", "2001:db8::7", "2001:db8::7", "203.0.113.7")
    channel = _add(owner_client, "slack", "https://chat.example.com/hook")
    assert owner_client.post(f"/api/alerts/channels/{channel['id']}/test").json() == {"error": code}
    assert hosts == tried


def test_one_forbidden_address_refuses_the_whole_name(owner_client, monkeypatch):
    monkeypatch.setattr(sender, "_client", lambda: pytest.fail("connected"))
    _resolve_to(monkeypatch, "chat.example.com", "203.0.113.7", "169.254.169.254")
    channel = _add(owner_client, "slack", "https://chat.example.com/hook")
    assert owner_client.post(f"/api/alerts/channels/{channel['id']}/test").json() == {"error": "address_refused"}


def test_addresses_that_do_not_answer_cannot_hold_a_channel_for_long(owner_client, monkeypatch):
    clock, hosts = [0.0], []

    def silent(request):
        hosts.append(request.url.host)
        clock[0] += sender.TIMEOUT
        raise httpx.ConnectTimeout(CHAT_URL)
    monkeypatch.setattr(sender.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sender, "_client", lambda: httpx.Client(transport=httpx.MockTransport(silent)))
    monkeypatch.setattr(sender, "_resolve_validated_ips", lambda host: [f"203.0.113.{n}" for n in range(1, 21)])
    assert sender.post("https://chat.example.com/hook", messages.Request([], b"{}", {})) == "timeout"
    assert len(hosts) == sender.CHANNEL_SECONDS / sender.TIMEOUT


def test_a_real_receiver_and_no_redirect(owner_client, monkeypatch):
    """Over a real connection, with a proxy in the environment that must not be used."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    _resolve_to(monkeypatch, "localhost", "::1", "127.0.0.1")  # the receiver listens on IPv4 only
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path, self.headers, self.rfile.read(int(self.headers["content-length"]))))
            self.send_response(307 if self.path == "/moved" else 200)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://localhost:{server.server_port}"
        ok, moved = _add(owner_client, "webhook", base + "/hook"), _add(owner_client, "webhook", base + "/moved")
        assert owner_client.post(f"/api/alerts/channels/{ok['id']}/test").json() == {"error": None}
        assert owner_client.post(f"/api/alerts/channels/{moved['id']}/test").json() == {"error": "http_307"}
    finally:
        server.shutdown()
        server.server_close()
    assert [path for path, _, _ in seen] == ["/hook", "/moved"]
    _, headers, body = seen[0]
    assert headers["host"] == f"localhost:{server.server_port}" and headers["user-agent"].startswith("MCP-Gate/")
    _verify(httpx.Request("POST", base, headers=dict(headers), content=body), ok["secret"])


# ---- what a message says ----------------------------------------------------------------------------------------

def _verify(request, secret):
    """As the Standard Webhooks specification describes it, written without MCP Gate's own function."""
    signed = f"{request.headers['webhook-id']}.{request.headers['webhook-timestamp']}.".encode() + request.content
    expected = hmac.new(base64.b64decode(secret[len("whsec_"):]), signed, hashlib.sha256).digest()
    assert request.headers["webhook-signature"] == "v1," + base64.b64encode(expected).decode()
    assert abs(time.time() - int(request.headers["webhook-timestamp"])) < 60  # timing: the receiver's tolerance is 300 s


def test_the_signature_matches_the_example_of_the_specification():
    assert messages.sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330,
                         b'{"test": 2432232314}') == "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="


def test_a_webhook_message(owner_client, db_session, net):
    secret = _add(owner_client)["secret"]
    alert = _alert(db_session, "tool_errors", server="files", tool="search", calls=40, errors=12)
    deliver(db_session)
    body, request = net.bodies[0], net.requests[0]
    assert body["type"] == "alert.opened" and body["issuer"] == "http://testserver"
    assert body["message"] == "search on files fails: 12 of 40 calls"
    assert body["alert"]["id"] == str(alert.id) and body["alert"]["rule"] == "tool_errors"
    assert body["alert"]["details"] == {"server": "files", "tool": "search", "calls": 40, "errors": 12}
    _verify(request, secret)


def _text(type, body):
    if type == "discord":
        return body["content"]
    if type == "slack":
        return body["blocks"][0]["text"]["text"]
    return "\n".join(b["inlines"][0]["text"] for b in body["attachments"][0]["content"]["body"])


@pytest.mark.parametrize("type", ["discord", "slack", "teams"])
def test_a_chat_gets_one_message_for_everything_that_waits(owner_client, db_session, net, type):
    _add(owner_client, type)
    now = local_now()
    for i in range(15):
        _alert(db_session, now=now + timedelta(seconds=i), server=f"server{i:02d}")
    deliver(db_session, now)
    text = _text(type, net.bodies[0])
    assert len(net.requests) == 1 and _waiting(db_session) == 0
    assert "MCP Gate (testserver)" in text and "Alert: server00 is offline" in text
    assert "server11" in text and "server12" not in text and "and 3 more" in text


EVIL = ["@everyone <!channel> & <b>", "[x](https://evil.example) **b**", "``` out of the block", "a\nfake line", "b\u202ec"]


def test_names_cannot_mention_format_or_add_lines(owner_client, db_session, net):
    for type in ("discord", "slack", "teams"):
        _add(owner_client, type, f"https://{type}.example.com/x")
    for name in EVIL:
        _alert(db_session, server=name)
    deliver(db_session)
    sent = {r.headers["host"].split(".")[0]: json.loads(r.content) for r in net.requests}
    discord = sent["discord"]
    assert discord["allowed_mentions"] == {"parse": []}
    assert discord["content"].count("```") == 2 and discord["content"].endswith("\n```")
    assert sent["slack"]["blocks"][0]["text"]["type"] == "plain_text" and "<" not in sent["slack"]["text"]
    assert "&lt;!channel&gt;" in sent["slack"]["text"]
    for block in sent["teams"]["attachments"][0]["content"]["body"]:
        assert block["type"] == "RichTextBlock" and block["inlines"][0]["type"] == "TextRun"
    for type, body in sent.items():
        assert len(_text(type, body).splitlines()) == 1 + len(EVIL) + (2 if type == "discord" else 0)
        assert not any(line.startswith("fake") for line in _text(type, body).splitlines())
        assert "\u202e" not in _text(type, body)


BIG = {"server": "s" * 300, "tool": "t" * 300, "caller": "c" * 300, "calls": 10**9, "errors": 10**9, "limit": 10**9,
       "count": 10**9}


@pytest.mark.parametrize("rule", RULES)
def test_every_rule_has_a_text_that_fits_the_smallest_limit(rule):
    """Discord: 2,000 characters; a Slack section: 3,000."""
    events = [messages.Event("1", "closed", {"rule": rule, "details": BIG})] * 100
    for type, limit in (("discord", 2000), ("slack", 3000)):
        request, = messages.requests_for(type, events, issuer="https://" + "g" * 300)
        assert len(_text(type, json.loads(request.body))) <= limit


def test_a_long_name_is_cut():
    assert messages.describe("server_offline", {"server": "s" * 51}) == "s" * 49 + "… is offline"
    assert messages.describe("server_offline", {"server": "s" * 50}) == "s" * 50 + " is offline"
