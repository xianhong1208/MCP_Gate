"""What an alert says to a person, and how each kind of channel takes it (#45).

Server, tool and caller names are chosen by others (a tool's server, whoever registers a client), so they are cut to
one short line and sent as plain text: no mention, link or formatting in a name takes effect.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import NamedTuple, Optional

from src.version import __version__

DISCORD, SLACK, TEAMS, WEBHOOK = CHANNEL_TYPES = ("discord", "slack", "teams", "webhook")
MAX_NAME = 50
MAX_LINES = 12  # with the longest names just under 2,000 characters, the most Discord takes
MAX_TITLE = 60
SECRET_PREFIX = "whsec_"

# Something that happened, not a state: nothing gets "resolved" when its hour is over
EVENTS = {"calls_dropped", "token_replay"}


class Event(NamedTuple):
    id: str     # the same on every attempt, so a receiver can drop a repeat
    kind: str   # opened | closed
    alert: dict  # Alert.to_dict()


class Request(NamedTuple):
    event_ids: list
    body: bytes
    headers: dict


def _name(value) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value or "?")).split())
    return text if len(text) <= MAX_NAME else text[:MAX_NAME - 1] + "…"


def describe(rule: str, details: dict) -> str:
    d = details
    server, caller, tool = _name(d.get("server")), _name(d.get("caller")), _name(d.get("tool"))
    return {
        "server_offline": lambda: f"{server} is offline",
        "feed_stale": lambda: f"{server} no longer reads the policy feed",
        "calls_dropped": lambda: f"{server} lost some of its call reports",
        "tool_errors": lambda: f"{tool} on {server} fails: {d['errors']} of {d['calls']} calls",
        "quota_near": lambda: f"{caller} used {d['calls']} of {d['limit']} calls today on {server}",
        "quota_reached": lambda: f"{caller} used up the daily quota of {d['limit']} calls on {server}",
        "tool_pending": lambda: f"{server} has tools waiting for approval: {d['count']}",
        "token_replay": lambda: f"A code or refresh token of {caller} was used twice",
        "signin_failures": lambda: f"{d['count']} failed sign-ins to the console",
        "calls_refused": lambda: f"{caller} was refused {d['count']} times on {server}",
    }[rule]()


def _lines(events: list) -> list:
    lines = []
    for event in events[:MAX_LINES]:
        text = describe(event.alert["rule"], event.alert["details"])
        lines.append(("Resolved: " if event.kind == "closed" else "Alert: ") + text)
    if len(events) > MAX_LINES:
        lines.append(f"and {len(events) - MAX_LINES} more")
    return lines


def _discord(title: str, lines: list) -> dict:
    # a code block takes no formatting, mention or link; a backtick could end it
    text = "\n".join(lines).replace("`", "'")
    return {"content": f"**{title}**\n```\n{text}\n```", "allowed_mentions": {"parse": []}}


def _slack(title: str, lines: list) -> dict:
    text = "\n".join([title, *lines])
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": escaped, "blocks": [
        {"type": "section", "text": {"type": "plain_text", "text": text, "emoji": False}}]}


def _teams(title: str, lines: list) -> dict:
    def block(text, **style):  # a RichTextBlock shows its text as it is; a TextBlock would read Markdown
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": text, **style}]}
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.2", "body": [block(title, weight="Bolder"), *map(block, lines)]}}]}


CHATS = {DISCORD: _discord, SLACK: _slack, TEAMS: _teams}


def sign(secret: str, message_id: str, timestamp: int, body: bytes) -> str:
    """The signature of the Standard Webhooks specification (https://www.standardwebhooks.com)."""
    key = base64.b64decode(secret.removeprefix(SECRET_PREFIX))
    mac = hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256)
    return "v1," + base64.b64encode(mac.digest()).decode()


def _json_request(event_ids: list, payload: dict, headers: Optional[dict] = None) -> Request:
    return Request(event_ids, json.dumps(payload, ensure_ascii=False).encode(),
                   {"Content-Type": "application/json", "User-Agent": f"MCP-Gate/{__version__}", **(headers or {})})


def _signed(message_id: str, event_ids: list, payload: dict, secret: str) -> Request:
    request, now = _json_request(event_ids, payload), int(time.time())
    return request._replace(headers={**request.headers, "webhook-id": message_id, "webhook-timestamp": str(now),
                                     "webhook-signature": sign(secret, message_id, now, request.body)})


def _title(issuer: str) -> str:
    return f"MCP Gate ({re.sub('^https?://', '', issuer)})"[:MAX_TITLE]


def requests_for(channel_type: str, events: list, *, issuer: str, secret: Optional[str] = None):
    """The requests that tell a channel about the events, in order: one for a chat, one per event for a webhook. Built
    one at a time, so a signature is as old as its own request."""
    if channel_type != WEBHOOK:
        yield _json_request([e.id for e in events], CHATS[channel_type](_title(issuer), _lines(events)))
        return
    for e in events:
        yield _signed(e.id, [e.id], {
            "type": f"alert.{e.kind}", "issuer": issuer, "alert": e.alert,
            "message": describe(e.alert["rule"], e.alert["details"])}, secret)


def trial_request(channel_type: str, *, issuer: str, message_id: str, secret: Optional[str] = None) -> Request:
    text = "This is a test. Alerts will arrive here."
    if channel_type != WEBHOOK:
        return _json_request([], CHATS[channel_type](_title(issuer), [text]))
    return _signed(message_id, [], {"type": "test", "issuer": issuer, "message": text}, secret)
