"""Send the waiting alert messages to the channels (#45).

`AlertAdapter.apply` stores a delivery per channel in the same transaction that opens or closes the alert, so a restart
neither loses nor repeats one. A delivery is deleted once the channel took it. A channel that fails is tried again after
1, 2, 4 ... minutes, at most an hour; what it could not take within a day is dropped.

The URL of a Discord, Slack or Teams channel is a password. It is stored encrypted, and errors are kept and logged as
codes only, because the texts of httpx's exceptions can contain the URL.
"""

from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import NamedTuple, Optional
from urllib.parse import SplitResult, urlsplit

import httpx

from db.models import local_now
from src.adapters import AlertChannelAdapter
from src.alerts import messages
from src.discovery.scanner import ScannerResolveError, ScannerSSRFError, _resolve_validated_ips
from src.logging import get_logger
from src.oauth.service import issuer

logger = get_logger("alerts")

TIMEOUT = 10.0
CHANNEL_SECONDS = 30  # a slow webhook gets the rest of its events in the next round
GIVE_UP_AFTER = timedelta(hours=24)
MAX_BACKOFF_MINUTES = 60


class Outcome(NamedTuple):
    delivered: list
    error: Optional[str]


def _client() -> httpx.Client:
    """No redirect and no proxy: either would connect somewhere else than the checked address."""
    return httpx.Client(trust_env=False, follow_redirects=False, timeout=TIMEOUT)


def post(url: str, request: messages.Request) -> Optional[str]:
    """Send one request; None when the channel took it, else an error code. The name is resolved and checked once, and
    the connection goes to one of those addresses (local networks are allowed, cloud metadata addresses are not). The
    next address is tried only when no connection was made: after that the channel may already have the message."""
    parts, deadline = urlsplit(url), time.monotonic() + CHANNEL_SECONDS
    try:
        addresses = _resolve_validated_ips(parts.hostname)
    except ScannerResolveError:
        return "host_not_found"
    except ScannerSSRFError:
        return "address_refused"
    for address in addresses:
        error, connected = _post_to(address, parts, request)
        if connected or time.monotonic() >= deadline:
            break
    return error


def _post_to(address: str, parts: SplitResult, request: messages.Request) -> tuple[Optional[str], bool]:
    """The error code, or None, and whether a connection was made."""
    host = f"[{address}]" if ":" in address else address
    pinned = parts._replace(netloc=f"{host}:{parts.port}" if parts.port else host).geturl()
    try:
        with _client() as http, http.stream("POST", pinned, content=request.body,
                                            headers={**request.headers, "Host": parts.netloc},
                                            extensions={"sni_hostname": parts.hostname}) as response:
            return (None if response.is_success else f"http_{response.status_code}"), True
    except httpx.TimeoutException as e:
        return "timeout", not isinstance(e, httpx.ConnectTimeout)
    except httpx.TransportError as e:
        return "connection_failed", not isinstance(e, httpx.ConnectError)


def _send(channel, events: list, base: str) -> Outcome:
    delivered, deadline = [], time.monotonic() + CHANNEL_SECONDS
    try:
        url, secret = AlertChannelAdapter.secrets(channel)
        for request in messages.requests_for(channel.type, events, issuer=base, secret=secret):
            error = post(url, request)
            if error:
                return Outcome(delivered, error)
            delivered += request.event_ids
            if time.monotonic() > deadline:
                break
        return Outcome(delivered, None)
    except Exception as e:  # one channel must not stop the others; the text could hold the URL
        logger.error(f"Alert channel {channel.id}: {type(e).__name__}")
        return Outcome(delivered, "internal")


def _retry_at(failures: int, now):
    # a little early, or the round that comes exactly then would miss it
    return now + timedelta(minutes=min(2 ** min(failures, 10), MAX_BACKOFF_MINUTES), seconds=-10)


def _record(db, channel, outcome: Outcome, now) -> None:
    AlertChannelAdapter.record(db, channel, delivered=outcome.delivered, error=outcome.error, now=now,
                               retry_at=_retry_at(channel.failures, now) if outcome.error else None)
    if outcome.error:
        logger.warning(f"Alert channel {channel.id} ({channel.type}) failed: {outcome.error}")


def deliver(db, now=None) -> None:
    """One round: every channel that has something waiting and is not backing off, side by side."""
    now = now or local_now()
    dropped = AlertChannelAdapter.drop_deliveries_before(db, now - GIVE_UP_AFTER)
    if dropped:
        logger.error(f"Dropped {dropped} alert messages that could not be delivered within a day")
    work = [(channel, [messages.Event(str(d.id), d.event, d.alert.to_dict()) for d in waiting])
            for channel, waiting in AlertChannelAdapter.due(db, now)]
    if not work:
        return
    db.expunge_all()  # the threads read the rows, and no transaction stays open while they wait for the network
    db.rollback()
    base = issuer()
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda item: _send(*item, base), work))
    for (channel, _), outcome in zip(work, outcomes):
        _record(db, channel, outcome, now)


def send_test(db, channel) -> Optional[str]:
    """Send a test message now; the error code, or None. A success also ends the channel's back-off."""
    try:
        url, secret = AlertChannelAdapter.secrets(channel)
        error = post(url, messages.trial_request(channel.type, issuer=issuer(), message_id=str(uuid.uuid4()),
                                                secret=secret))
    except Exception as e:
        logger.error(f"Alert channel {channel.id}: {type(e).__name__}")
        error = "internal"
    _record(db, channel, Outcome([], error), local_now())
    return error
