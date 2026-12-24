"""Fetch from a host whose addresses were resolved and checked before (SSRF), trying one after another."""

from __future__ import annotations

import time
from typing import Callable, TypeVar

import httpx

T = TypeVar("T")


def first_connected(addresses: list[str], fetch: Callable[[str, httpx.Timeout], T], *, timeout: float) -> T:
    """``fetch(address, timeout)`` with the first address that takes the connection. Only a connection that could not
    be made moves on to the next one; any other error is the answer. The addresses share ``timeout``, so one that never
    answers leaves time for the rest."""
    deadline = time.monotonic() + timeout
    for left in range(len(addresses), 0, -1):
        remaining = max(deadline - time.monotonic(), 0.1)
        try:
            return fetch(addresses[-left], httpx.Timeout(remaining, connect=remaining / left))
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if left == 1:
                raise
    raise ValueError("no address")
