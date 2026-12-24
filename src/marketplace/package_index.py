"""Asks npm and PyPI which version of a package a custom server would run (#47)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import quote

import httpx

from src.marketplace.package_spec import NPM, VERSION_RE, PackageRef
from src.version import __version__

_NPM_URL = "https://registry.npmjs.org"
_PYPI_URL = "https://pypi.org/pypi"
_TIMEOUT = 10.0


class PackageIndexError(Exception):
    """The index could not be asked, or its answer makes no sense."""


class PackageNotFoundError(PackageIndexError):
    """The index answered: it has no such package or version."""


@dataclass(frozen=True)
class Resolved:
    version: str
    as_of: str       # UTC, "2026-12-24T05:00:00Z"


def resolve(ref: PackageRef) -> Resolved:
    """The exact version ``ref`` means now, and the index's own time of that answer."""
    tag = None if ref.requested == "latest" else ref.requested
    if ref.type == NPM:
        url = f"{_NPM_URL}/{quote(ref.name, safe='@')}/{quote(tag or 'latest', safe='')}"
    else:
        url = f"{_PYPI_URL}/{quote(ref.name, safe='')}/" + (f"{quote(tag, safe='')}/json" if tag else "json")
    try:
        response = httpx.get(url, timeout=_TIMEOUT, follow_redirects=True,
                             headers={"Accept": "application/json", "User-Agent": f"MCP-Gate/{__version__}"})
    except httpx.HTTPError as e:
        raise PackageIndexError(f"{type(e).__name__}: {e}") from e
    if response.status_code == 404:
        raise PackageNotFoundError(f"{ref.name}{'@' + tag if tag else ''} is not in the package index")
    if response.status_code != 200:
        raise PackageIndexError(f"HTTP {response.status_code}")
    try:
        data = response.json()
        version = data["version"] if ref.type == NPM else data["info"]["version"]
    except (ValueError, KeyError, TypeError) as e:
        raise PackageIndexError("unexpected answer") from e
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise PackageIndexError("unexpected version")
    return Resolved(version, _answered_at(response).strftime("%Y-%m-%dT%H:%M:%SZ"))


def _answered_at(response: httpx.Response) -> datetime:
    """The index's clock, not ours: with a local clock that is behind, the date would hide the release just found."""
    sent: Optional[datetime] = None
    try:
        sent = parsedate_to_datetime(response.headers["date"]).astimezone(timezone.utc)
        return sent + timedelta(seconds=int(response.headers.get("age", "0")))
    except (KeyError, ValueError, TypeError):
        return sent or datetime.now(timezone.utc)
