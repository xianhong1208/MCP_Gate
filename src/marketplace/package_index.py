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
_TIME = "%Y-%m-%dT%H:%M:%SZ"


class PackageIndexError(Exception):
    """The index could not be asked, or its answer makes no sense."""


class PackageNotFoundError(PackageIndexError):
    """The index answered: it has no such package or version."""


@dataclass(frozen=True)
class Resolved:
    version: str
    as_of: str       # UTC, "2026-12-24T05:00:00Z"
    published_at: Optional[str] = None      # same form


def resolve(ref: PackageRef) -> Resolved:
    """The exact version ``ref`` means now, and the index's own time of that answer."""
    tag = None if ref.requested == "latest" else ref.requested
    if ref.type == NPM:
        url = f"{_NPM_URL}/{quote(ref.name, safe='@')}/{quote(tag or 'latest', safe='')}"
    else:
        url = f"{_PYPI_URL}/{quote(ref.name, safe='')}/" + (f"{quote(tag, safe='')}/json" if tag else "json")
    response = _get(url, f"{ref.name}{'@' + tag if tag else ''}")
    try:
        data = response.json()
        version = data["version"] if ref.type == NPM else data["info"]["version"]
    except (ValueError, KeyError, TypeError) as e:
        raise PackageIndexError("unexpected answer") from e
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise PackageIndexError("unexpected version")
    return Resolved(version, _answered_at(response).strftime(_TIME))


def published_at(ref: PackageRef, version: str) -> str:
    """When ``version`` was published, by the index's record. npm has it only in the document of the whole package (up to a
    few MB), so ask only about a version that is new to us."""
    if ref.type == NPM:
        response = _get(f"{_NPM_URL}/{quote(ref.name, safe='@')}", ref.name)
    else:
        response = _get(f"{_PYPI_URL}/{quote(ref.name, safe='')}/{quote(version, safe='')}/json", f"{ref.name}@{version}")
    try:
        data = response.json()
        stamps = [data["time"][version]] if ref.type == NPM else [u["upload_time_iso_8601"] for u in data["urls"]]
        first = min(datetime.fromisoformat(s.replace("Z", "+00:00")) for s in stamps)
        return first.astimezone(timezone.utc).strftime(_TIME)
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise PackageIndexError("no publication date") from e


def _get(url: str, what: str) -> httpx.Response:
    try:
        response = httpx.get(url, timeout=_TIMEOUT, follow_redirects=True,
                             headers={"Accept": "application/json", "User-Agent": f"MCP-Gate/{__version__}"})
    except httpx.HTTPError as e:
        raise PackageIndexError(f"{type(e).__name__}: {e}") from e
    if response.status_code == 404:
        raise PackageNotFoundError(f"{what} is not in the package index")
    if response.status_code != 200:
        raise PackageIndexError(f"HTTP {response.status_code}")
    return response


def _answered_at(response: httpx.Response) -> datetime:
    """The index's clock, not ours: with a local clock that is behind, the date would hide the release just found."""
    sent: Optional[datetime] = None
    try:
        sent = parsedate_to_datetime(response.headers["date"]).astimezone(timezone.utc)
        return sent + timedelta(seconds=int(response.headers.get("age", "0")))
    except (KeyError, ValueError, TypeError):
        return sent or datetime.now(timezone.utc)
