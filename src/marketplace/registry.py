"""Search in the official MCP registry (#46): asked when a person searches, answers kept for a few minutes, nothing stored.

Entries are written by whoever published them and hardly moderated, so everything here is untrusted text. Only servers that
MCP Gate can run are returned: an npm or PyPI package that speaks stdio and whose launch line we understand completely. For
the others a count is returned; guessing at a launch line could run something the entry does not mean.
"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from src.version import __version__
from src.marketplace.argv_policy import ArgvPolicyError, validate_byo_launch
from src.marketplace.package_spec import NPM, PYPI, PackageRef, find_package

logger = logging.getLogger(__name__)

URL = "https://registry.modelcontextprotocol.io/v0.1/servers"
_META = "io.modelcontextprotocol.registry/official"
_TIMEOUT = 10.0
_PAGE = 100             # the registry's maximum
_MAX_PAGES = 4          # most entries only have a remote address: one page can hold nothing we can run
_ENOUGH = 20            # stop asking for pages once this many can be run
_CACHE_SECONDS = 300
_CACHE_SIZE = 200

_LAUNCH = {NPM: ("npx", ["-y"], "{name}@{version}"), PYPI: ("uvx", [], "{name}=={version}")}
_PUBLIC_INDEX = {NPM: "registry.npmjs.org", PYPI: "pypi.org"}


class RegistryError(Exception):
    """The registry could not be asked, or its answer made no sense."""


@dataclass
class Argument:
    """One argument after the package. ``value`` None: the person has to fill it in (or leave it out)."""
    flag: Optional[str]
    value: Optional[str]
    default: Optional[str] = None
    help: Optional[str] = None
    required: bool = False
    choices: List[str] = field(default_factory=list)


@dataclass
class EnvVar:
    name: str
    help: Optional[str] = None
    default: Optional[str] = None
    required: bool = False
    secret: bool = False
    choices: List[str] = field(default_factory=list)


@dataclass
class RegistryServer:
    name: str                   # "io.github.owner/server", unique in the registry
    title: str
    description: str
    deprecated: bool
    published_at: Optional[str]
    url: Optional[str]          # https only: repository, else website
    package_type: str
    package_name: str
    version: str
    command: str
    args: List[str]             # up to the package
    arguments: List[Argument]
    env: List[EnvVar]


@dataclass
class SearchResult:
    servers: List[RegistryServer]
    not_runnable: int               # entries found that MCP Gate cannot run
    next_cursor: Optional[str]


class _Unsupported(Exception):
    pass


_cache: "OrderedDict[Tuple[str, Optional[str]], Tuple[float, SearchResult]]" = OrderedDict()


def search(text: str, cursor: Optional[str] = None) -> SearchResult:
    """Servers whose name contains ``text`` (the registry searches nothing else). Raises RegistryError."""
    key, now = (text.lower(), cursor), time.monotonic()
    hit = _cache.get(key)
    if hit is not None and now - hit[0] < _CACHE_SECONDS:
        return hit[1]
    result = SearchResult([], 0, cursor)
    for _ in range(_MAX_PAGES):
        entries, result.next_cursor = _page(text, result.next_cursor)
        for entry in entries:
            if _official(entry).get("status") == "deleted":
                continue
            server = _runnable(entry)
            if server is None:
                result.not_runnable += 1
            else:
                result.servers.append(server)
        if result.next_cursor is None or len(result.servers) >= _ENOUGH:
            break
    _cache[key] = (now, result)
    _cache.move_to_end(key)
    while len(_cache) > _CACHE_SIZE:
        _cache.popitem(last=False)
    return result


def _page(text: str, cursor: Optional[str]) -> Tuple[List[dict], Optional[str]]:
    params = {"search": text, "version": "latest", "limit": _PAGE, **({"cursor": cursor} if cursor else {})}
    try:
        response = httpx.get(URL, params=params, timeout=_TIMEOUT,
                             headers={"Accept": "application/json", "User-Agent": f"MCP-Gate/{__version__}"})
    except httpx.HTTPError as e:
        raise RegistryError(f"{type(e).__name__}: {e}") from e
    if response.status_code != 200:
        raise RegistryError(f"HTTP {response.status_code}")
    try:
        data = response.json()
        return [e for e in data["servers"] or [] if isinstance(e, dict)], data["metadata"].get("nextCursor") or None
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise RegistryError("unexpected answer") from e


def _official(entry: dict) -> dict:
    meta = entry.get("_meta")
    official = meta.get(_META) if isinstance(meta, dict) else None
    return official if isinstance(official, dict) else {}


def _runnable(entry: dict) -> Optional[RegistryServer]:
    """The entry with the first of its packages that we can run, or None."""
    try:
        server, official = entry["server"], _official(entry)
        for package in server.get("packages") or []:
            try:
                launch = _launch(package)
            except _Unsupported:
                continue
            repository = server.get("repository") or {}
            return RegistryServer(
                name=_text(server["name"]), title=_text(server.get("title") or server["name"]),
                description=_text(server.get("description") or ""),
                deprecated=official.get("status") == "deprecated", published_at=_optional(official.get("publishedAt")),
                url=_https(repository.get("url")) or _https(server.get("websiteUrl")), **launch,
            )
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        logger.debug(f"Registry entry skipped, not in the documented form: {type(e).__name__}: {e}")
    return None


def _launch(package: Dict[str, Any]) -> dict:
    kind = package["registryType"]
    if kind not in _LAUNCH or package["transport"]["type"] != "stdio":
        raise _Unsupported
    command, before, spec = _LAUNCH[kind]
    base = package.get("registryBaseUrl")
    if base and urlsplit(base).hostname != _PUBLIC_INDEX[kind]:
        raise _Unsupported
    if package.get("runtimeHint") not in (None, "", command):
        raise _Unsupported
    name, version = _text(package["identifier"]), _text(package["version"])
    args = [*before, *_runtime_args(kind, package.get("runtimeArguments") or []), spec.format(name=name, version=version)]
    arguments = [_argument(a) for a in package.get("packageArguments") or []]
    try:
        validate_byo_launch(command, [*args, *(t for a in arguments for t in (a.flag, a.value) if t is not None)])
    except ArgvPolicyError as e:
        raise _Unsupported from e
    ref = find_package(command, args)
    if not isinstance(ref, PackageRef) or (ref.name, ref.requested) != (name, version):
        raise _Unsupported          # what would run is not the package the entry names
    return {
        "package_type": kind, "package_name": name, "version": version, "command": command, "args": args,
        "arguments": arguments, "env": [_env(e) for e in package.get("environmentVariables") or []],
    }


def _runtime_args(kind: str, given: List[dict]) -> List[str]:
    """Options of npx / uvx itself. Publishers write them in many ways; only these cannot change which package runs."""
    args: List[str] = []
    for a in given:
        flag, value = a.get("name"), a.get("value")
        if kind == NPM and (flag or value) in ("-y", "--yes") and not (flag and value):
            continue                # we always pass it
        if kind == PYPI and flag == "--python" and value:
            args += [flag, _text(value)]
            continue
        raise _Unsupported
    return args


def _argument(a: dict) -> Argument:
    if a["type"] not in ("named", "positional") or a.get("isSecret"):
        raise _Unsupported          # a secret would be readable in the command, in the console and in the process list
    return Argument(
        flag=_text(a["name"]) if a["type"] == "named" else None, value=_fixed(a), default=_optional(a.get("default")),
        help=_optional(a.get("description")), required=bool(a.get("isRequired")), choices=_choices(a),
    )


def _env(e: dict) -> EnvVar:
    return EnvVar(name=_text(e["name"]), help=_optional(e.get("description")), default=_fixed(e) or _optional(e.get("default")),
                  required=bool(e.get("isRequired")), secret=bool(e.get("isSecret")), choices=_choices(e))


def _fixed(field_: dict) -> Optional[str]:
    if field_.get("variables"):
        raise _Unsupported          # "{host}:{port}" templates
    return _optional(field_.get("value"))


def _choices(field_: dict) -> List[str]:
    return [_text(c) for c in field_.get("choices") or []]


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    return value


def _optional(value: Any) -> Optional[str]:
    return None if value is None or value == "" else str(value)


def _https(url: Any) -> Optional[str]:
    return url if isinstance(url, str) and url.startswith("https://") else None
