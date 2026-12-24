"""Which package a custom server's launch command runs, and that command with the version fixed (#47).

``npx -y @scope/server`` takes the newest release at every start. A pin replaces the package argument by one exact
version and hands the package manager a date: a version alone leaves the package's own dependencies floating, and a
server whose code never changed can stop working when one of them does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

NPM = "npm"
PYPI = "pypi"

# Why a command cannot be pinned (shown in the console)
NO_PACKAGE = "no_package"            # node / python run a file or module, not a package
UNKNOWN_OPTION = "unknown_option"    # an option we cannot tell the meaning of: guessing could pin the wrong word
SEVERAL_PACKAGES = "several_packages"
NOT_IN_INDEX = "not_in_index"        # a git or web address, a local path

_NPM_NAME = r"(?:@[A-Za-z0-9~_-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*"
_NPM_SPEC = re.compile(rf"(?P<name>{_NPM_NAME})(?:@(?P<version>[A-Za-z0-9._+-]+))?")
_PYPI_SPEC = re.compile(r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:(?:==|@)(?P<version>[A-Za-z0-9._+-]+))?")
# What an index may answer as a version: it goes into the command line
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}")


@dataclass(frozen=True)
class _Launcher:
    type: str
    spec: re.Pattern
    package_options: frozenset   # name the package when the first word is a program of it
    value_options: frozenset     # take one value that does not decide the package
    flags: frozenset
    pinned: str
    date_env: str


_LAUNCHERS = {
    "npx": _Launcher(NPM, _NPM_SPEC, frozenset({"-p", "--package"}), frozenset(),
                     frozenset({"-y", "--yes", "-q", "--quiet"}), "{name}@{version}", "NPM_CONFIG_BEFORE"),
    "uvx": _Launcher(PYPI, _PYPI_SPEC, frozenset({"--from"}), frozenset({"--with", "-p", "--python"}),
                     frozenset({"-q", "--quiet", "--isolated"}), "{name}=={version}", "UV_EXCLUDE_NEWER"),
}


@dataclass(frozen=True)
class PackageRef:
    type: str                    # NPM | PYPI
    name: str
    requested: Optional[str]     # the version or tag written in the command, None for "whatever is newest"
    index: int                   # which argument names the package
    prefix: str = ""             # "--from=" when option and package share one argument


def find_package(command: str, args: List[str]) -> Union[PackageRef, str]:
    """The package a launch command runs, or the reason (one of the codes above) it cannot be pinned."""
    launcher = _LAUNCHERS.get(command)
    if launcher is None:
        return NO_PACKAGE
    named: List[Tuple[int, str, str]] = []
    first: Optional[Tuple[int, str, str]] = None
    i = 0
    while i < len(args):
        token = args[i]
        if not token.startswith("-"):
            first = (i, "", token)
            break
        option, sep, value = token.partition("=")
        if token in launcher.flags:
            i += 1
            continue
        if option not in launcher.package_options and option not in launcher.value_options:
            return UNKNOWN_OPTION
        if not sep:
            i += 1
            if i >= len(args):
                return NO_PACKAGE
            value = args[i]
        if option in launcher.package_options:
            named.append((i, f"{option}=" if sep else "", value))
        i += 1
    if len(named) > 1:
        return SEVERAL_PACKAGES
    chosen = named[0] if named else first
    if chosen is None:
        return NO_PACKAGE
    index, prefix, spec = chosen
    match = launcher.spec.fullmatch(spec)
    if match is None:
        return NOT_IN_INDEX
    return PackageRef(launcher.type, match["name"], match["version"], index, prefix)


def pinned_launch(command: str, args: List[str], version: str, as_of: str) -> Tuple[List[str], Dict[str, str]]:
    """The arguments with the package at exactly ``version``, and the environment that hides every release (of the
    dependencies too) newer than ``as_of``."""
    ref = find_package(command, args)
    if isinstance(ref, str):
        raise ValueError(f"cannot pin this command: {ref}")
    launcher = _LAUNCHERS[command]
    pinned = list(args)
    pinned[ref.index] = ref.prefix + launcher.pinned.format(name=ref.name, version=version)
    return pinned, {launcher.date_env: as_of}
