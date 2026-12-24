"""What a managed container may use at most (#49).

Every container gets these limits. A server's own values live in its ``docker run`` flags (``image_args``), which pass the
argv policy before every start; what the flags do not say comes from DEFAULTS. There is no "unlimited": Docker reads 0 as
that, so a 0 counts as not said.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

from src.marketplace.argv_policy import is_bare_flag

_UNITS = {"b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
_MB = 1024 ** 2


@dataclass(frozen=True)
class Limits:
    memory_mb: int      # swap included
    cpus: float
    pids: int           # processes and threads

    def docker_kwargs(self) -> dict:
        memory = f"{self.memory_mb}m"
        return {
            "mem_limit": memory, "memswap_limit": memory,       # the same value: no swap on top
            "nano_cpus": int(self.cpus * 1_000_000_000),
            "pids_limit": self.pids,
        }


# Memory and CPU as in Docker's own MCP gateway. 512 processes: a headless browser needs a few hundred threads
DEFAULTS = Limits(memory_mb=2048, cpus=1.0, pids=512)

# Nothing a server does here needs root's powers: they run as an unprivileged user or listen on a high port
HARDENING = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}


def split_flags(flags: List[str]) -> Iterator[Tuple[str, Optional[str]]]:
    """(flag, value) of a sequence that passed the argv policy; ``--flag=value`` and ``--flag value`` are the same."""
    rest = iter(flags)
    for token in rest:
        if is_bare_flag(token):
            yield token, None
            continue
        flag, sep, value = token.partition("=")
        yield flag, value if sep else next(rest)


def _memory_mb(value: str) -> int:
    unit = _UNITS.get(value[-1])
    return math.ceil(int(value[:-1]) * unit / _MB if unit else int(value) / _MB)


def limits_of(flags: List[str]) -> Limits:
    said: Dict[str, str] = {flag: value for flag, value in split_flags(flags) if value is not None}
    return Limits(
        memory_mb=_memory_mb(said.get("--memory", "0")) or DEFAULTS.memory_mb,
        cpus=float(said.get("--cpus", 0)) or DEFAULTS.cpus,
        pids=int(said.get("--pids-limit", 0)) or DEFAULTS.pids,
    )


def with_limits(flags: List[str], limits: Limits) -> List[str]:
    """``flags`` with its limits replaced; everything else stays."""
    kept: List[str] = []
    for flag, value in split_flags(flags):
        if flag not in ("--memory", "--cpus", "--pids-limit"):
            kept.append(flag if value is None else f"{flag}={value}")
    return kept + [f"--memory={limits.memory_mb}m", f"--cpus={limits.cpus:g}", f"--pids-limit={limits.pids}"]
