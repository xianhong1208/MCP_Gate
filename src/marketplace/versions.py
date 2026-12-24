"""Finds newer versions of the packages custom servers are pinned to (#47). Nothing here installs or restarts: a person
applies what is found (src/orchestrator/version_change.py)."""

from __future__ import annotations

import logging
import re
from dataclasses import replace
from typing import Optional

from sqlalchemy.orm import Session

from db.models import McpServerVersion, UserMcpDefinition
from src.adapters.managed_adapter import BYODefinitionAdapter
from src.marketplace import package_index
from src.marketplace.package_index import PackageIndexError, Resolved
from src.marketplace.package_spec import PackageRef

logger = logging.getLogger(__name__)


def resolve_dated(ref: PackageRef) -> Resolved:
    """The version ``ref`` means now, with its publication date when the index gives it."""
    return _dated(ref, package_index.resolve(ref))


def _dated(ref: PackageRef, resolved: Resolved) -> Resolved:
    """A missing date is no reason to hide a version: it only goes unshown."""
    try:
        return replace(resolved, published_at=package_index.published_at(ref, resolved.version))
    except PackageIndexError as e:
        logger.warning(f"No publication date for {ref.name} {resolved.version}: {e}")
        return resolved


def _followed(ref: PackageRef) -> PackageRef:
    """What to look for: the tag the command names (``@next``), else the newest release. A version written in the command
    is where the server started, not a wish to stay there: the pin is what keeps it."""
    is_version = ref.requested is not None and re.match(r"v?\d", ref.requested)
    return replace(ref, requested=None) if is_version else ref


def look_for_newer(db: Session, definition: UserMcpDefinition) -> Optional[McpServerVersion]:
    """Ask the index about one pinned server and store what it offers. Raises PackageIndexError when it cannot say."""
    current, offered = definition.current_version, definition.available_version
    ref = _followed(BYODefinitionAdapter.package_ref(definition))
    found = package_index.resolve(ref)
    if found.version == current.version:
        return BYODefinitionAdapter.offer_version(db, definition, None)
    if offered is not None and found.version == offered.version:
        return offered
    found = _dated(ref, found)
    if current.published_at and found.published_at and found.published_at <= current.published_at:
        found = None    # the tag went back to an older release, or the server started on a pre-release
    return BYODefinitionAdapter.offer_version(db, definition, found)


def check_all(db: Session) -> int:
    """The daily job: every pinned server. Returns how many have a newer version."""
    offers = 0
    for definition in BYODefinitionAdapter.list_all(db):
        if definition.current_version is None:
            continue
        name = definition.name
        try:
            offers += look_for_newer(db, definition) is not None
        except PackageIndexError as e:
            logger.warning(f"Could not look for a newer version of {name}: {e}")
    return offers
