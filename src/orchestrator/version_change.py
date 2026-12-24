"""Moves a custom server to another version and back again when that version does not start (#47)."""

from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy.orm import Session

from db.models import ManagedMcpProcess, McpServerVersion, UserMcpDefinition
from src.adapters.managed_adapter import BYODefinitionAdapter, ManagedMcpProcessAdapter
from src.orchestrator.launch_spec import user_source_id
from src.orchestrator.manager import Orchestrator, error_text

logger = logging.getLogger(__name__)


class VersionChangeFailed(Exception):
    """The new version did not start. ``restored``: the version from before is running again."""

    def __init__(self, reason: str, restored: bool):
        super().__init__(reason)
        self.restored = restored


def change_version(db: Session, orchestrator: Orchestrator, definition: UserMcpDefinition, target: McpServerVersion, *,
                   demote_to: str, actor: str) -> Optional[ManagedMcpProcess]:
    """Make ``target`` the server's version and restart the server if it is meant to run. Returns the restarted process,
    or None when there was nothing to restart.

    The version is switched before the restart: if MCP Gate dies in between, its record matches what it started."""
    undo = BYODefinitionAdapter.switch_version(db, definition, target, demote_to=demote_to, actor=actor)
    process = next(iter(ManagedMcpProcessAdapter.list_all(db, catalog_id=user_source_id(str(definition.id)))), None)
    if process is not None and process.desired_state == "running":
        process_id = str(process.id)
        try:
            process = orchestrator.start(db, process_id)
        except Exception as e:
            reason = str(e)
            logger.error(f"{definition.name} did not start with version {target.version}: {reason}")
            undo()
            raise VersionChangeFailed(reason, _start_again(db, orchestrator, process_id)) from e
    else:
        process = None
    BYODefinitionAdapter.drop_replaced_versions(db, definition)
    return process


def _start_again(db: Session, orchestrator: Orchestrator, process_id: str) -> bool:
    try:
        orchestrator.start(db, process_id)
        return True
    except Exception as e:
        logger.error(f"The version from before did not start again either ({process_id}): {e}")
        ManagedMcpProcessAdapter.update_state(db, process_id, actual_state="failed", last_error=error_text(e))
        return False
