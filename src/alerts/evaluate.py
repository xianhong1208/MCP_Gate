"""Compare what the rules find with the open alerts (#45): open the new ones, keep the lasting ones, close the rest."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from db.models import local_now
from src.adapters import AlertAdapter
from src.alerts.messages import EVENTS
from src.alerts.rules import RULES, find
from src.logging import get_logger

logger = get_logger("alerts")

# A condition has to be gone this long before its alert closes, or a value around its limit would open a new alert
# every few minutes
CLOSE_AFTER = timedelta(minutes=5)


def rule_settings(db) -> dict:
    """``{rule: (enabled, settings)}`` for every rule: the defaults with what an admin changed."""
    changed = AlertAdapter.rules(db)
    result = {}
    for name, rule in RULES.items():
        row = changed.get(name)
        stored = row.settings_dict() if row is not None else {}
        result[name] = (row.enabled if row is not None else True,
                        {key: stored.get(key, limit.default) for key, limit in rule.limits.items()})
    return result


def evaluate(db, now: Optional[datetime] = None) -> tuple:
    """One round. Returns (opened, closed) alerts. A rule that fails is logged and leaves its alerts as they are; the
    other rules still run."""
    now = now or local_now()
    opened, closed = [], []
    for name, (enabled, settings) in rule_settings(db).items():
        try:
            found = find(name, db, now, settings) if enabled else {}
            grace = CLOSE_AFTER if enabled else timedelta(0)
            # nobody is told "resolved" about something that only happened, or because its rule was switched off
            notify = ("opened", "closed") if enabled and name not in EVENTS else ("opened",)
            new, gone = AlertAdapter.apply(db, name, found, now=now, close_before=now - grace, notify=notify)
        except Exception as e:
            db.rollback()
            logger.error(f"Alert rule {name} failed: {type(e).__name__}: {e}")
            continue
        opened += new
        closed += gone
    return opened, closed
