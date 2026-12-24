"""Alerts and the settings of the alert rules (#45)."""

from __future__ import annotations

from db.crud import AlertCRUD
from src.adapters.exceptions import NotFoundError, ValidationFailedError


class AlertAdapter(AlertCRUD):
    @classmethod
    def set_rule(cls, db, limits_by_rule: dict, rule: str, *, enabled: bool, settings: dict, actor: str):
        """Replace a rule's settings; one that is not given goes back to its default."""
        if rule not in limits_by_rule:
            raise NotFoundError(code="alerts.unknown_rule", params={"rule": rule}, fallback="There is no such alert rule")
        limits = limits_by_rule[rule]
        for name, value in settings.items():
            if name not in limits:
                raise ValidationFailedError(code="alerts.unknown_setting", params={"setting": name},
                                            fallback=f"This rule has no setting {name}")
            low, high = limits[name].minimum, limits[name].maximum
            if not low <= value <= high:
                raise ValidationFailedError(code="alerts.invalid_setting",
                                            params={"setting": name, "min": low, "max": high},
                                            fallback=f"{name} must be {low} to {high}")
        return cls.save_rule(db, rule, enabled=enabled, settings=settings, actor=actor)
