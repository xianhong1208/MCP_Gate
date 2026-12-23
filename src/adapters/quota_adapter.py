"""Call quotas (#43): how many calls a token, client, user, group member or any caller may make to a server's tools.

MCP Gate is not in the path of a call: the server counts and refuses (examples/mcp_gate_hooks.py). It gets the quotas and
today's usage, as counted from the calls every process of that server reported (#41), through the policy feed.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Optional

from db.crud import ToolCallCRUD, ToolQuotaCRUD, UserGroupCRUD
from db.models import QUOTA_SUBJECT_KINDS, SUBJECT_CLIENT, SUBJECT_EVERYONE, SUBJECT_GROUP, SUBJECT_PAT, local_now
from src.adapters.access_adapter import ToolAccessAdapter
from src.adapters.exceptions import ConflictError, NotFoundError, ValidationFailedError
from src.tool_policy.evaluate import ALL_TOOLS, expand_groups
from src.tool_policy.validation import MAX_QUOTA_LIMIT, MAX_QUOTAS_PER_SERVICE


def _entry(quota) -> dict:
    return {"id": str(quota.id), "subject": {"kind": quota.subject_kind, "id": quota.subject_id or None},
            "tools": quota.tool_list(), "per_minute": quota.per_minute, "per_day": quota.per_day}


class ToolQuotaAdapter:
    @staticmethod
    def list_all(db, service):
        return ToolQuotaCRUD.list_for_service(db, service.id)

    @staticmethod
    def get(db, service, quota_id):
        quota = ToolQuotaCRUD.get_in_service(db, service.id, quota_id)
        if quota is None:
            raise NotFoundError(code="quotas.not_found", fallback="Quota not found on this service")
        return quota

    @staticmethod
    def _fields(db, service, *, subject_kind, subject_id, tools, per_minute, per_day, note) -> dict:
        if subject_kind not in QUOTA_SUBJECT_KINDS:
            raise ValidationFailedError(code="quotas.invalid_subject_kind",
                                        params={"allowed": [*QUOTA_SUBJECT_KINDS]},
                                        fallback="subject.kind must be pat, client, user, group or everyone")
        if subject_kind == SUBJECT_EVERYONE:
            if subject_id:
                raise ValidationFailedError(code="quotas.everyone_has_no_id",
                                            fallback="A quota for everyone takes no subject id")
            subject_id = ""
        else:
            subject_id = ToolAccessAdapter.check_subject(db, service, subject_kind, subject_id)
        if per_minute is None and per_day is None:
            raise ValidationFailedError(code="quotas.no_limit", fallback="Set a limit per minute, per day or both")
        for limit in (per_minute, per_day):
            if limit is not None and not 1 <= limit <= MAX_QUOTA_LIMIT:
                raise ValidationFailedError(code="quotas.invalid_limit", params={"max": MAX_QUOTA_LIMIT},
                                            fallback=f"A limit is 1 to {MAX_QUOTA_LIMIT}; to block a tool, "
                                                     "use a deny rule")
        return {"subject_kind": subject_kind, "subject_id": subject_id,
                "tools": json.dumps(ToolAccessAdapter.check_tools(db, service, tools), ensure_ascii=False),
                "per_minute": per_minute, "per_day": per_day, "note": (note or "").strip() or None}

    @staticmethod
    def check_limit(db, service, *, added: Optional[tuple] = None, replaces=None, joining: Optional[str] = None):
        """Refuse a change that would make a server receive too many quotas (a group's count once per member).
        ``added`` = (subject kind, id) of a new quota or of the one that ``replaces`` another; ``joining`` = a group
        about to get one more member."""
        subjects = [(q.subject_kind, q.subject_id) for q in ToolQuotaCRUD.list_for_service(db, service.id)
                    if q.id != replaces]
        if added:
            subjects.append(added)
        groups = {i for kind, i in subjects if kind == SUBJECT_GROUP}
        sizes = {g: len(set(m)) for g, m in UserGroupCRUD.members_by_group(db, groups).items()} if groups else {}
        total = sum(sizes.get(i, 0) + (i == joining) if kind == SUBJECT_GROUP else 1 for kind, i in subjects)
        if total > MAX_QUOTAS_PER_SERVICE:
            raise ConflictError(code="quotas.limit", params={"max": MAX_QUOTAS_PER_SERVICE},
                                fallback=f"A server may receive at most {MAX_QUOTAS_PER_SERVICE} quotas "
                                         "(group quotas count once per member)")

    @classmethod
    def create(cls, db, service, *, actor: str, **body):
        fields = cls._fields(db, service, **body)
        cls.check_limit(db, service, added=(fields["subject_kind"], fields["subject_id"]))
        return ToolQuotaCRUD.create(db, service_id=service.id, created_by=actor, **fields)

    @classmethod
    def update(cls, db, service, quota_id, **body):
        """Replace a quota's content. Returns (quota, before dict)."""
        quota = cls.get(db, service, quota_id)
        before = quota.to_dict()
        fields = cls._fields(db, service, **body)
        cls.check_limit(db, service, added=(fields["subject_kind"], fields["subject_id"]), replaces=quota.id)
        return ToolQuotaCRUD.update(db, quota, **fields), before

    @classmethod
    def delete(cls, db, service, quota_id) -> dict:
        quota = cls.get(db, service, quota_id)
        before = quota.to_dict()
        ToolQuotaCRUD.delete(db, quota)
        return before

    @staticmethod
    def for_server(db, service) -> list:
        """The quotas as the server receives them: a group's is one entry per member, with the quota's id."""
        entries = [_entry(q) for q in ToolQuotaCRUD.list_for_service(db, service.id)]
        groups = {e["subject"]["id"] for e in entries if e["subject"]["kind"] == SUBJECT_GROUP}
        return expand_groups(entries, UserGroupCRUD.members_by_group(db, groups) if groups else {})

    @staticmethod
    def usage_today(db, audience: str, quotas: list, now: Optional[datetime] = None) -> dict:
        """``{"day_start", "day_end" (unix), "used": {quota id: {caller: calls}}}`` for the quotas with a daily limit.
        The day is MCP Gate's calendar day. ``caller`` is the jti (pat), the client_id (client) or the sub."""
        start = (now or local_now()).replace(hour=0, minute=0, second=0, microsecond=0)
        daily = [q for q in quotas if q["per_day"] is not None]
        used: dict = {}
        counts = ToolCallCRUD.count_by_caller(db, audience, start) if daily else []
        subjects: dict = {}  # quota id -> (its tools, claim that names the caller, the callers it is for or None)
        for quota in daily:
            kind, subject_id = quota["subject"]["kind"], quota["subject"]["id"]
            _, _, callers = subjects.setdefault(quota["id"], (
                None if ALL_TOOLS in quota["tools"] else set(quota["tools"]),
                {SUBJECT_PAT: 0, SUBJECT_CLIENT: 1}.get(kind, 2), None if kind == SUBJECT_EVERYONE else set()))
            if callers is not None:
                callers.add(subject_id)
        for tool, *who, calls in counts:
            for quota_id, (tools, claim, callers) in subjects.items():
                caller = who[claim]
                if caller and (tools is None or tool in tools) and (callers is None or caller in callers):
                    entry = used.setdefault(quota_id, {})
                    entry[caller] = entry.get(caller, 0) + calls
        return {"day_start": int(start.timestamp()), "day_end": int((start + timedelta(days=1)).timestamp()),
                "used": used}
