"""Where alerts are sent (#45). URLs and signing secrets are stored encrypted; callers get a hint of the URL."""

from __future__ import annotations

import base64
import os
from typing import Optional
from urllib.parse import urlsplit

from db.crud import AlertChannelCRUD
from src.adapters.exceptions import ConflictError, NotFoundError, ValidationFailedError
from src.utils.crypto import decrypt_token, encrypt_token
from src.utils.mcp_target import InvalidTargetError, validate_host

MAX_CHANNELS = 20
MAX_URL = 2048


def _check_url(channel_type: str, url: str) -> str:
    """https, or http for a webhook of the admin's own: a chat URL holds a password. Returns how the URL is shown."""
    schemes = ("https", "http") if channel_type == "webhook" else ("https",)
    try:
        parts = urlsplit(url)
        host, port = validate_host(parts.hostname), parts.port  # both raise on a malformed one
        good = (parts.scheme in schemes and "@" not in parts.netloc and not parts.fragment and port != 0
                and len(url) <= MAX_URL and url.isascii() and url.isprintable() and " " not in url)
    except (ValueError, InvalidTargetError):
        good = False
    if not good:
        raise ValidationFailedError(code="alerts.invalid_url", params={"schemes": " or ".join(schemes)},
                                    fallback=f"Enter a full {' or '.join(schemes)} URL without a user name")
    return f"{host}{f':{port}' if port else ''} …{url[-4:]}"


class AlertChannelAdapter(AlertChannelCRUD):
    @classmethod
    def get_existing(cls, db, channel_id):
        channel = cls.get(db, channel_id)
        if channel is None:
            raise NotFoundError(code="alerts.channel_not_found", fallback="There is no such alert channel")
        return channel

    @classmethod
    def add(cls, db, *, name: str, channel_type: str, url: str, enabled: bool, actor: str) -> tuple:
        """(channel, signing secret of a webhook or None). The secret is not shown again."""
        hint = _check_url(channel_type, url)
        if len(cls.list_all(db)) >= MAX_CHANNELS:
            raise ConflictError(code="alerts.too_many_channels", params={"max": MAX_CHANNELS},
                                fallback=f"There can be at most {MAX_CHANNELS} alert channels")
        secret = "whsec_" + base64.b64encode(os.urandom(32)).decode() if channel_type == "webhook" else None
        channel = cls.create(db, name=name, type=channel_type, url_encrypted=encrypt_token(url), url_hint=hint,
                             secret_encrypted=encrypt_token(secret) if secret else None, enabled=enabled,
                             created_by=actor)
        return channel, secret

    @classmethod
    def change(cls, db, channel_id, *, name: str, enabled: bool, url: Optional[str]):
        """Without a URL the old one stays. A new URL starts without the old one's failures."""
        channel = cls.get_existing(db, channel_id)
        fields = {"name": name, "enabled": enabled}
        if url is not None:
            fields.update(url_hint=_check_url(channel.type, url), url_encrypted=encrypt_token(url), failures=0,
                          retry_at=None, last_error=None, last_error_at=None)
        return cls.update(db, channel, fields)

    @staticmethod
    def secrets(channel) -> tuple:
        """(URL, signing secret or None) in the clear, for sending."""
        return (decrypt_token(channel.url_encrypted),
                decrypt_token(channel.secret_encrypted) if channel.secret_encrypted else None)
