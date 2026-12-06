"""Open timeline status vocabulary: built-ins plus ``x-`` prefixed custom values."""

from __future__ import annotations

import re

from .errors import ValidationError

BUILTIN_STATUSES = ("output", "reference", "previs", "guide", "draft")
CUSTOM_STATUS_PATTERN = re.compile(r"^x-[a-z0-9][a-z0-9-]*$")


def is_valid_status(value: object) -> bool:
    return isinstance(value, str) and (value in BUILTIN_STATUSES or CUSTOM_STATUS_PATTERN.fullmatch(value) is not None)


def validate_row_status(row: object, kind: str) -> None:
    """Refuse a legacy ``role`` and any status outside the open vocabulary."""
    if not isinstance(row, dict):
        return
    if "role" in row:
        raise ValidationError(
            f"timeline {kind} role is not supported; use status",
            details={f"{kind}_id": row.get("id")},
        )
    if "status" in row and not is_valid_status(row["status"]):
        raise ValidationError(
            f"timeline {kind} status must be a built-in status or an x- prefixed custom status",
            details={f"{kind}_id": row.get("id"), "status": row["status"]},
        )
