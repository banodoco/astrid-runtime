"""Open timeline status vocabulary: built-ins plus ``x-`` prefixed custom values.

A status renders only when a built-in says so or the document's own
``meta.astrid.statuses`` declares it. The Agent's ``status_vocabulary`` and
the App's ``timelineStatusRegistry`` apply the same record rule.
"""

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


BUILTIN_RENDERS = {"output": True, "reference": False, "previs": False, "guide": False, "draft": False}


def output_renders(meta: object) -> dict[str, bool]:
    """Return the render flag of every status this document can grant, keyed by id.

    Each ``meta.astrid.statuses`` record needs a custom id not already
    declared, a string ``label``, ``colour`` and ``description`` (``label``
    and ``colour`` non-blank) and a boolean ``renders``.
    """
    if meta is None:
        namespace = {}
    elif isinstance(meta, dict):
        namespace = meta.get("astrid", {})
    else:
        raise ValidationError("timeline meta must be an object")
    if not isinstance(namespace, dict):
        raise ValidationError("timeline meta.astrid must be an object")
    declarations = namespace.get("statuses", [])
    if not isinstance(declarations, list):
        raise ValidationError("timeline status declarations must be a list")
    rendering = dict(BUILTIN_RENDERS)
    for index, declaration in enumerate(declarations):
        path = f"timeline status declaration meta.astrid.statuses[{index}]"
        if not isinstance(declaration, dict):
            raise ValidationError(f"{path} must be a record")
        validate_row_status({"status": declaration.get("id")}, "custom")
        if declaration["id"] in rendering:
            raise ValidationError(f"{path} is a duplicate status {declaration['id']!r}")
        for field in ("label", "colour", "description"):
            if not isinstance(declaration.get(field), str):
                raise ValidationError(f"{path}.{field} must be a string")
        for field in ("label", "colour"):
            if not declaration[field].strip():
                raise ValidationError(f"{path}.{field} must be a non-empty string")
        if not isinstance(declaration.get("renders"), bool):
            raise ValidationError(f"{path}.renders must be true or false")
        rendering[declaration["id"]] = declaration["renders"]
    return rendering
