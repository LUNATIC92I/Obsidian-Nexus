"""CSV cells from untrusted data (log fields, indicator values, uploaded findings) are opened by analysts in spreadsheets,
where a cell starting with = + - @ (or a tab / carriage return before one) is run as a formula. Such text cells get a
leading apostrophe, which spreadsheets show as plain text (OWASP "CSV injection"). Numbers are left as they are."""
from __future__ import annotations

_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def cell(v):
    if isinstance(v, str) and v.startswith(_TRIGGERS):
        return "'" + v
    return v


def row(values) -> list:
    return [cell(v) for v in values]
