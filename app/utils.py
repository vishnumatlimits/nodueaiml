"""Small, pure helper functions (sorting keys, year normalisation, form parsing)."""
from __future__ import annotations

import re
from typing import Any, Iterable

_DIGITS = re.compile(r"(\d+)")


def s(value: Any) -> str:
    """Trimmed string, '' for None."""
    return str(value).strip() if value is not None else ""


def upper(value: Any) -> str:
    return s(value).upper()


def natural_key(value: Any) -> list:
    """Case-insensitive natural sort key ('A2' < 'A10')."""
    parts = _DIGITS.split(s(value).lower())
    return [int(p) if i % 2 else p for i, p in enumerate(parts)]


def normalize_year_token(value: Any) -> str:
    raw = upper(value)
    if not raw:
        return ""
    for token, names in {"1": ("I", "1", "1ST", "FIRST"), "2": ("II", "2", "2ND", "SECOND"),
                         "3": ("III", "3", "3RD", "THIRD"), "4": ("IV", "4", "4TH", "FOURTH")}.items():
        if raw in names:
            return token
    return raw


def year_key(value: Any) -> tuple:
    token = normalize_year_token(value)
    if token.isdigit():
        return (0, int(token), [])
    return (1, 0, natural_key(token))


def approval_row_key(row: dict) -> tuple:
    return (year_key(row.get("year")), natural_key(row.get("section")),
            natural_key(row.get("department")), upper(row.get("rollNumber")))


def is_student_in_years(student_year: Any, allowed_years: Iterable[Any] | None) -> bool:
    if not allowed_years:
        return True
    sy = normalize_year_token(student_year)
    if not sy:
        return False
    return sy in {t for t in (normalize_year_token(y) for y in allowed_years) if t}


def slugify(name: str) -> str:
    return re.sub(r"^-+|-+$", "", re.sub(r"[^a-z0-9]+", "-", s(name).lower()))


def as_list(value: Any) -> list[str]:
    """Normalise a form value (str | list | None) into a list of non-empty trimmed strings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [s(v) for v in value if s(v)]
    return [s(value)] if s(value) else []


def safe_next(target: str | None, default: str) -> str:
    """Only allow same-site relative redirects (prevents open redirects)."""
    t = s(target)
    if t.startswith("/") and not t.startswith("//") and "\\" not in t:
        return t
    return default
