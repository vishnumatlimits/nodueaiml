"""Jinja2 environment, flash messages, navigation and the shared `render()` helper."""
from __future__ import annotations

from hashlib import sha256
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from ..constants import ROLE_HOD
from .config import get_settings
from .security import csrf_token, current_user

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_VERSION = sha256(
    (BASE_DIR / "static" / "css" / "app.css").read_bytes()
    + (BASE_DIR / "static" / "js" / "app.js").read_bytes()
).hexdigest()[:12]
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
def _json_default(value):
    """Mongo values (ObjectId, datetime) that plain json cannot encode."""
    return value.isoformat() if isinstance(value, datetime) else str(value)


templates.env.policies["json.dumps_kwargs"] = {"sort_keys": True, "default": _json_default}


# --- filters ----------------------------------------------------------------------------
def _date(value: Any, fmt: str = "%d %b %Y") -> str:
    if isinstance(value, datetime):
        return value.strftime(fmt)
    return ""


def _status_class(status: str | None) -> str:
    st = (status or "").lower()
    if st == "approved":
        return "ok"
    if st.startswith("rejected") or st == "denied":
        return "bad"
    if st == "partially cleared":
        return "warn"
    return "pending"


templates.env.filters["date"] = _date
templates.env.filters["status_class"] = _status_class


# --- flash messages ---------------------------------------------------------------------
def flash(request: Request, message: str, level: str = "info") -> None:
    request.session.setdefault("_flash", []).append({"level": level, "message": message})


def pop_flashes(request: Request) -> list[dict]:
    return request.session.pop("_flash", [])


# --- navigation -------------------------------------------------------------------------
FACULTY_NAV = [
    ("Overview", "/faculty", "grid"),
    ("Subject approvals", "/faculty/subjects", "book"),
    ("Category-wise approvals", "/faculty/category-approvals", "list"),
    ("Mentor approvals", "/faculty/mentor-approvals", "users"),
    ("Objective approvals", "/faculty/objectives", "target"),
    ("My mentees", "/faculty/mentees", "user"),
    ("Profile", "/faculty/profile", "settings"),
]

HOD_NAV = [
    ("Workspace", [
        ("Analytics", "/hod", "grid"),
        ("My subject approvals", "/hod/approvals/subjects", "book"),
        ("Category-wise approvals", "/hod/approvals/categories", "list"),
        ("My mentee approvals", "/hod/approvals/mentees", "users"),
    ]),
    ("Student clearance", [
        ("Clearance by class", "/hod/clearance", "list"),
        ("HOD-approved students", "/hod/approved", "check"),
    ]),
    ("Administration", [
        ("Faculty", "/hod/manage/faculty", "user"),
        ("Students", "/hod/manage/students", "users"),
        ("Subjects & allotments", "/hod/manage/subjects", "book"),
        ("Mentors", "/hod/manage/mentors", "users"),
        ("Objective approvals", "/hod/manage/objectives", "target"),
        ("Verification categories", "/hod/manage/categories", "list"),
        ("Requests management", "/hod/manage/requests", "settings"),
    ]),
    ("Account", [("Profile", "/hod/profile", "settings")]),
]


def render(request: Request, name: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    user = current_user(request)
    cfg = get_settings()
    base = {
        "request": request,
        "user": user,
        "csrf_token": csrf_token(request),
        "flashes": pop_flashes(request),
        "app_name": cfg.app_name,
        "static_version": STATIC_VERSION,
        "path": request.url.path,
        "sso_enabled": cfg.sso_configured,
        "is_hod": bool(user and user.get("role") == ROLE_HOD),
        "faculty_nav": FACULTY_NAV,
        "hod_nav": HOD_NAV,
        "crumbs": [],
    }
    base.update(context)
    return templates.TemplateResponse(request, name, base, status_code=status_code)
