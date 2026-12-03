"""Passwords, CSRF protection and role-based access control."""
from __future__ import annotations

import hmac
import secrets
from typing import Callable

import bcrypt
from fastapi import HTTPException, Request

from ..constants import ROLE_FACULTY, ROLE_HOD


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("utf-8")


def verify_password(password: str, hashed: str | None) -> bool:
    if not hashed:
        return False
    try:  # bcryptjs ($2a$) hashes from the Node app verify fine
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


# --- CSRF (synchroniser token kept in the signed session) ---------------------------------
def csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


async def verify_csrf(request: Request) -> None:
    """Router-level dependency: every state-changing request must carry the session's token."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = request.session.get("csrf", "")
    supplied = request.headers.get("x-csrf-token", "")
    if not supplied:
        ctype = request.headers.get("content-type", "")
        if ctype.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form()
            supplied = str(form.get("csrf_token", ""))
    if not expected or not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token. Reload the page and try again.")


# --- Auth -----------------------------------------------------------------------------------
class AuthRequired(Exception):
    def __init__(self, wants_json: bool = False):
        self.wants_json = wants_json


def _wants_json(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return (request.url.path.startswith("/api/") or "application/json" in accept
            or request.headers.get("x-requested-with") == "fetch")


def current_user(request: Request) -> dict | None:
    return request.session.get("user")


def require_roles(*roles: str) -> Callable[[Request], dict]:
    def dependency(request: Request) -> dict:
        user = current_user(request)
        if not user or user.get("role") not in roles:
            raise AuthRequired(wants_json=_wants_json(request))
        return user
    return dependency


require_staff = require_roles(ROLE_FACULTY, ROLE_HOD)
require_hod = require_roles(ROLE_HOD)


class RedirectTo(Exception):
    """Raise from a dependency to short-circuit with a redirect."""
    def __init__(self, url: str):
        self.url = url
