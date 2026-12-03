"""Staff authentication: password login, Microsoft SSO and session handling."""
from __future__ import annotations

import secrets
from typing import Any

from fastapi import Request

from .. import db
from ..constants import ROLE_FACULTY
from ..core.config import get_settings
from ..core.logging import log
from ..core.security import verify_password
from ..utils import s

SCOPES = ["User.Read"]  # openid/profile/email are added automatically by MSAL


def authenticate(staff_id: str, password: str) -> dict | None:
    faculty = db.faculties().find_one({"facultyId": db.ci_exact(staff_id)})
    if faculty and verify_password(password, faculty.get("password")):
        return faculty
    return None


def start_session(request: Request, faculty: dict, email: str | None = None) -> str:
    """Create a fresh session (prevents session fixation) and return the landing URL."""
    request.session.clear()
    role = faculty.get("role") or ROLE_FACULTY
    user = {"name": faculty["name"], "facultyId": faculty["facultyId"], "role": role}
    if email:
        user["email"] = email
    request.session["user"] = user
    return "/hod" if role == "hod" else "/faculty"


def landing_for(user: dict | None) -> str | None:
    if not user:
        return None
    return "/hod" if user.get("role") == "hod" else "/faculty"


def current_faculty(request: Request) -> dict | None:
    user = request.session.get("user")
    if not user or not user.get("facultyId"):
        return None
    return db.faculties().find_one({"facultyId": user["facultyId"]})


def refresh_session_identity(request: Request, faculty: dict) -> None:
    user = dict(request.session.get("user") or {})
    user.update(name=faculty["name"], facultyId=faculty["facultyId"], role=faculty.get("role") or ROLE_FACULTY)
    request.session["user"] = user


# --- Microsoft SSO ---------------------------------------------------------------------------------
def _msal_app():
    import msal  # imported lazily: only needed when SSO is configured
    cfg = get_settings()
    return msal.ConfidentialClientApplication(
        cfg.ms_client_id.strip(), client_credential=cfg.ms_client_secret.strip(),
        authority=f"https://login.microsoftonline.com/{cfg.ms_tenant_id.strip()}")


def redirect_uri(request: Request) -> str:
    configured = get_settings().ms_redirect_uri.strip()
    if configured and "localhost" not in configured:
        return configured
    host = request.headers.get("host", "")
    return f"{request.url.scheme}://{host}/auth/microsoft/callback" if host else configured


def sso_login_url(request: Request) -> str:
    state = secrets.token_hex(16)
    request.session["ms_state"] = state
    return _msal_app().get_authorization_request_url(SCOPES, state=state, redirect_uri=redirect_uri(request),
                                                     prompt="select_account")


class SsoError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


def sso_complete(request: Request, code: str, state: str) -> tuple[dict, str]:
    expected = request.session.pop("ms_state", "")
    if not state or not expected or not secrets.compare_digest(state, expected):
        raise SsoError("Invalid SSO state. Please try signing in again.")
    if not code:
        raise SsoError("Microsoft sign-in failed. Authorization code missing.")
    result: dict[str, Any] = _msal_app().acquire_token_by_authorization_code(code, SCOPES, redirect_uri=redirect_uri(request))
    claims = result.get("id_token_claims") or {}
    if "error" in result and not claims:
        log.warning("SSO token error: %s", result.get("error_description", result.get("error")))
        raise SsoError("Microsoft sign-in failed. Please try again.", 500)
    email = next((s(claims.get(k)) for k in ("preferred_username", "email", "upn") if s(claims.get(k))), "")
    domain = get_settings().allowed_sso_domain.lower()
    if not email or not email.lower().endswith(f"@{domain}"):
        raise SsoError(f"Only @{domain} accounts are allowed.", 403)
    faculty = db.faculties().find_one({"facultyId": db.ci_exact(email.split("@")[0])})
    if not faculty:
        raise SsoError("No staff account found for this Microsoft email prefix.", 403)
    return faculty, email
