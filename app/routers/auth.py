"""Login, Microsoft SSO and logout."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request

from ..core.rate_limit import login_rate_limit, sso_rate_limit
from ..core.logging import log
from ..core.security import current_user, verify_csrf
from ..core.config import get_settings
from ..core.templating import render
from ..services import auth as svc
from ..utils import s
from ._helpers import go

router = APIRouter(dependencies=[Depends(verify_csrf)])


def _login_page(request: Request, error: str | None = None, status_code: int = 200):
    return render(request, "auth/login.html", error=error, status_code=status_code,
                  crumbs=[("Home", "/"), ("Staff login", None)])


@router.get("/login")
def login_form(request: Request):
    target = svc.landing_for(current_user(request))
    return go(target) if target else _login_page(request)


@router.post("/login", dependencies=[Depends(login_rate_limit)])
def login(request: Request, staff_id: str = Form("", alias="staffId"), password: str = Form("")):
    staff_id, password = s(staff_id), s(password)
    if not staff_id or not password:
        return _login_page(request, "Staff ID and password are required.", 400)
    faculty = svc.authenticate(staff_id, password)
    if not faculty:
        log.info("Failed login for %s", staff_id)
        return _login_page(request, "Invalid staff credentials.", 401)
    return go(svc.start_session(request, faculty))


@router.get("/auth/microsoft")
def microsoft_start(request: Request):
    if not get_settings().sso_configured:
        return _login_page(request, "Microsoft SSO is not configured. Contact administrator.", 500)
    try:
        return go(svc.sso_login_url(request))
    except Exception:  # noqa: BLE001
        log.exception("Failed to start Microsoft SSO")
        return _login_page(request, "Could not start Microsoft sign-in. Please try again.", 500)


@router.get("/auth/microsoft/callback", dependencies=[Depends(sso_rate_limit)])
def microsoft_callback(request: Request, code: str = "", state: str = ""):
    if not get_settings().sso_configured:
        return _login_page(request, "Microsoft SSO is not configured. Contact administrator.", 500)
    try:
        faculty, email = svc.sso_complete(request, code, state)
    except svc.SsoError as exc:
        return _login_page(request, exc.message, exc.status)
    except Exception:  # noqa: BLE001
        log.exception("Microsoft SSO callback failed")
        return _login_page(request, "Microsoft sign-in failed. Please try again.", 500)
    return go(svc.start_session(request, faculty, email))


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return go("/login")
