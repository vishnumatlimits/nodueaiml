"""Public pages: landing, student status lookup (no login), health check."""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, Response

from .. import db
from ..core.security import current_user
from ..core.templating import render
from ..services import auth as auth_service
from ..services.student_status import build_student_status, jsonable
from ..utils import s
from ._helpers import JsonDep, go

router = APIRouter()


@router.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@router.get("/healthz", include_in_schema=False)
def healthz():
    db.get_db().command("ping")
    return {"status": "ok"}


@router.get("/")
def home(request: Request, error: str | None = None):
    target = auth_service.landing_for(current_user(request))
    if target:
        return go(target)
    return render(request, "public/home.html", search_error=error)


@router.get("/status")
def status_lookup(request: Request, roll: str = ""):
    roll = s(roll).upper()
    return go(f"/status/{roll}") if roll else render(request, "public/home.html", search_error="Roll number is required to search.", status_code=400)


@router.post("/student/search", include_in_schema=False)  # legacy form target from the Node app
def legacy_search(roll_number: str = Form("", alias="rollNumber")):
    roll = s(roll_number).upper()
    return go(f"/status/{roll}") if roll else go("/")


@router.get("/status/{roll}")
def status_page(request: Request, roll: str):
    data = build_student_status(roll)
    if not data:
        return render(request, "public/home.html", search_error=f"No student found for roll number “{s(roll).upper()}”.",
                      status_code=404)
    return render(request, "public/status.html", data=data,
                  crumbs=[("Home", "/"), ("No-due status", None), (data["rollNumber"], None)])


@router.get("/api/status/{roll}")
def status_api(roll: str):
    data = build_student_status(roll)
    if not data:
        return JSONResponse({"error": "Student not found."}, status_code=404)
    return jsonable(data)


@router.post("/api/student/search-status", include_in_schema=False)  # legacy polling endpoint
def legacy_status_api(body: JsonDep):
    return status_api(str(body.get("rollNumber") or ""))
