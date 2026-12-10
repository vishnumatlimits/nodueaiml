"""Faculty workspace: pages (real URLs) and approval actions."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from .. import db
from ..constants import ROLE_HOD
from ..core.security import AuthRequired, RedirectTo, require_staff, verify_csrf
from ..core.templating import flash, render
from ..services import admin, approvals
from ..services import auth as auth_service
from ..services.domain import enabled_request_filter
from ..services.workspace import FacultyWorkspace, subject_category_view
from ..utils import s
from ._helpers import AssignDep, FormDep, JsonDep, go, go_next, jerr, wants_json

router = APIRouter(prefix="/faculty", dependencies=[Depends(verify_csrf)])


def staff_page_user(user: dict = Depends(require_staff)) -> dict:
    if user["role"] == ROLE_HOD:  # HODs work from their own console
        raise RedirectTo("/hod")
    return user


def _workspace(request: Request) -> FacultyWorkspace:
    me = auth_service.current_faculty(request)
    if not me:
        request.session.clear()
        raise AuthRequired()
    return FacultyWorkspace(me)


def _page(request: Request, ws: FacultyWorkspace, template: str, crumbs: list, **ctx):
    return render(request, template, me=ws.me, nav_subjects=ws.sidebar_subjects,
                  crumbs=[("Faculty", "/faculty"), *crumbs], **ctx)


# --- pages -----------------------------------------------------------------------------------------
@router.get("")
def overview(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    pending = [r for r in ws.parts["general"] if r.get("status") == "Pending Faculty"]
    return _page(request, ws, "faculty/overview.html", [("Overview", None)], analytics=ws.analytics, pending=pending)


@router.get("/subjects")
def subjects(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/subjects.html", [("Subject approvals", None)],
                 groups=ws.subject_groups, single=None, year_options=[], section_options=[],
                 selected_year="", selected_section="", selected_group=None)


@router.get("/subjects/{code}")
def subject_detail(request: Request, code: str, year: str = "", section: str = "",
                   _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    groups = [g for g in ws.subject_groups if g["subjectCode"] == code]
    if not groups:
        raise HTTPException(404, "Subject not found among your approvals.")
    return _page(request, ws, "faculty/subjects.html",
                 [("Subject approvals", "/faculty/subjects"), (code, None)], groups=groups, single=code,
                 **subject_category_view(groups[0], year, section))


@router.get("/mentor-approvals")
def mentor_approvals(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/mentor_approvals.html", [("Mentor approvals", None)], groups=ws.mentor_groups)


@router.get("/objectives")
def objectives(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/objectives.html", [("Objective approvals", None)], groups=ws.objective_groups)


@router.get("/category-approvals")
def category_approvals(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/category_approvals.html",
                 [("Category-wise approvals", None)], groups=ws.category_groups, role="faculty")


@router.get("/mentees")
def mentees(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/mentees.html", [("My mentees", None)], mentees=ws.mentees, rows=ws.mentor_rows)


@router.get("/profile")
def profile(request: Request, _: dict = Depends(staff_page_user)):
    ws = _workspace(request)
    return _page(request, ws, "faculty/profile.html", [("Profile", None)], action="/faculty/profile")


@router.post("/profile")
def profile_update(request: Request, form: FormDep, _: dict = Depends(staff_page_user)):
    me = auth_service.current_faculty(request)
    if not me:
        raise AuthRequired()
    result = admin.update_profile(me["facultyId"], form)
    if result.ok:
        auth_service.refresh_session_identity(request, db.faculties().find_one({"facultyId": s(form.get("facultyId")) or me["facultyId"]}) or me)
    flash(request, result.message, result.level)
    return go("/faculty/profile")


@router.get("/analytics/status")
def analytics_status(request: Request, _: dict = Depends(require_staff)):
    me = auth_service.current_faculty(request)
    if not me:
        return jerr("Profile not found. Please log in again.", 404)
    return {"analytics": FacultyWorkspace(me).analytics}


# --- actions --------------------------------------------------------------------------------------
def _can_touch(req: dict, user: dict) -> bool:
    """Faculty may only act on their own requests (or legacy unassigned ones); HODs may act on any."""
    return user["role"] == ROLE_HOD or req.get("facultyId") in (None, "", user["facultyId"])


def _load_owned(request_id: str, user: dict) -> dict:
    _id = db.oid(request_id)
    req = db.requests().find_one(enabled_request_filter({"_id": _id})) if _id else None
    if not req:
        raise HTTPException(404, "Request not found")
    if not _can_touch(req, user):
        raise HTTPException(403, "This request is assigned to another faculty member.")
    return req


def _home(user: dict, panel: str = "") -> str:
    return "/hod/approvals/subjects" if user["role"] == ROLE_HOD else (panel or "/faculty/subjects")


@router.post("/requests/bulk-assignments")
def bulk_assignments(request: Request, payload: AssignDep, user: dict = Depends(require_staff)):
    assignments = payload.get("assignments") or {}
    if not isinstance(assignments, dict):
        return jerr("Invalid payload")
    ids = db.oids(assignments.keys())
    owned = {str(r["_id"]) for r in db.requests().find(
        enabled_request_filter({"_id": {"$in": ids}}), {"facultyId": 1}) if _can_touch(r, user)}
    saved = approvals.bulk_assignments({k: v for k, v in assignments.items() if k in owned})
    if wants_json(request) or request.headers.get("content-type", "").startswith("application/json"):
        return {"ok": True, "saved": saved}
    flash(request, f"Saved {saved} record(s).", "success")
    return go_next(payload, _home(user))


@router.post("/requests/approve-all")
def approve_all(request: Request, form: FormDep, user: dict = Depends(require_staff)):
    me = auth_service.current_faculty(request)
    if not me:
        raise AuthRequired()
    scope, action = s(form.get("scope")), s(form.get("bulkAction")) or "approve"
    count = approvals.faculty_bulk(me["facultyId"], scope, action, s(form.get("subjectCode")),
                                   s(form.get("objectiveCode")), s(form.get("categoryCode")))
    if wants_json(request):
        return {"ok": True, "scope": scope, "bulkAction": action, "updatedCount": count}
    flash(request, f"{'Revoked' if action == 'revoke' else 'Approved'} {count} request(s).", "success")
    return go_next(form, _home(user))


@router.post("/requests/{request_id}/assignments")
def set_assignments(request: Request, request_id: str, form: FormDep, user: dict = Depends(require_staff)):
    _load_owned(request_id, user)
    fields = approvals.assignment_fields("assignment1" in form, "assignment2" in form, form.get("facultyNote", ""))
    approvals.update_request(request_id, fields)
    if wants_json(request):
        return {"ok": True, "status": fields["status"]}
    return go_next(form, _home(user))


@router.post("/requests/{request_id}/autosave-status")
def autosave_status(request_id: str, body: JsonDep, user: dict = Depends(require_staff)):
    req = _load_owned(request_id, user)
    fields = approvals.faculty_transition(req, s(body.get("action")))
    if fields is None:
        return jerr("Invalid action")
    updated = approvals.update_request(request_id, fields)
    return {"ok": True, "id": request_id, "status": updated["status"]}


@router.post("/requests/{request_id}/{action}")
def act(request: Request, request_id: str, action: str, form: FormDep, user: dict = Depends(require_staff)):
    req = _load_owned(request_id, user)
    fields = approvals.faculty_transition(req, action, s(form.get("note")) or None)
    if fields is None:
        raise HTTPException(400, "Invalid action")
    approvals.update_request(request_id, fields)
    flash(request, "Request updated.", "success")
    return go_next(form, _home(user))
