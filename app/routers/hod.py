"""HOD console: analytics, own approvals, student clearance, and approval actions."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from .. import db
from ..core.security import AuthRequired, require_hod, verify_csrf
from ..core.templating import flash, render
from ..services import admin, approvals, background, csv_import, sync
from ..services import auth as auth_service
from ..services.domain import enabled_request_filter
from ..services import workspace as ws
from ..services.student_status import build_student_status
from ..utils import s
from ._helpers import FormDep, JsonDep, go, go_next, jerr, wants_json

router = APIRouter(prefix="/hod", dependencies=[Depends(verify_csrf)])
api_router = APIRouter(prefix="/api/hod")


def _me(request: Request) -> dict:
    me = auth_service.current_faculty(request)
    if not me:
        request.session.clear()
        raise AuthRequired()
    return me


def _page(request: Request, template: str, crumbs: list, **ctx):
    return render(request, template, crumbs=[("HOD", "/hod"), *crumbs], **ctx)


# --- pages -----------------------------------------------------------------------------------------
@router.get("")
def analytics(request: Request, _: dict = Depends(require_hod)):
    return _page(request, "hod/analytics.html", [("Analytics", None)], analytics=ws.hod_analytics())


@router.get("/approvals/subjects")
def my_subjects(request: Request, _: dict = Depends(require_hod)):
    return _page(request, "hod/my_subjects.html", [("My subject approvals", None)], groups=ws.hod_subject_groups(_me(request)))


@router.get("/approvals/subjects/{code}")
def my_subject_detail(request: Request, code: str, year: str = "", section: str = "",
                      _: dict = Depends(require_hod)):
    groups = [g for g in ws.hod_subject_groups(_me(request)) if g["subjectCode"] == code]
    if not groups:
        raise HTTPException(404, "Subject not found among your approvals.")
    return _page(request, "hod/my_subjects.html",
                 [("My subject approvals", "/hod/approvals/subjects"), (code, None)],
                 groups=groups, single=code, **ws.subject_category_view(groups[0], year, section))


@router.get("/approvals/categories")
def my_category_approvals(request: Request, _: dict = Depends(require_hod)):
    return _page(request, "faculty/category_approvals.html", [("Category-wise approvals", None)],
                 groups=ws.hod_category_groups(_me(request)), role="hod")


@router.get("/approvals/mentees")
def my_mentees(request: Request, _: dict = Depends(require_hod)):
    me = _me(request)
    sync.ensure_mentor_requests_for_faculty(me["facultyId"])  # safe: never resets existing approvals
    return _page(request, "hod/my_mentees.html", [("My mentee approvals", None)], groups=ws.hod_mentee_groups(me))


@router.get("/clearance")
def clearance(request: Request, roll: str = "", _: dict = Depends(require_hod)):
    if s(roll):  # the "search by roll number" box
        return go(f"/hod/clearance/{s(roll).upper()}")
    return _page(request, "hod/clearance.html", [("Clearance by class", None)], tree=ws.students_by_department())


@router.get("/clearance/category/{department}")
def clearance_department(request: Request, department: str, _: dict = Depends(require_hod)):
    selected = next((item for item in ws.students_by_department() if item["department"] == department), None)
    if not selected:
        raise HTTPException(404, "Department not found.")
    return _page(request, "hod/clearance_department.html",
                 [("Clearance by class", "/hod/clearance"), (department, None)], department=selected)


@router.get("/clearance/category/{department}/year/{year}")
def clearance_year(request: Request, department: str, year: str, _: dict = Depends(require_hod)):
    selected = next((item for item in ws.students_by_department() if item["department"] == department), None)
    year_data = next((item for item in selected["years"] if item["year"] == year), None) if selected else None
    if not selected or not year_data:
        raise HTTPException(404, "Department or year not found.")
    return _page(request, "hod/clearance_year.html",
                 [("Clearance by class", "/hod/clearance"),
                  (department, f"/hod/clearance/category/{quote(department, safe='')}"), (f"Year {year}", None)],
                 department=selected, year_data=year_data)


@router.get("/clearance/category/{department}/year/{year}/section/{section}")
def clearance_section(request: Request, department: str, year: str, section: str,
                      _: dict = Depends(require_hod)):
    selected = next((item for item in ws.students_by_department() if item["department"] == department), None)
    year_data = next((item for item in selected["years"] if item["year"] == year), None) if selected else None
    section_data = next((item for item in year_data["sections"] if item["section"] == section), None) if year_data else None
    if not selected or not year_data or not section_data:
        raise HTTPException(404, "Department, year, or section not found.")
    return _page(request, "hod/clearance_section.html",
                 [("Clearance by class", "/hod/clearance"),
                  (department, f"/hod/clearance/category/{quote(department, safe='')}"),
                  (f"Year {year}", f"/hod/clearance/category/{quote(department, safe='')}/year/{quote(year, safe='')}"),
                  (f"Section {section}", None)],
                 department=selected, year_data=year_data, section_data=section_data)


@router.get("/clearance/{roll}")
def clearance_detail(request: Request, roll: str, _: dict = Depends(require_hod)):
    data = ws.student_pending_approvals(roll)
    if not data:
        raise HTTPException(404, "Student not found.")
    return _page(request, "hod/clearance_detail.html",
                 [("Clearance by class", "/hod/clearance"), (data["student"]["rollNumber"], None)],
                 data=data, status=build_student_status(roll))


@router.get("/approved")
def approved(request: Request, _: dict = Depends(require_hod)):
    return _page(request, "hod/approved.html", [("HOD-approved students", None)], items=ws.force_approved_items())


@router.get("/profile")
def profile(request: Request, _: dict = Depends(require_hod)):
    return _page(request, "hod/profile.html", [("Profile", None)], me=_me(request), action="/hod/profile")


@router.post("/profile")
def profile_update(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    me = _me(request)
    result = admin.update_profile(me["facultyId"], form)
    if result.ok:
        updated = db.faculties().find_one({"facultyId": s(form.get("facultyId")) or me["facultyId"]})
        auth_service.refresh_session_identity(request, updated or me)
    flash(request, result.message, result.level)
    return go("/hod/profile")


@router.get("/background-tasks/status")
def task_status(_: dict = Depends(require_hod)):
    import time
    return {"tasks": background.summaries(), "timestamp": int(time.time() * 1000)}


# --- sample CSV downloads ---------------------------------------------------------------------------
def _csv(name: str, body: str) -> Response:
    return Response(body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/sample-subject-allocation-csv")
def sample_alloc(_: dict = Depends(require_hod)): return _csv("sample-subject-allocation.csv", csv_import.SAMPLE_SUBJECT_ALLOCATION)
@router.get("/sample-subjects-csv")
def sample_subjects(_: dict = Depends(require_hod)): return _csv("sample-subjects.csv", csv_import.SAMPLE_SUBJECTS)
@router.get("/sample-faculty-csv")
def sample_faculty(_: dict = Depends(require_hod)): return _csv("sample-faculty.csv", csv_import.SAMPLE_FACULTY)
@router.get("/sample-students-csv")
def sample_students(_: dict = Depends(require_hod)): return _csv("sample-students.csv", csv_import.SAMPLE_STUDENTS)


# --- approval actions ---------------------------------------------------------------------------------
def _load_editable(request: Request, request_id: str) -> dict:
    _id = db.oid(request_id)
    req = db.requests().find_one(enabled_request_filter({"_id": _id})) if _id else None
    if not req:
        raise HTTPException(404, "Request not found")
    if not approvals.hod_can_edit(req, _me(request)["facultyId"]):
        raise HTTPException(403, "Request not editable")
    return req


@router.post("/requests/approve-all-mentee")
def approve_all_mentees(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    count = approvals.hod_approve_all_mentees(_me(request)["facultyId"])
    flash(request, f"Approved {count} mentee request(s).", "success")
    return go_next(form, "/hod/approvals/mentees")


@router.post("/requests/force-approve")
def force_approve(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    raw = form.get("requestIds")
    ids = raw if isinstance(raw, list) else [x.strip() for x in s(raw).split(",") if x.strip()]
    if not ids:
        return jerr("No requests selected.") if wants_json(request) else _flash_back(request, form, "No requests selected.", "error")
    count = approvals.force_approve(ids)
    if wants_json(request):
        return {"ok": True, "message": "Selected requests force approved.", "updatedCount": count}
    return _flash_back(request, form, f"Force-approved {count} request(s).", "success")


def _flash_back(request: Request, form: dict, message: str, level: str):
    flash(request, message, level)
    return go_next(form, "/hod/clearance")


@router.post("/requests/{request_id}/autosave-status")
def autosave(request: Request, request_id: str, body: JsonDep, _: dict = Depends(require_hod)):
    req = _load_editable(request, request_id)
    fields = approvals.hod_transition(req, s(body.get("action")))
    if fields is None:
        return jerr("Invalid action")
    updated = approvals.update_request(request_id, fields)
    return {"ok": True, "id": request_id, "status": updated["status"]}


@router.post("/requests/{request_id}/{action}")
def act(request: Request, request_id: str, action: str, form: FormDep, _: dict = Depends(require_hod)):
    req = _load_editable(request, request_id)
    fields = approvals.hod_transition(req, action, s(form.get("note")) or None)
    if fields is None:
        raise HTTPException(400, "Invalid action")
    approvals.update_request(request_id, fields)
    flash(request, "Request updated.", "success")
    return go_next(form, "/hod/approvals/subjects")


@router.post("/students/{roll}/final-approve")
def final_approve(request: Request, roll: str, form: FormDep, user: dict = Depends(require_hod)):
    result = approvals.toggle_final_approval(roll, user.get("facultyId") or user.get("name") or "HOD")
    if result is None:
        return jerr("Student not found.", 404) if wants_json(request) else _flash_back(request, form, "Student not found.", "error")
    if wants_json(request):
        return {"ok": True, **result}
    return _flash_back(request, form, f"{s(roll).upper()}: HOD approval {'granted' if result['approved'] else 'withdrawn'}.", "success")


# --- maintenance (long jobs run in the background) ----------------------------------------------------
def _start(request: Request, key: str, form: dict, default: str):
    started = background.run(key, background.JOBS[key])
    label = dict(background.TASKS)[key]
    flash(request, f"“{label}” started in the background." if started else f"“{label}” is already running.",
          "success" if started else "info")
    return go_next(form, default)


@router.post("/requests/reset-all-default")
def reset_all(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _start(request, "hod-reset-all-default", form, "/hod/manage/subjects")


@router.post("/requests/generate-all")
def generate_all(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _start(request, "hod-generate-all-requests", form, "/hod/manage/subjects")


@router.post("/requests/generate-mentor-subjects")
def generate_mentor(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _start(request, "hod-generate-mentor-subjects", form, "/hod/manage/mentors")


@router.post("/requests/generate-objective-approvals")
def generate_objectives(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _start(request, "hod-generate-objective-approvals", form, "/hod/manage/objectives")


def _done(request: Request, result: admin.Result, form: dict, default: str):
    flash(request, result.message, result.level)
    return go_next(form, default)


@router.post("/requests/delete-all")
def delete_all(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _done(request, admin.delete_all_requests(), form, "/hod/manage/subjects")


@router.post("/requests/delete-mentor-subjects")
def delete_mentor(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _done(request, admin.delete_mentor_requests(), form, "/hod/manage/mentors")


@router.post("/requests/delete-objective-approvals")
def delete_objectives(request: Request, form: FormDep, _: dict = Depends(require_hod)):
    return _done(request, admin.delete_objective_requests(), form, "/hod/manage/objectives")


# --- JSON API (kept from the Node app) -----------------------------------------------------------------
@api_router.get("/student/{roll}/pending-approvals")
def api_pending(roll: str, _: dict = Depends(require_hod)):
    data = ws.student_pending_approvals(roll)
    if not data:
        return jerr("Student not found.", 404)
    data["student"]["hodApproval"]["approvedAt"] = (
        data["student"]["hodApproval"]["approvedAt"].isoformat() if data["student"]["hodApproval"]["approvedAt"] else None)
    return {"ok": True, **data}


@api_router.get("/force-approved")
def api_force_approved(_: dict = Depends(require_hod)):
    items = ws.force_approved_items()
    for it in items:
        it["approvedAt"] = it["approvedAt"].isoformat() if it["approvedAt"] else None
    return {"ok": True, "items": items}
