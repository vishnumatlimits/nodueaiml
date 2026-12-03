"""HOD administration: CRUD pages and form handlers (paths match the original Node routes)."""
from __future__ import annotations

from typing import Callable

from fastapi import APIRouter, Depends, Request

from .. import db
from ..core.security import AuthRequired, require_hod, verify_csrf
from ..core.templating import flash, render
from ..services import admin, background, csv_import
from ..services import auth as auth_service
from ..services.admin import Result
from ..utils import as_list, natural_key, s
from ._helpers import FormDep, go_next

router = APIRouter(prefix="/hod", dependencies=[Depends(verify_csrf), Depends(require_hod)])


def _crumbs(label: str) -> list:
    return [("HOD", "/hod"), ("Administration", None), (label, None)]


def _faculty_options() -> list[dict]:
    return sorted(db.faculties().find({}, {"password": 0}), key=lambda f: natural_key(f["facultyId"]))


def _done(request: Request, result: Result, form: dict, default: str):
    flash(request, result.message, result.level)
    return go_next(form, default)


def _upload(form: dict) -> bytes | None:
    up = form.get("csv")
    return up.file.read() if up is not None and hasattr(up, "file") else None


def _import(request: Request, form: dict, fn: Callable[[bytes], Result], default: str):
    data = _upload(form)
    if not data:
        return _done(request, admin.fail("Choose a CSV file to upload."), form, default)
    return _done(request, fn(data), form, default)


# --- faculty -------------------------------------------------------------------------------------------
@router.get("/manage/faculty")
def faculty_page(request: Request):
    return render(request, "hod/manage_faculty.html", crumbs=_crumbs("Faculty"), faculties=_faculty_options())


@router.post("/faculty")
def faculty_create(request: Request, form: FormDep):
    return _done(request, admin.save_faculty(form), form, "/hod/manage/faculty")


@router.post("/faculty/import")
def faculty_import(request: Request, form: FormDep):
    return _import(request, form, csv_import.import_faculty, "/hod/manage/faculty")


@router.post("/faculty/{faculty_id}/update")
def faculty_update(request: Request, faculty_id: str, form: FormDep):
    me = auth_service.current_faculty(request)
    return _done(request, admin.update_faculty(faculty_id, form, me and me["facultyId"]), form, "/hod/manage/faculty")


@router.post("/faculty/{faculty_id}/delete")
def faculty_delete(request: Request, faculty_id: str, form: FormDep):
    me = auth_service.current_faculty(request)
    return _done(request, admin.delete_faculty(faculty_id, me and me["facultyId"]), form, "/hod/manage/faculty")


# --- students ------------------------------------------------------------------------------------------
@router.get("/manage/students")
def students_page(request: Request):
    students = list(db.students().find().sort("rollNumber", 1))
    return render(request, "hod/manage_students.html", crumbs=_crumbs("Students"), students=students, faculties=_faculty_options())


@router.post("/students")
def student_create(request: Request, form: FormDep):
    return _done(request, admin.save_student(form), form, "/hod/manage/students")


@router.post("/students/import")
def student_import(request: Request, form: FormDep):
    return _import(request, form, csv_import.import_students, "/hod/manage/students")


@router.post("/students/{roll}/update")
def student_update(request: Request, roll: str, form: FormDep):
    return _done(request, admin.update_student(roll, form), form, "/hod/manage/students")


@router.post("/students/{roll}/delete")
def student_delete(request: Request, roll: str, form: FormDep):
    return _done(request, admin.delete_student(roll), form, "/hod/manage/students")


# --- subjects & allotments -----------------------------------------------------------------------------
@router.get("/manage/subjects")
def subjects_page(request: Request):
    subjects = sorted(db.subjects().find(), key=lambda x: (natural_key(x["subjectCode"]), natural_key(x.get("branch"))))
    allocs = list(db.allocations().find().sort([("studentRollNumber", 1), ("subjectCode", 1)]))
    names = {f["facultyId"]: f["name"] for f in _faculty_options()}
    return render(request, "hod/manage_subjects.html", crumbs=_crumbs("Subjects & allotments"), subjects=subjects,
                  allocations=allocs, faculties=_faculty_options(), faculty_names=names, tasks=background.summaries())


@router.post("/subjects")
def subject_create(request: Request, form: FormDep):
    return _done(request, admin.save_subject(form), form, "/hod/manage/subjects")


@router.post("/subjects/import")
def subject_import(request: Request, form: FormDep):
    return _import(request, form, csv_import.import_subjects, "/hod/manage/subjects")


@router.post("/subjects/{code}/update")
def subject_update(request: Request, code: str, form: FormDep):
    return _done(request, admin.update_subject(code, form), form, "/hod/manage/subjects")


@router.post("/subjects/{code}/delete")
def subject_delete(request: Request, code: str, form: FormDep):
    return _done(request, admin.delete_subject(code, s(form.get("originalBranch"))), form, "/hod/manage/subjects")


@router.post("/student-subject-allocations")
def allocation_create(request: Request, form: FormDep):
    raw = s(form.get("rollNumbers") or form.get("rollNumber"))
    rolls = [r.strip() for r in raw.replace(",", "\n").splitlines() if r.strip()]
    return _done(request, admin.allocate_students(form, rolls), form, "/hod/manage/subjects")


@router.post("/student-subject-allocations/bulk-section")
def allocation_section(request: Request, form: FormDep):
    return _done(request, admin.allocate_section(form), form, "/hod/manage/subjects")


@router.post("/student-subject-allocations/csv")
def allocation_csv(request: Request, form: FormDep):
    return _import(request, form, lambda data: csv_import.import_allotments(data, form), "/hod/manage/subjects")


@router.post("/student-subject-allocations/{allocation_id}/delete")
def allocation_delete(request: Request, allocation_id: str, form: FormDep):
    return _done(request, admin.delete_allocation(allocation_id), form, "/hod/manage/subjects")


# --- mentors ---------------------------------------------------------------------------------------------
@router.get("/manage/mentors")
def mentors_page(request: Request):
    return render(request, "hod/manage_mentors.html", crumbs=_crumbs("Mentors"), faculties=_faculty_options(),
                  mentor_subjects=list(db.mentor_subjects().find().sort("code", 1)))


@router.post("/mentors/assign")
def mentors_assign(request: Request, form: FormDep):
    rolls = [r.strip() for r in s(form.get("rollNumbers")).replace("\n", ",").split(",") if r.strip()]
    return _done(request, admin.assign_mentors(form.get("mentorFacultyId", ""), rolls, form.get("mentorNotes", "")),
                 form, "/hod/manage/mentors")


@router.post("/mentor-subjects")
def mentor_subject_create(request: Request, form: FormDep):
    return _done(request, admin.save_mentor_subject(form.get("name", ""), as_list(form.get("years"))), form, "/hod/manage/mentors")


@router.post("/mentor-subjects/{ms_id}/update")
def mentor_subject_update(request: Request, ms_id: str, form: FormDep):
    return _done(request, admin.update_mentor_subject(ms_id, form.get("name", "")), form, "/hod/manage/mentors")


@router.post("/mentor-subjects/{ms_id}/delete")
def mentor_subject_delete(request: Request, ms_id: str, form: FormDep):
    return _done(request, admin.delete_mentor_subject(ms_id), form, "/hod/manage/mentors")


# --- objective approvals ---------------------------------------------------------------------------------
@router.get("/manage/objectives")
def objectives_page(request: Request):
    names = {f["facultyId"]: f["name"] for f in _faculty_options()}
    return render(request, "hod/manage_objectives.html", crumbs=_crumbs("Objective approvals"), faculties=_faculty_options(),
                  faculty_names=names, objectives=list(db.objective_approvals().find().sort("createdAt", 1)))


@router.post("/objective-approvals")
def objective_create(request: Request, form: FormDep):
    return _done(request, admin.save_objective(form.get("name", ""), form.get("facultyId", ""), as_list(form.get("years"))),
                 form, "/hod/manage/objectives")


@router.post("/objective-approvals/{obj_id}/update")
def objective_update(request: Request, obj_id: str, form: FormDep):
    years = as_list(form.get("years")) if "years" in form else None
    return _done(request, admin.update_objective(obj_id, form.get("name", ""), form.get("facultyId", ""), years),
                 form, "/hod/manage/objectives")


@router.post("/objective-approvals/{obj_id}/delete")
def objective_delete(request: Request, obj_id: str, form: FormDep):
    return _done(request, admin.delete_objective(obj_id), form, "/hod/manage/objectives")
