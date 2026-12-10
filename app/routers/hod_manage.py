"""HOD administration: CRUD pages and form handlers (paths match the original Node routes)."""
from __future__ import annotations

from typing import Callable

from fastapi import APIRouter, Depends, Request

from .. import db
from ..core.security import AuthRequired, require_hod, verify_csrf
from ..core.templating import flash, render
from ..services import admin, background, csv_import, sync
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


@router.get("/manage/requests")
def requests_management_page(request: Request):
    sync.ensure_legacy_category_subcategories()
    categories = db.with_ids(list(db.verification_categories().find().sort("createdAt", 1)))
    subcategories = db.with_ids(list(db.verification_subcategories().find().sort("createdAt", 1)))
    for category in categories:
        category["subcategories"] = [
            subcategory for subcategory in subcategories
            if subcategory.get("categoryCode") == category["code"]
        ]
    all_subjects = list(db.subjects().find().sort([("subjectCode", 1), ("branch", 1)]))
    years = sorted({s(subject.get("year")) for subject in all_subjects if s(subject.get("year"))}, key=natural_key)
    selected_year = s(request.query_params.get("year"))
    subjects = db.with_ids(
        [subject for subject in all_subjects if selected_year and s(subject.get("year")) == selected_year]
    )
    return render(
        request, "hod/manage_requests.html", crumbs=_crumbs("Requests management"),
        subjects=subjects, subject_years=years, selected_year=selected_year,
        mentor_subjects=db.with_ids(list(db.mentor_subjects().find().sort("createdAt", 1))),
        objectives=db.with_ids(list(db.objective_approvals().find().sort("createdAt", 1))),
        categories=categories,
    )


@router.post("/requests-management/{kind}/{record_id}")
def requests_management_toggle(request: Request, kind: str, record_id: str, form: FormDep):
    enabled_value = s(form.get("enabled"))
    if enabled_value not in {"true", "false"}:
        result = admin.fail("Select whether this request group should be enabled or disabled.")
    else:
        result = admin.set_requests_enabled(kind, record_id, enabled_value == "true")
    return _done(request, result, form, "/hod/manage/requests")


@router.get("/manage/categories")
def categories_page(request: Request):
    sync.ensure_legacy_category_subcategories()
    categories = db.with_ids(list(db.verification_categories().find().sort("createdAt", 1)))
    items = db.with_ids(list(db.verification_items().find().sort("createdAt", 1)))
    subcategories = db.with_ids(list(db.verification_subcategories().find().sort("createdAt", 1)))
    students = list(db.students().find({}, {"year": 1, "branch": 1, "section": 1}))
    branches = sorted({s(student.get("branch")) for student in students if s(student.get("branch"))}, key=natural_key)
    sections = sorted({s(student.get("section")) for student in students if s(student.get("section"))}, key=natural_key)
    for category in categories:
        category["subcategories"] = [subcategory for subcategory in subcategories
                                     if subcategory.get("categoryCode") == category["code"]]
        for subcategory in category["subcategories"]:
            subcategory["items"] = [item for item in items
                                    if item.get("subcategoryCode") == subcategory["code"]]
        # Backfill display data for pre-scope items; the sync service persists their legacy subcategory.
        for item in items:
            if item.get("categoryCode") != category["code"]:
                continue
            if not item.get("subcategoryCode"):
                item["subcategoryCode"] = f"{category['code']}-general"
            if not item.get("facultyAssignments") and item.get("assignmentMode") == "faculty" and item.get("facultyId"):
                mapped_years = {s(year).upper() for year in item.get("years", [])}
                item["facultyAssignments"] = [
                    {"year": s(student.get("year")).upper(), "branch": s(student.get("branch")),
                     "section": s(student.get("section")), "facultyId": item["facultyId"]}
                    for student in students
                    if s(student.get("year")).upper() in mapped_years
                    and s(student.get("branch")) and s(student.get("section"))
                ]
                unique_mappings = {}
                for mapping in item["facultyAssignments"]:
                    key = (mapping["year"], mapping["branch"].upper(), mapping["section"].upper())
                    unique_mappings[key] = mapping
                item["facultyAssignments"] = list(unique_mappings.values())
            if item.get("subcategoryCode") == f"{category['code']}-general" and not any(
                    subcategory["code"] == item["subcategoryCode"] for subcategory in category["subcategories"]):
                category["subcategories"].append({
                    "code": item["subcategoryCode"], "name": "General", "items": [],
                })
        for subcategory in category["subcategories"]:
            subcategory["items"] = [item for item in items
                                    if item.get("subcategoryCode") == subcategory["code"]]
    return render(request, "hod/manage_categories.html", crumbs=_crumbs("Verification categories"),
                  categories=categories, faculties=_faculty_options(), branches=branches, sections=sections)


@router.post("/verification-categories")
def category_create(request: Request, form: FormDep):
    return _done(request, admin.save_verification_category(form.get("name", "")), form, "/hod/manage/categories")


@router.post("/verification-categories/{category_id}/update")
def category_update(request: Request, category_id: str, form: FormDep):
    return _done(request, admin.update_verification_category(category_id, form.get("name", "")),
                 form, "/hod/manage/categories")


@router.post("/verification-categories/{category_id}/delete")
def category_delete(request: Request, category_id: str, form: FormDep):
    return _done(request, admin.delete_verification_category(category_id), form, "/hod/manage/categories")


@router.post("/verification-subcategories")
def verification_subcategory_create(request: Request, form: FormDep):
    return _done(request, admin.save_verification_subcategory(
        form.get("categoryCode", ""), form.get("name", "")), form, "/hod/manage/categories")


@router.post("/verification-subcategories/{subcategory_id}/update")
def verification_subcategory_update(request: Request, subcategory_id: str, form: FormDep):
    return _done(request, admin.update_verification_subcategory(
        subcategory_id, form.get("name", "")), form, "/hod/manage/categories")


@router.post("/verification-subcategories/{subcategory_id}/delete")
def verification_subcategory_delete(request: Request, subcategory_id: str, form: FormDep):
    return _done(request, admin.delete_verification_subcategory(subcategory_id), form, "/hod/manage/categories")


@router.post("/verification-items")
def verification_item_create(request: Request, form: FormDep):
    result = admin.save_verification_item(form.get("categoryCode", ""), form.get("subcategoryCode", ""),
                                          form.get("name", ""), form.get("assignmentMode", ""),
                                          form.get("assignmentFacultyIds"), form.get("assignmentYears"),
                                          form.get("assignmentBranches"), form.get("assignmentSections"),
                                          as_list(form.get("years")))
    return _done(request, result, form, "/hod/manage/categories")


@router.post("/verification-items/{item_id}/update")
def verification_item_update(request: Request, item_id: str, form: FormDep):
    result = admin.update_verification_item(item_id, form.get("categoryCode", ""), form.get("subcategoryCode", ""),
                                            form.get("name", ""), form.get("assignmentMode", ""),
                                            form.get("assignmentFacultyIds"), form.get("assignmentYears"),
                                            form.get("assignmentBranches"), form.get("assignmentSections"),
                                            as_list(form.get("years")))
    return _done(request, result, form, "/hod/manage/categories")


@router.post("/verification-items/{item_id}/delete")
def verification_item_delete(request: Request, item_id: str, form: FormDep):
    return _done(request, admin.delete_verification_item(item_id), form, "/hod/manage/categories")


@router.post("/verification-items/generate")
def verification_items_generate(request: Request, form: FormDep):
    sync.ensure_category_requests_for_all()
    return _done(request, admin.ok("Category verification requests have been generated."), form,
                 "/hod/manage/categories")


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
