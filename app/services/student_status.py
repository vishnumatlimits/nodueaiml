"""Public student status lookup (subjects + mentor + objective approvals).

The Node app duplicated this logic in two routes (page + polling API); here it lives once.
"""
from __future__ import annotations

from typing import Any

from .. import db
from ..constants import APPROVED, CATEGORY_PREFIX, MENTOR_PREFIX, OBJECTIVE_PREFIX, PENDING_FACULTY
from ..core.logging import log
from ..utils import is_student_in_years, normalize_year_token, s, upper
from .domain import enabled_request_filter, pick_best_mentor_request


def find_student(roll: str) -> dict | None:
    roll = s(roll)
    return db.students().find_one({"rollNumber": db.ci_exact(roll)}) if roll else None


def _student_subjects(student: dict) -> list[dict]:
    flt: dict = {"year": student.get("year") or None, "semester": student.get("semester") or None}
    if student.get("branch"):
        flt["$or"] = [{"branch": student["branch"]}, {"branches": student["branch"]}]
    return [subject for subject in db.subjects().find(flt).sort("subjectCode", 1)
            if subject.get("requestsEnabled") is not False]


def _subject_assignments(student: dict, subjects: list[dict]) -> dict[str, tuple[str | None, bool, bool]]:
    if not subjects:
        return {}
    codes = [x["subjectCode"] for x in subjects]
    allocs = list(db.allocations().find({"subjectCode": {"$in": codes}}))

    by_subject: dict[str, list[dict]] = {}
    for a in allocs:
        by_subject.setdefault(upper(a.get("subjectCode")), []).append(a)
    roll, st_branch = upper(student.get("rollNumber")), upper(student.get("branch"))

    def matches_class(a: dict, sub: dict) -> bool:
        a_branch = upper(a.get("branch"))
        offering = [upper(b) for b in ((sub.get("branches") or []) or ([sub["branch"]] if sub.get("branch") else []))]
        if a_branch and st_branch and a_branch != st_branch:
            return False
        if offering and st_branch and st_branch not in offering:
            return False
        if a.get("year") and student.get("year") and normalize_year_token(a["year"]) != normalize_year_token(student["year"]):
            return False
        if a.get("semester") and student.get("semester") and upper(a["semester"]) != upper(student["semester"]):
            return False
        return True

    assignments = {}
    for sub in subjects:
        code = upper(sub["subjectCode"])
        sub_allocs = [a for a in by_subject.get(code, []) if matches_class(a, sub)]
        partial = bool(sub_allocs)
        mine = next((a for a in sub_allocs if upper(a.get("studentRollNumber")) == roll), None)
        sect = next((x for x in (sub.get("sectionFaculty") or []) if upper(x.get("section")) == upper(student.get("section"))), None)
        default_fid = next((s(i) for i in (sub.get("facultyIds") or []) if s(i)), None)
        assigned = ((mine or {}).get("facultyId") or None) if partial else ((sect or {}).get("facultyId") or default_fid)
        allocated = bool(mine) if partial else bool(assigned)
        assignments[code] = (assigned, allocated, partial)
    return assignments


def subject_faculty_assignments(student: dict) -> dict[str, str | None]:
    """Return each subject's current faculty assignment for this student's class."""
    return {code: faculty_id for code, (faculty_id, _, _) in _subject_assignments(
        student, _student_subjects(student)).items()}


def _subject_statuses(student: dict, subjects: list[dict], reqs: list[dict]) -> list[dict]:
    if not subjects:
        return []
    assignments = _subject_assignments(student, subjects)
    fac_ids = {r.get("facultyId") for r in reqs} | {fid for fid, _, _ in assignments.values()}
    fac_ids.discard(None); fac_ids.discard("")
    names = {f["facultyId"]: f["name"] for f in db.faculties().find({"facultyId": {"$in": list(fac_ids)}})}
    req_by_subject = {upper(r.get("subjectCode")): r for r in reqs}

    out = []
    for sub in subjects:
        code = upper(sub["subjectCode"])
        assigned, allocated, partial = assignments[code]
        req = req_by_subject.get(code)
        has_req = bool(allocated and assigned and req)
        label = ""
        if not allocated:
            label = "Not allotted" if partial else "Faculty not assigned"
        elif not assigned:
            label = "Faculty not assigned"
        elif not has_req:
            label = "Approval not generated"
        if assigned:  # subjects with no faculty are hidden from the student view (as in the original)
            out.append({"subjectCode": sub["subjectCode"], "subjectName": sub["subjectName"], "isAllocated": allocated,
                        "hasRequest": has_req, "requestLabel": label,
                        "assignment1": has_req and bool(req.get("assignment1")),
                        "assignment2": has_req and bool(req.get("assignment2")),
                        "facultyName": names.get(assigned, assigned),
                        "facultyNote": (req.get("facultyNote") or "") if has_req else ""})
    return out


def _mentor_info(student: dict) -> dict | None:
    applicable = [m for m in db.mentor_subjects().find().sort("code", 1)
                  if m.get("requestsEnabled") is not False and is_student_in_years(student.get("year"), m.get("years"))]
    if not applicable:
        return None
    codes = [f"{MENTOR_PREFIX}{m['code']}" for m in applicable]
    rows = list(db.requests().find(enabled_request_filter(
        {"rollNumber": student["rollNumber"], "subjectCode": {"$in": codes}})))
    if not rows:
        return None
    by_code: dict[str, list[dict]] = {}
    for r in rows:
        by_code.setdefault(r.get("subjectCode") or "", []).append(r)
    best = {code: pick_best_mentor_request(v) for code, v in by_code.items()}
    first = pick_best_mentor_request(rows)
    mentor_id = (first or {}).get("facultyId") or student.get("mentorFacultyId")
    mentor = db.faculties().find_one({"facultyId": mentor_id}) if mentor_id else None
    objectives = []
    for code, r in best.items():
        ms = next((m for m in applicable if f"{MENTOR_PREFIX}{m['code']}" == code), None)
        status = r.get("status") or PENDING_FACULTY
        objectives.append({"code": ms["code"] if ms else code, "name": r.get("subjectName") or (ms or {}).get("name") or code,
                           "status": status, "approved": status == APPROVED or bool(r.get("assignment1") and r.get("assignment2")),
                           "facultyNote": r.get("facultyNote") or ""})
    overall = PENDING_FACULTY
    if objectives and all(o["approved"] for o in objectives):
        overall = APPROVED
    elif any(o["status"].startswith("Rejected") for o in objectives):
        overall = "Rejected by Faculty"
    return {"mentorFacultyId": mentor_id, "mentorName": mentor["name"] if mentor else None,
            "facultyNote": (first or {}).get("facultyNote") or "", "status": overall, "objectives": objectives}


def _objective_info(student: dict) -> dict | None:
    applicable = [o for o in db.objective_approvals().find().sort("createdAt", 1) if is_student_in_years(student.get("year"), o.get("years"))]
    if not applicable:
        return None
    applicable = [objective for objective in applicable if objective.get("requestsEnabled") is not False]
    if not applicable:
        return None
    codes = [f"{OBJECTIVE_PREFIX}{o['code']}" for o in applicable]
    reqs = {r["subjectCode"]: r for r in db.requests().find(enabled_request_filter(
        {"rollNumber": student["rollNumber"], "subjectCode": {"$in": codes}}))}
    names = {f["facultyId"]: f["name"] for f in db.faculties().find({"facultyId": {"$in": [o["facultyId"] for o in applicable]}})}
    view = []
    for o in applicable:
        r = reqs.get(f"{OBJECTIVE_PREFIX}{o['code']}")
        status = (r or {}).get("status") or PENDING_FACULTY
        view.append({"code": o["code"], "name": o["name"], "facultyId": o["facultyId"], "facultyName": names.get(o["facultyId"]),
                     "status": status, "approved": status == APPROVED or bool(r and r.get("assignment1")),
                     "facultyNote": (r or {}).get("facultyNote") or ""})
    return {"status": APPROVED if all(v["approved"] for v in view) else PENDING_FACULTY, "objectives": view}


def _category_info(student: dict) -> list[dict]:
    requests = list(db.requests().find(enabled_request_filter({
        "rollNumber": student["rollNumber"],
        "subjectCode": {"$regex": f"^{CATEGORY_PREFIX}"},
    })))
    categories = [category for category in db.verification_categories().find().sort(
        [("createdAt", 1), ("_id", 1)]) if category.get("requestsEnabled") is not False]
    subcategories = [subcategory for subcategory in db.verification_subcategories().find().sort(
        [("createdAt", 1), ("_id", 1)]) if subcategory.get("requestsEnabled") is not False]
    verification_items = [item for item in db.verification_items().find().sort(
        [("createdAt", 1), ("_id", 1)]) if item.get("requestsEnabled") is not False]
    category_order = {category["code"]: index for index, category in enumerate(categories, 1)}
    subcategory_order: dict[str, dict[str, int]] = {}
    for subcategory in subcategories:
        order = subcategory_order.setdefault(subcategory.get("categoryCode", ""), {})
        order[subcategory["code"]] = len(order) + 1
    item_order: dict[str, dict[str, int]] = {}
    item_codes = {}
    for item in verification_items:
        code = item.get("code")
        subcategory_code = item.get("subcategoryCode", "")
        order = item_order.setdefault(subcategory_code, {})
        order[code] = len(order) + 1
        item_codes[code] = item
    faculty_ids = list({s(row.get("facultyId")) for row in requests if s(row.get("facultyId"))})
    faculty_names = {
        faculty["facultyId"]: faculty.get("name") or faculty["facultyId"]
        for faculty in db.faculties().find({"facultyId": {"$in": faculty_ids}})
    }
    grouped: dict[str, dict] = {}
    for row in requests:
        category_code = row.get("categoryCode") or "other"
        category = grouped.setdefault(category_code, {
            "code": category_code,
            "serial": category_order.get(category_code, len(grouped) + 1),
            "name": row.get("categoryName") or "Verification",
            "subcategories": {},
        })
        subcategory_code = row.get("subcategoryCode") or "general"
        subcategory = category["subcategories"].setdefault(subcategory_code, {
            "code": subcategory_code,
            "serial": (
                f"{category['serial']}."
                f"{subcategory_order.get(category_code, {}).get(subcategory_code, len(category['subcategories']) + 1)}"
            ),
            "name": row.get("subcategoryName") or "General",
            "items": [],
        })
        item_code = row.get("verificationItemCode")
        subcategory["items"].append({
            "code": item_code,
            "serial": (
                f"{subcategory['serial']}."
                f"{item_order.get(subcategory_code, {}).get(item_code, len(subcategory['items']) + 1)}"
            ),
            "name": row.get("subjectName") or "Verification item",
            "status": row.get("status") or PENDING_FACULTY,
            "facultyNote": row.get("facultyNote") or "",
            "assignmentMode": row.get("assignmentMode") or "faculty",
            "facultyName": faculty_names.get(row.get("facultyId"), row.get("facultyId") or "Not assigned"),
        })
    for category in grouped.values():
        category["subcategories"] = sorted(
            category["subcategories"].values(),
            key=lambda subcategory: subcategory_order.get(category["code"], {}).get(
                subcategory["code"], len(subcategory_order.get(category["code"], {})) + 1),
        )
        for subcategory in category["subcategories"]:
            subcategory["items"].sort(
                key=lambda verification: item_order.get(subcategory["code"], {}).get(
                    verification["code"], len(subcategory["items"]) + 1)
            )
    return sorted(grouped.values(), key=lambda category: category["serial"])


def build_student_status(roll: str) -> dict[str, Any] | None:
    student = find_student(roll)
    if not student:
        return None
    subjects = _student_subjects(student)
    reqs = list(db.requests().find(enabled_request_filter({
        "rollNumber": student["rollNumber"],
        "subjectCode": {"$in": [x["subjectCode"] for x in subjects]},
    })))
    try:
        mentor = _mentor_info(student)
        objective = _objective_info(student)
        categories = _category_info(student)
    except Exception:  # noqa: BLE001
        log.exception("Failed to load mentor/objective info")
        mentor = objective = None
        categories = []
    hod = student.get("hodApproval") or {}
    public_student = {k: student.get(k) for k in ("rollNumber", "name", "branch", "department", "year", "section", "semester")}
    public_student["hodApproval"] = {"approved": bool(hod.get("approved")),
                                     "approvedAt": (hod.get("approvedAt") or hod.get("updatedAt")),
                                     }
    return {"rollNumber": student["rollNumber"], "student": public_student,
            "subjects": _subject_statuses(student, subjects, reqs), "mentorInfo": mentor, "objectiveInfo": objective,
            "categoryInfo": categories}


def jsonable(status: dict) -> dict:
    """Make the status payload JSON-safe (datetimes -> ISO strings)."""
    out = dict(status)
    st = dict(out["student"])
    ha = dict(st["hodApproval"])
    if ha.get("approvedAt"):
        ha["approvedAt"] = ha["approvedAt"].isoformat()
    st["hodApproval"] = ha
    out["student"] = st
    return out
