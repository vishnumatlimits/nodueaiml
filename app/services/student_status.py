"""Public student status lookup (subjects + mentor + objective approvals).

The Node app duplicated this logic in two routes (page + polling API); here it lives once.
"""
from __future__ import annotations

from typing import Any

from .. import db
from ..constants import APPROVED, MENTOR_PREFIX, OBJECTIVE_PREFIX, PENDING_FACULTY
from ..core.logging import log
from ..utils import is_student_in_years, normalize_year_token, s, upper
from .domain import pick_best_mentor_request


def find_student(roll: str) -> dict | None:
    roll = s(roll)
    return db.students().find_one({"rollNumber": db.ci_exact(roll)}) if roll else None


def _student_subjects(student: dict) -> list[dict]:
    flt: dict = {"year": student.get("year") or None, "semester": student.get("semester") or None}
    if student.get("branch"):
        flt["$or"] = [{"branch": student["branch"]}, {"branches": student["branch"]}]
    return list(db.subjects().find(flt).sort("subjectCode", 1))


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
    applicable = [m for m in db.mentor_subjects().find().sort("code", 1) if is_student_in_years(student.get("year"), m.get("years"))]
    if not applicable:
        return None
    codes = [f"{MENTOR_PREFIX}{m['code']}" for m in applicable]
    rows = list(db.requests().find({"rollNumber": student["rollNumber"], "subjectCode": {"$in": codes}}))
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
    codes = [f"{OBJECTIVE_PREFIX}{o['code']}" for o in applicable]
    reqs = {r["subjectCode"]: r for r in db.requests().find({"rollNumber": student["rollNumber"], "subjectCode": {"$in": codes}})}
    names = {f["facultyId"]: f["name"] for f in db.faculties().find({"facultyId": {"$in": [o["facultyId"] for o in applicable]}})}
    view = []
    for o in applicable:
        r = reqs.get(f"{OBJECTIVE_PREFIX}{o['code']}")
        status = (r or {}).get("status") or PENDING_FACULTY
        view.append({"code": o["code"], "name": o["name"], "facultyId": o["facultyId"], "facultyName": names.get(o["facultyId"]),
                     "status": status, "approved": status == APPROVED or bool(r and r.get("assignment1")),
                     "facultyNote": (r or {}).get("facultyNote") or ""})
    return {"status": APPROVED if all(v["approved"] for v in view) else PENDING_FACULTY, "objectives": view}


def build_student_status(roll: str) -> dict[str, Any] | None:
    student = find_student(roll)
    if not student:
        return None
    subjects = _student_subjects(student)
    reqs = list(db.requests().find({"rollNumber": student["rollNumber"],
                                    "subjectCode": {"$in": [x["subjectCode"] for x in subjects]}}))
    try:
        mentor = _mentor_info(student)
        objective = _objective_info(student)
    except Exception:  # noqa: BLE001
        log.exception("Failed to load mentor/objective info")
        mentor = objective = None
    hod = student.get("hodApproval") or {}
    public_student = {k: student.get(k) for k in ("rollNumber", "name", "branch", "department", "year", "section", "semester")}
    public_student["hodApproval"] = {"approved": bool(hod.get("approved")),
                                     "approvedAt": (hod.get("approvedAt") or hod.get("updatedAt")),
                                     }
    return {"rollNumber": student["rollNumber"], "student": public_student,
            "subjects": _subject_statuses(student, subjects, reqs), "mentorInfo": mentor, "objectiveInfo": objective}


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
