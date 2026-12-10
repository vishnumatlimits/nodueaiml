"""Approval state machine: every status transition for faculty and HOD lives here."""
from __future__ import annotations

from typing import Any

from pymongo import UpdateOne

from .. import db
from ..constants import (APPROVED, CATEGORY_PREFIX, MENTOR_PREFIX, OBJECTIVE_PREFIX, PARTIALLY_CLEARED, PENDING_FACULTY, PENDING_HOD,
                         REJECTED_BY_FACULTY, REJECTED_BY_HOD)
from ..utils import s
from .domain import enabled_request_filter, is_category_request, is_mentor_request, is_objective_request

FACULTY_ACTIONS = {"approve", "deny", "pending"}


# --- faculty: per-request actions -------------------------------------------------------------
def faculty_transition(req: dict, action: str, note: str | None = None) -> dict | None:
    """Fields to $set for a faculty approve/deny/pending click, or None for an unknown action."""
    mentor, objective = is_mentor_request(req), is_objective_request(req)
    if action == "approve":
        fields: dict[str, Any] = {"status": APPROVED, "facultyNote": note or "Approved by faculty"}
        if mentor:
            fields.update(assignment1=True, assignment2=True)
        elif objective:
            fields.update(assignment1=True, assignment2=False)
        elif is_category_request(req):
            fields.update(assignment1=True, assignment2=False)
    elif action == "deny":
        fields = {"status": REJECTED_BY_FACULTY, "facultyNote": note or "Denied by faculty"}
        if mentor or objective or is_category_request(req):
            fields.update(assignment1=False, assignment2=False)
    elif action == "pending":
        fields = {"status": PENDING_FACULTY, "facultyNote": ""}
        if mentor or objective or is_category_request(req):
            fields.update(assignment1=False, assignment2=False)
    else:
        return None
    return fields


def assignment_fields(a1: bool, a2: bool, note: str) -> dict:
    """Two-assignment clearance: both ticked => Approved, one => Partially Cleared, none => Pending."""
    fields: dict[str, Any] = {"assignment1": a1, "assignment2": a2, "facultyNote": s(note)}
    if a1 and a2:
        fields["status"] = APPROVED
        if not fields["facultyNote"]:
            fields["facultyNote"] = "Assignments 1 & 2 cleared"
    elif not a1 and not a2:
        fields["status"] = PENDING_FACULTY
    else:
        fields["status"] = PARTIALLY_CLEARED
    return fields


def update_request(request_id: str, fields: dict) -> dict | None:
    _id = db.oid(request_id)
    if _id is None:
        return None
    return db.requests().find_one_and_update({"_id": _id}, {"$set": db.touch(fields)}, return_document=True)


def bulk_assignments(assignments: dict[str, dict]) -> int:
    ops = []
    for rid, data in (assignments or {}).items():
        _id = db.oid(rid)
        if _id is None or not isinstance(data, dict):
            continue
        ops.append(UpdateOne({"_id": _id}, {"$set": db.touch(assignment_fields(
            bool(data.get("assignment1")), bool(data.get("assignment2")), data.get("facultyNote") or ""))}))
    if ops:
        db.requests().bulk_write(ops, ordered=False)
    return len(ops)


def faculty_bulk(faculty_id: str, scope: str, bulk_action: str, subject_code: str = "",
                 objective_code: str = "", category_code: str = "") -> int:
    """'Approve all' / 'Revoke all' for a mentor group, objective, category item, or subject."""
    revoke = bulk_action == "revoke"
    if scope == "mentor":
        flt: dict = {"facultyId": faculty_id, "subjectCode": {"$regex": f"^{MENTOR_PREFIX}"}}
        a2 = not revoke
    elif scope == "objective":
        flt = {"facultyId": faculty_id, "subjectCode": objective_code or {"$regex": f"^{OBJECTIVE_PREFIX}"}}
        a2 = False
    elif scope == "category" and category_code:
        flt = {"facultyId": faculty_id, "subjectCode": f"{CATEGORY_PREFIX}{category_code}"}
        a2 = False
    elif scope == "category_group" and category_code:
        flt = {"facultyId": faculty_id, "categoryCode": category_code}
        a2 = False
    elif scope == "subject" and subject_code:
        flt = {"facultyId": faculty_id, "subjectCode": subject_code}
        a2 = not revoke
    else:
        return 0
    flt = enabled_request_filter(flt)
    if not revoke:
        flt["status"] = PENDING_FACULTY
    res = db.requests().update_many(flt, {"$set": db.touch({
        "status": PENDING_FACULTY if revoke else APPROVED,
        "facultyNote": "" if revoke else "Approved by faculty (bulk)",
        "assignment1": not revoke, "assignment2": a2})})
    return res.modified_count


# --- HOD -----------------------------------------------------------------------------------------
def hod_can_edit(req: dict, hod_faculty_id: str | None) -> bool:
    """HODs may edit any non-mentor request, but only their own mentees' mentor requests."""
    return (not is_mentor_request(req)) or bool(hod_faculty_id and req.get("facultyId") == hod_faculty_id)


def hod_transition(req: dict, action: str, note: str | None = None) -> dict | None:
    mentor = is_mentor_request(req)
    if action == "approve":
        fields: dict[str, Any] = {"status": APPROVED, "adminNote": note or "Cleared by HOD"}
        if mentor:
            fields.update(assignment1=True, assignment2=True)
        elif is_category_request(req):
            fields.update(assignment1=True, assignment2=False)
    elif action == "deny":
        fields = {"status": REJECTED_BY_HOD, "adminNote": note or "Denied by HOD"}
        if mentor or is_category_request(req):
            fields.update(assignment1=False, assignment2=False)
    elif action == "pending":
        fields = {"status": PENDING_HOD, "adminNote": note or "Reopened for HOD review"}
        if mentor or is_category_request(req):
            fields.update(assignment1=False, assignment2=False)
    else:
        return None
    return fields


def hod_approve_all_mentees(hod_faculty_id: str) -> int:
    res = db.requests().update_many(
        enabled_request_filter({"facultyId": hod_faculty_id, "subjectCode": {"$regex": f"^{MENTOR_PREFIX}"},
                                "status": {"$in": [PENDING_FACULTY, PENDING_HOD]}}),
        {"$set": db.touch({"status": APPROVED, "adminNote": "Cleared by HOD (bulk)", "assignment1": True, "assignment2": True})})
    return res.modified_count


def force_approve(request_ids: list[str]) -> int:
    ids = db.oids(request_ids)
    if not ids:
        return 0
    res = db.requests().update_many(enabled_request_filter({"_id": {"$in": ids}}), {"$set": db.touch({
        "status": APPROVED, "adminNote": "Force approved by HOD", "assignment1": True, "assignment2": True})})
    return res.modified_count


def toggle_final_approval(roll: str, approver: str) -> dict | None:
    student = db.students().find_one({"rollNumber": db.ci_exact(roll)})
    if not student:
        return None
    nxt = not (student.get("hodApproval") or {}).get("approved")
    ts = db.now()
    db.students().update_one({"_id": student["_id"]}, {"$set": db.touch({"hodApproval": {
        "approved": nxt, "approvedAt": ts if nxt else None, "updatedAt": ts, "approvedBy": approver}})})
    return {"approved": nxt, "status": "Approved" if nxt else "Pending"}
