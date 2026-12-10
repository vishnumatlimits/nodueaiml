"""HOD administration: students, faculty, subjects, allotments, mentors, objectives."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from pymongo.errors import DuplicateKeyError

from .. import db
from ..constants import CATEGORY_PREFIX, MENTOR_PREFIX, OBJECTIVE_PREFIX, ROLE_FACULTY, ROLE_HOD
from ..core.logging import log
from ..core.security import hash_password
from ..utils import as_list, normalize_year_token, s, slugify, upper
from . import sync


@dataclass
class Result:
    ok: bool
    message: str

    @property
    def level(self) -> str:
        return "success" if self.ok else "error"


def ok(msg: str) -> Result: return Result(True, msg)
def fail(msg: str) -> Result: return Result(False, msg)


# --- students ---------------------------------------------------------------------------------
_STUDENT_FIELDS = ("branch", "department", "year", "section", "semester", "mentorFacultyId", "mentorNotes")


def _student_payload(form: dict) -> dict:
    return {k: s(form.get(k)) for k in _STUDENT_FIELDS}


def save_student(form: dict) -> Result:
    roll, name = s(form.get("rollNumber")), s(form.get("name"))
    if not roll or not name:
        return fail("Roll number and name are required.")
    doc = db.upsert(db.students(), {"rollNumber": roll}, {"rollNumber": roll, "name": name, **_student_payload(form)})
    sync.ensure_objective_requests_for_student(doc)
    sync.ensure_category_requests_for_student(doc)
    return ok(f"Student {roll} saved.")


def update_student(old_roll: str, form: dict) -> Result:
    old_roll = s(old_roll)
    new_roll, name = s(form.get("rollNumber")) or old_roll, s(form.get("name"))
    if not db.students().find_one({"rollNumber": old_roll}):
        return fail(f"Student {old_roll} not found.")
    if new_roll != old_roll and db.students().find_one({"rollNumber": new_roll}):
        return fail(f"Roll number {new_roll} already exists.")
    if name:
        sync.cascade_student_name(old_roll, name)
    if new_roll != old_roll:
        db.requests().update_many({"rollNumber": old_roll}, {"$set": db.touch({"rollNumber": new_roll})})
        db.allocations().update_many({"studentRollNumber": old_roll}, {"$set": db.touch({"studentRollNumber": new_roll})})
    fields = {"rollNumber": new_roll, **_student_payload(form)}
    if name:
        fields["name"] = name
    doc = db.students().find_one_and_update({"rollNumber": old_roll}, {"$set": db.touch(fields)}, return_document=True)
    sync.ensure_objective_requests_for_student(doc)
    sync.ensure_category_requests_for_student(doc)
    return ok(f"Student {new_roll} updated.")


def delete_student(roll: str) -> Result:
    roll = s(roll)
    db.students().delete_one({"rollNumber": roll})
    db.requests().delete_many({"rollNumber": roll})
    db.allocations().delete_many({"studentRollNumber": roll})
    return ok(f"Student {roll} and their approval requests were deleted.")


# --- faculty ----------------------------------------------------------------------------------
def save_faculty(form: dict) -> Result:
    name, fid, pw, dept = (s(form.get(k)) for k in ("name", "facultyId", "password", "department"))
    role = s(form.get("role")) or ROLE_FACULTY
    if not (name and fid and pw and dept):
        return fail("Name, faculty ID, password and department are required.")
    if role not in (ROLE_FACULTY, ROLE_HOD):
        return fail("Invalid role.")
    db.upsert(db.faculties(), {"facultyId": fid}, {"name": name, "facultyId": fid, "password": hash_password(pw),
                                                   "department": dept, "role": role})
    return ok(f"Faculty {fid} saved.")


def update_faculty(old_id: str, form: dict, acting_faculty_id: str | None = None) -> Result:
    new_id = s(form.get("newFacultyId"))
    fields: dict[str, Any] = {k: s(form.get(k)) for k in ("name", "department", "role") if s(form.get(k))}
    if new_id:
        fields["facultyId"] = new_id
    if s(form.get("password")):
        fields["password"] = hash_password(s(form["password"]))
    if fields.get("role") and fields["role"] not in (ROLE_FACULTY, ROLE_HOD):
        return fail("Invalid role.")
    if old_id == acting_faculty_id and fields.get("role") == ROLE_FACULTY:
        return fail("You cannot remove your own HOD role.")
    if new_id and new_id != old_id and db.faculties().find_one({"facultyId": new_id}):
        return fail(f"Faculty ID {new_id} already exists.")
    if new_id and new_id != old_id:
        sync.cascade_faculty_id(old_id, new_id)
    if not db.faculties().find_one_and_update({"facultyId": old_id}, {"$set": db.touch(fields)}):
        return fail(f"Faculty {old_id} not found.")
    return ok(f"Faculty {new_id or old_id} updated.")


def delete_faculty(fid: str, acting_faculty_id: str | None = None) -> Result:
    if fid == acting_faculty_id:
        return fail("You cannot delete your own account.")
    db.faculties().delete_one({"facultyId": fid})
    return ok(f"Faculty {fid} deleted.")


def update_profile(current_id: str, form: dict) -> Result:
    name, new_id, pw = s(form.get("name")), s(form.get("facultyId")), s(form.get("password"))
    if not (name or new_id or pw):
        return fail("Provide at least one field to update.")
    fields: dict[str, Any] = {}
    if name:
        fields["name"] = name
    if new_id:
        fields["facultyId"] = new_id
    if pw:
        fields["password"] = hash_password(pw)
    if new_id and new_id != current_id and db.faculties().find_one({"facultyId": db.ci_exact(new_id)}):
        return fail("Faculty ID already exists. Choose another.")
    try:
        if new_id and new_id != current_id:
            sync.cascade_faculty_id(current_id, new_id)
        updated = db.faculties().find_one_and_update({"facultyId": current_id}, {"$set": db.touch(fields)}, return_document=True)
    except DuplicateKeyError:
        return fail("Faculty ID already exists. Choose another.")
    return ok("Profile updated successfully.") if updated else fail("Profile not found.")


# --- subjects ---------------------------------------------------------------------------------
def _section_faculty(form: dict) -> list[dict]:
    """Pair up the repeated sectionNames[] / sectionFacultyIds[] inputs by position."""
    def raw(key: str) -> list:
        v = form.get(key)
        return v if isinstance(v, list) else ([v] if v is not None else [])
    names, fids = raw("sectionNames"), raw("sectionFacultyIds")
    return [{"section": s(n), "facultyId": s(fids[i])} for i, n in enumerate(names)
            if s(n) and i < len(fids) and s(fids[i])]


def _branches(form: dict) -> list[str]:
    raw = form.get("branches")
    if isinstance(raw, str) and raw.strip():
        return [b.strip() for b in raw.split(",") if b.strip()]
    if isinstance(raw, list):
        return as_list(raw)
    return [s(form.get("branch"))] if s(form.get("branch")) else []


def save_subject(form: dict) -> Result:
    code, name = s(form.get("subjectCode")), s(form.get("subjectName"))
    if not code or not name:
        return fail("Subject code and name are required.")
    branches = _branches(form) or [None]
    for br in branches:
        sub = db.upsert(db.subjects(), {"subjectCode": code, "branch": br}, {
            "subjectCode": code, "subjectName": name, "branch": br, "branches": [br] if br else [],
            "year": s(form.get("year")) or None, "semester": s(form.get("semester")) or None,
            "facultyIds": as_list(form.get("facultyIds")), "sectionFaculty": _section_faculty(form)},
            drop_none=False)
        sync.refresh_subject(sub)
    return ok(f"Subject {code} saved for {len(branches)} branch(es).")


def update_subject(code: str, form: dict) -> Result:
    original_branch = s(form.get("originalBranch"))
    flt: dict = {"subjectCode": code, **({"branch": original_branch} if original_branch else {})}
    new_code, new_name = s(form.get("subjectCode")) or code, s(form.get("subjectName"))
    branch = (_branches(form) or [None])[0]
    if new_code != code:
        sync.cascade_subject_code(code, new_code, original_branch or None)
    if new_name:
        sync.cascade_subject_name(new_code, new_name, original_branch or None)
    fields = {"subjectCode": new_code, "branch": branch, "branches": [branch] if branch else [],
              "year": s(form.get("year")) or None, "semester": s(form.get("semester")) or None,
              "facultyIds": as_list(form.get("facultyIds"))}
    fields["sectionFaculty"] = _section_faculty(form)
    if new_name:
        fields["subjectName"] = new_name
    try:
        sub = db.subjects().find_one_and_update(flt, {"$set": db.touch(fields)}, return_document=True)
    except DuplicateKeyError:
        return fail("A subject offering with this code and branch already exists.")
    if not sub:
        return fail(f"Subject {code} not found.")
    sync.refresh_subject(sub)
    return ok(f"Subject {new_code} updated.")


def delete_subject(code: str, original_branch: str = "") -> Result:
    flt: dict = {"subjectCode": code, **({"branch": original_branch} if s(original_branch) else {})}
    db.subjects().delete_one(flt)
    db.allocations().delete_many({"subjectCode": code})
    db.requests().delete_many(flt)
    return ok(f"Subject {code} and its approval requests were deleted.")


# --- allotments -------------------------------------------------------------------------------
def _allocate(student: dict, subject_code: str, faculty_id: str, subject_doc: dict | None, form: dict) -> None:
    payload = {
        "studentRollNumber": student["rollNumber"], "subjectCode": subject_code,
        "subjectName": s(form.get("subjectName")) or (subject_doc or {}).get("subjectName", ""), "facultyId": faculty_id,
        "department": s(form.get("department")) or student.get("department") or (subject_doc or {}).get("branch") or "",
        "branch": s(form.get("branch")) or student.get("branch") or (subject_doc or {}).get("branch") or "",
        "year": s(form.get("year")) or student.get("year") or (subject_doc or {}).get("year") or "",
        "semester": s(form.get("semester")) or student.get("semester") or (subject_doc or {}).get("semester") or "",
        "section": s(form.get("section")) or student.get("section") or ""}
    db.upsert(db.allocations(), {"studentRollNumber": student["rollNumber"], "subjectCode": subject_code}, payload, drop_none=False)
    sync.ensure_allocation_request(student, payload)


def allocate_students(form: dict, rolls: list[str]) -> Result:
    code, fid = s(form.get("subjectCode")), s(form.get("facultyId"))
    if not code or not fid or not rolls:
        return fail("Subject code, faculty and at least one roll number are required.")
    sub = db.subjects().find_one({"subjectCode": code})
    done = 0
    for roll in dict.fromkeys(r for r in rolls if s(r)):
        st = db.students().find_one({"rollNumber": db.ci_exact(roll)})
        if st:
            _allocate(st, code, fid, sub, form)
            done += 1
    sync.refresh_subject(sub)
    skipped = len(set(rolls)) - done
    return ok(f"Allotted {code} to {done} student(s)." + (f" {skipped} roll number(s) not found." if skipped else ""))


def allocate_section(form: dict) -> Result:
    code, fid, section = s(form.get("subjectCode")), s(form.get("facultyId")), s(form.get("section"))
    if not code or not fid or not section:
        return fail("Subject code, faculty and section are required.")
    sub = db.subjects().find_one({"subjectCode": code})
    flt = {k: s(form.get(k)) for k in ("branch", "year", "semester", "section") if s(form.get(k))}
    students = list(db.students().find(flt).sort("rollNumber", 1))
    for st in students:
        _allocate(st, code, fid, sub, form)
    sync.refresh_subject(sub)
    return ok(f"Allotted {code} to {len(students)} student(s) in section {section}.")


def delete_allocation(allocation_id: str) -> Result:
    _id = db.oid(allocation_id)
    alloc = db.allocations().find_one({"_id": _id}) if _id else None
    if not alloc:
        return fail("Allotment not found.")
    db.allocations().delete_one({"_id": _id})
    db.requests().delete_many({"rollNumber": alloc["studentRollNumber"], "subjectCode": alloc["subjectCode"]})
    sync.refresh_subject(db.subjects().find_one({"subjectCode": alloc["subjectCode"]}))
    return ok("Allotment removed.")


# --- mentors ----------------------------------------------------------------------------------
def assign_mentors(mentor_id: str, rolls: list[str], notes: str) -> Result:
    mentor_id = s(mentor_id)
    if not mentor_id or not rolls:
        return fail("Mentor and at least one roll number are required.")
    fields: dict[str, Any] = {"mentorFacultyId": mentor_id}
    if s(notes):
        fields["mentorNotes"] = s(notes)
    res = db.students().update_many({"rollNumber": {"$in": rolls}}, {"$set": db.touch(fields)})
    for student in db.students().find({"rollNumber": {"$in": rolls}}):
        sync.ensure_category_requests_for_student(student)
    return ok(f"Assigned {res.modified_count or res.matched_count} student(s) to mentor {mentor_id}.")


def _unique_code(coll, name: str, fallback_prefix: str) -> str:
    base = slugify(name) or f"{fallback_prefix}-{int(time.time() * 1000)}"
    code, n = base, 2
    while coll.find_one({"code": code}):
        code, n = f"{base}-{n}", n + 1
    return code


def save_mentor_subject(name: str, years: list[str]) -> Result:
    if not s(name):
        return fail("Name is required.")
    code = slugify(name) or f"ment-{int(time.time() * 1000)}"
    db.upsert(db.mentor_subjects(), {"code": code}, {"code": code, "name": s(name), "years": years})
    return ok(f"Mentor subject “{s(name)}” saved.")


def update_mentor_subject(ms_id: str, name: str) -> Result:
    _id = db.oid(ms_id)
    if not _id or not s(name):
        return fail("Name is required.")
    doc = db.mentor_subjects().find_one_and_update({"_id": _id}, {"$set": db.touch({"name": s(name)})}, return_document=True)
    if doc:
        db.requests().update_many({"subjectCode": f"{MENTOR_PREFIX}{doc['code']}"}, {"$set": db.touch({"subjectName": s(name)})})
    return ok("Mentor subject updated.") if doc else fail("Mentor subject not found.")


def delete_mentor_subject(ms_id: str) -> Result:
    _id = db.oid(ms_id)
    doc = db.mentor_subjects().find_one({"_id": _id}) if _id else None
    if doc:
        db.requests().delete_many({"subjectCode": f"{MENTOR_PREFIX}{doc['code']}"})
        db.mentor_subjects().delete_one({"_id": _id})
    return ok("Mentor subject and its requests deleted.")


# --- objective approvals ------------------------------------------------------------------------
def save_objective(name: str, faculty_id: str, years: list[str]) -> Result:
    if not s(name) or not s(faculty_id):
        return fail("Objective name and faculty are required.")
    code = _unique_code(db.objective_approvals(), name, "obj")
    obj = db.upsert(db.objective_approvals(), {"code": code}, {"code": code, "name": s(name), "facultyId": s(faculty_id), "years": years})
    sync.ensure_objective_requests_for_objective(obj)
    return ok(f"Objective “{s(name)}” created.")


def update_objective(obj_id: str, name: str, faculty_id: str, years: list[str] | None = None) -> Result:
    _id = db.oid(obj_id)
    old = db.objective_approvals().find_one({"_id": _id}) if _id else None
    if not old:
        return fail("Objective not found.")
    fields: dict[str, Any] = {}
    if s(name):
        fields["name"] = s(name)
    if s(faculty_id):
        fields["facultyId"] = s(faculty_id)
    if years is not None:
        fields["years"] = years
    obj = db.objective_approvals().find_one_and_update({"_id": _id}, {"$set": db.touch(fields)}, return_document=True)
    if "name" in fields:
        db.requests().update_many({"subjectCode": f"{OBJECTIVE_PREFIX}{old['code']}"}, {"$set": db.touch({"subjectName": fields["name"]})})
    sync.ensure_objective_requests_for_objective(obj)
    return ok("Objective updated.")


def delete_objective(obj_id: str) -> Result:
    _id = db.oid(obj_id)
    doc = db.objective_approvals().find_one({"_id": _id}) if _id else None
    if doc:
        db.requests().delete_many({"subjectCode": f"{OBJECTIVE_PREFIX}{doc['code']}"})
        db.objective_approvals().delete_one({"_id": _id})
    return ok("Objective approval and its requests deleted.")


# --- category-based verification ---------------------------------------------------------------
def save_verification_category(name: str) -> Result:
    name = s(name)
    if not name:
        return fail("Category name is required.")
    code = _unique_code(db.verification_categories(), name, "category")
    db.verification_categories().insert_one({"code": code, "name": name, "createdAt": db.now(), "updatedAt": db.now()})
    return ok(f"Category “{name}” created.")


def update_verification_category(category_id: str, name: str) -> Result:
    _id, name = db.oid(category_id), s(name)
    if not _id or not name:
        return fail("Category name is required.")
    category = db.verification_categories().find_one_and_update(
        {"_id": _id}, {"$set": db.touch({"name": name})}, return_document=True)
    if not category:
        return fail("Category not found.")
    db.requests().update_many({"categoryCode": category["code"]},
                              {"$set": db.touch({"categoryName": name})})
    return ok(f"Category “{name}” updated.")


def delete_verification_category(category_id: str) -> Result:
    _id = db.oid(category_id)
    category = db.verification_categories().find_one({"_id": _id}) if _id else None
    if not category:
        return fail("Category not found.")
    items = list(db.verification_items().find({"categoryCode": category["code"]}, {"code": 1}))
    codes = [f"CATEGORY::{item['code']}" for item in items]
    if codes:
        db.requests().delete_many({"subjectCode": {"$in": codes}})
    db.verification_items().delete_many({"categoryCode": category["code"]})
    db.verification_subcategories().delete_many({"categoryCode": category["code"]})
    db.verification_categories().delete_one({"_id": _id})
    return ok(f"Category “{category['name']}” and its verification items deleted.")


def save_verification_subcategory(category_code: str, name: str) -> Result:
    category_code, name = s(category_code), s(name)
    if not category_code or not name:
        return fail("Select a category and provide a subcategory name.")
    if not db.verification_categories().find_one({"code": category_code}):
        return fail("Category not found.")
    code = _unique_code(db.verification_subcategories(), f"{category_code}-{name}", "subcategory")
    db.verification_subcategories().insert_one({
        "code": code, "categoryCode": category_code, "name": name,
        "createdAt": db.now(), "updatedAt": db.now(),
    })
    return ok(f"Subcategory “{name}” created.")


def update_verification_subcategory(subcategory_id: str, name: str) -> Result:
    _id, name = db.oid(subcategory_id), s(name)
    if not _id or not name:
        return fail("Subcategory name is required.")
    subcategory = db.verification_subcategories().find_one_and_update(
        {"_id": _id}, {"$set": db.touch({"name": name})}, return_document=True)
    if not subcategory:
        return fail("Subcategory not found.")
    db.requests().update_many({"subcategoryCode": subcategory["code"]},
                              {"$set": db.touch({"subcategoryName": name})})
    return ok(f"Subcategory “{name}” updated.")


def delete_verification_subcategory(subcategory_id: str) -> Result:
    _id = db.oid(subcategory_id)
    subcategory = db.verification_subcategories().find_one({"_id": _id}) if _id else None
    if not subcategory:
        return fail("Subcategory not found.")
    items = list(db.verification_items().find({"subcategoryCode": subcategory["code"]}, {"code": 1}))
    codes = [f"CATEGORY::{item['code']}" for item in items]
    if codes:
        db.requests().delete_many({"subjectCode": {"$in": codes}})
    db.verification_items().delete_many({"subcategoryCode": subcategory["code"]})
    db.verification_subcategories().delete_one({"_id": _id})
    return ok(f"Subcategory “{subcategory['name']}” and its verification items deleted.")


def _raw_form_values(value) -> list[str]:
    if value is None:
        return []
    return [s(item) for item in value] if isinstance(value, (list, tuple)) else [s(value)]


def _verification_item_fields(category_code: str, subcategory_code: str, name: str, mode: str,
                              faculty_ids, mapping_years, mapping_branches, mapping_sections,
                              years: list[str]) -> tuple[dict | None, str | None]:
    category_code, name, mode = s(category_code), s(name), s(mode)
    years = list(dict.fromkeys(s(year).upper() for year in years if s(year)))
    subcategory_code = s(subcategory_code)
    if not category_code or not subcategory_code or not name:
        return None, "Select a category and subcategory, and provide a verification item name."
    if mode not in ("faculty", "mentor"):
        return None, "Select whether this item is assigned to a faculty member or each student's mentor."
    category = db.verification_categories().find_one({"code": category_code})
    if not category:
        return None, "Category not found."
    subcategory = db.verification_subcategories().find_one({
        "code": subcategory_code, "categoryCode": category_code,
    })
    if not subcategory:
        return None, "Select a subcategory that belongs to the selected category."
    fields = {
        "categoryCode": category_code, "subcategoryCode": subcategory_code, "name": name,
        "assignmentMode": mode,
    }
    if mode == "faculty":
        columns = [_raw_form_values(values) for values in
                   (mapping_years, mapping_branches, mapping_sections, faculty_ids)]
        if not columns[0] or len({len(column) for column in columns}) != 1:
            return None, "Add at least one complete year, branch, section, and faculty assignment."
        mappings = []
        seen = set()
        for year, branch, section, faculty_id in zip(*columns):
            year, branch, section, faculty_id = upper(year), s(branch), s(section), s(faculty_id)
            if year not in {"I", "II", "III", "IV"} or not faculty_id:
                return None, "Every faculty assignment must include a valid year and faculty."
            faculty = db.faculties().find_one({"facultyId": faculty_id})
            if not faculty:
                return None, "Select an existing faculty member for every assignment."
            key = (normalize_year_token(year), upper(branch), upper(section))
            if any(
                existing_year == key[0]
                and (not existing_branch or not key[1] or existing_branch == key[1])
                and (not existing_section or not key[2] or existing_section == key[2])
                for existing_year, existing_branch, existing_section in seen
            ):
                return None, "Faculty assignment scopes for the same year cannot overlap."
            seen.add(key)
            mappings.append({"year": year, "branch": branch, "section": section, "facultyId": faculty_id})
        fields["facultyAssignments"] = mappings
        fields["years"] = list(dict.fromkeys(mapping["year"] for mapping in mappings))
        fields["facultyId"] = None
    else:
        if not years or any(year not in {"I", "II", "III", "IV"} for year in years):
            return None, "Select at least one valid student year."
        fields["facultyId"] = None
        fields["facultyAssignments"] = []
        fields["years"] = years
    return fields, None


def save_verification_item(category_code: str, subcategory_code: str, name: str, mode: str,
                           faculty_ids, mapping_years, mapping_branches, mapping_sections,
                           years: list[str]) -> Result:
    fields, error = _verification_item_fields(
        category_code, subcategory_code, name, mode, faculty_ids, mapping_years,
        mapping_branches, mapping_sections, years)
    if error:
        return fail(error)
    assert fields is not None
    code = _unique_code(db.verification_items(), fields["name"], "item")
    item = db.upsert(db.verification_items(), {"code": code}, {"code": code, **fields})
    sync.ensure_category_requests_for_item(item)
    return ok(f"Verification item “{fields['name']}” created.")


def update_verification_item(item_id: str, category_code: str, subcategory_code: str, name: str, mode: str,
                             faculty_ids, mapping_years, mapping_branches, mapping_sections,
                             years: list[str]) -> Result:
    _id = db.oid(item_id)
    item = db.verification_items().find_one({"_id": _id}) if _id else None
    if not item:
        return fail("Verification item not found.")
    fields, error = _verification_item_fields(
        category_code, subcategory_code, name, mode, faculty_ids, mapping_years,
        mapping_branches, mapping_sections, years)
    if error:
        return fail(error)
    assert fields is not None
    updated = db.verification_items().find_one_and_update(
        {"_id": _id}, {"$set": db.touch(fields)}, return_document=True)
    sync.ensure_category_requests_for_item(updated)
    return ok(f"Verification item “{fields['name']}” updated.")


def delete_verification_item(item_id: str) -> Result:
    _id = db.oid(item_id)
    item = db.verification_items().find_one({"_id": _id}) if _id else None
    if not item:
        return fail("Verification item not found.")
    db.requests().delete_many({"subjectCode": f"CATEGORY::{item['code']}"})
    db.verification_items().delete_one({"_id": _id})
    return ok(f"Verification item “{item['name']}” and its requests deleted.")


def set_requests_enabled(kind: str, record_id: str, enabled: bool) -> Result:
    collections = {
        "subject": db.subjects(),
        "mentor": db.mentor_subjects(),
        "objective": db.objective_approvals(),
        "category": db.verification_categories(),
        "subcategory": db.verification_subcategories(),
    }
    collection = collections.get(kind)
    _id = db.oid(record_id)
    if not collection or not _id:
        return fail("Invalid request group.")
    if kind in {"category", "subcategory"}:
        sync.ensure_legacy_category_subcategories()
    record = collection.find_one({"_id": _id})
    if not record:
        return fail("Request group not found.")
    collection.update_one({"_id": _id}, {"$set": db.touch({"requestsEnabled": enabled})})
    record["requestsEnabled"] = enabled

    if kind == "subject":
        request_filter = {"subjectCode": record.get("subjectCode")}
        branches = [branch for branch in (record.get("branches") or []) if branch]
        if branches:
            request_filter["branch"] = {"$in": branches}
        elif record.get("branch") is None:
            request_filter["$or"] = [{"branch": {"$exists": False}}, {"branch": None}, {"branch": ""}]
        else:
            request_filter["branch"] = record["branch"]
        for field in ("year", "semester"):
            if record.get(field):
                request_filter[field] = record[field]
        db.requests().update_many(request_filter, {"$set": db.touch({"requestsEnabled": enabled})})
        if enabled:
            sync.refresh_subject(record)
    elif kind == "mentor":
        request_filter = {"subjectCode": f"{MENTOR_PREFIX}{record['code']}"}
        db.requests().update_many(request_filter, {"$set": db.touch({"requestsEnabled": enabled})})
        if enabled:
            for faculty_id in db.students().distinct("mentorFacultyId"):
                sync.ensure_mentor_requests_for_faculty(faculty_id)
    elif kind == "objective":
        request_filter = {"subjectCode": f"{OBJECTIVE_PREFIX}{record['code']}"}
        db.requests().update_many(request_filter, {"$set": db.touch({"requestsEnabled": enabled})})
        if enabled:
            sync.ensure_objective_requests_for_objective(record)
    else:
        item_filter = {"categoryCode": record["code"]} if kind == "category" else {
            "subcategoryCode": record["code"]}
        item_codes = [item["code"] for item in db.verification_items().find(item_filter, {"code": 1})]
        item_subject_codes = [f"{CATEGORY_PREFIX}{code}" for code in item_codes]
        definition_key = "categoryCode" if kind == "category" else "subcategoryCode"
        request_filter = {"$or": [
            {definition_key: record["code"]},
            {"verificationItemCode": {"$in": item_codes}},
            {"subjectCode": {"$in": item_subject_codes}},
        ]}
        for request_row in db.requests().find(
                request_filter, {"_id": 1, "subjectCode": 1, "categoryCode": 1,
                                 "subcategoryCode": 1, "verificationItemCode": 1}):
            item_code = request_row.get("verificationItemCode")
            if not item_code and s(request_row.get("subjectCode")).startswith(CATEGORY_PREFIX):
                item_code = s(request_row.get("subjectCode"))[len(CATEGORY_PREFIX):]
            item = db.verification_items().find_one({"code": item_code}) if item_code else None
            category_code = request_row.get("categoryCode") or (item or {}).get("categoryCode")
            subcategory_code = request_row.get("subcategoryCode") or (item or {}).get("subcategoryCode")
            subcategory = db.verification_subcategories().find_one({"code": subcategory_code})
            category = db.verification_categories().find_one({"code": category_code})
            active = bool(category and category.get("requestsEnabled") is not False
                          and subcategory and subcategory.get("requestsEnabled") is not False)
            request_fields = {"requestsEnabled": active}
            if item and category and subcategory:
                request_fields.update({
                    "categoryCode": category["code"],
                    "categoryName": category.get("name") or "",
                    "subcategoryCode": subcategory["code"],
                    "subcategoryName": subcategory.get("name") or "",
                    "verificationItemCode": item["code"],
                    "assignmentMode": item.get("assignmentMode") or "faculty",
                })
            db.requests().update_one(
                {"_id": request_row["_id"]},
                {"$set": db.touch(request_fields)},
            )
        if enabled:
            sync.ensure_category_requests_for_all()

    action = "enabled" if enabled else "disabled"
    return ok(f"Requests {action} for {record.get('name') or record.get('subjectName') or record.get('subjectCode')}.")


# --- bulk maintenance -------------------------------------------------------------------------
def delete_all_requests() -> Result:
    n = db.requests().delete_many({}).deleted_count
    log.warning("HOD deleted ALL approval requests (%s rows)", n)
    return ok(f"Deleted {n} approval request(s).")


def delete_mentor_requests() -> Result:
    n = db.requests().delete_many({"$or": [{"subjectCode": {"$regex": f"^{MENTOR_PREFIX}"}},
                                           {"reason": {"$regex": "^Mentor objective:"}},
                                           {"reason": "Mentor objectives: Achievements & Mentoring feedback"}]}).deleted_count
    return ok(f"Deleted {n} mentor request(s).")


def delete_objective_requests() -> Result:
    n = db.requests().delete_many({"$or": [{"subjectCode": {"$regex": f"^{OBJECTIVE_PREFIX}"}},
                                           {"reason": {"$regex": "^Objective approval:"}}]}).deleted_count
    return ok(f"Deleted {n} objective request(s).")
