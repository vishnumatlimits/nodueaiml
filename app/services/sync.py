"""Request generation & cascading updates.

These functions keep the `requests` collection consistent with subjects, allocations, mentors and
objectives. They are idempotent: running them twice never duplicates rows or (unlike the Node
version) silently resets approvals that already exist.
"""
from __future__ import annotations

from pymongo import UpdateOne

from .. import db
from ..constants import CATEGORY_PREFIX, MENTOR_PREFIX, OBJECTIVE_PREFIX, PENDING_FACULTY
from ..core.logging import log
from ..utils import is_student_in_years, normalize_year_token, s, upper

_BLANK_REVIEW = {"status": PENDING_FACULTY, "assignment1": False, "assignment2": False,
                 "facultyNote": "", "adminNote": ""}


def _student_fields(stu: dict) -> dict:
    return {"rollNumber": stu.get("rollNumber"), "studentName": stu.get("name", ""),
            "department": stu.get("department") or stu.get("branch") or "", "branch": stu.get("branch") or "",
            "year": stu.get("year") or "", "semester": stu.get("semester") or "", "section": stu.get("section") or ""}


def _flush(ops: list[UpdateOne]) -> None:
    if ops:
        db.requests().bulk_write(ops, ordered=False)


def _upsert_op(flt: dict, fields: dict, insert_only: dict) -> UpdateOne:
    ts = db.now()
    on_insert = {k: v for k, v in {**insert_only, "createdAt": ts}.items() if k not in fields and k not in flt}
    return UpdateOne(flt, {"$set": {**fields, "updatedAt": ts}, "$setOnInsert": on_insert}, upsert=True)


def _requests_enabled(definition: dict | None) -> bool:
    return bool(definition) and definition.get("requestsEnabled") is not False


def _category_item_enabled(item: dict) -> bool:
    if not _requests_enabled(item):
        return False
    category = db.verification_categories().find_one({"code": item.get("categoryCode")})
    subcategory = db.verification_subcategories().find_one({"code": item.get("subcategoryCode")})
    return _requests_enabled(category) and _requests_enabled(subcategory)


# --- subject allocations ------------------------------------------------------------------
def ensure_allocation_request(student: dict, allocation: dict) -> None:
    if not (student and student.get("rollNumber") and allocation.get("subjectCode") and allocation.get("facultyId")):
        return
    subject = db.subjects().find_one({"subjectCode": allocation["subjectCode"],
                                      "branch": allocation.get("branch")}) if allocation.get("branch") else \
        db.subjects().find_one({"subjectCode": allocation["subjectCode"]})
    if subject and not _requests_enabled(subject):
        return
    flt = {"rollNumber": student["rollNumber"], "subjectCode": allocation["subjectCode"]}
    existing = db.requests().find_one(flt)
    fields = {**_student_fields(student), "subjectCode": allocation["subjectCode"],
              "subjectName": allocation.get("subjectName") or allocation["subjectCode"],
              "facultyId": allocation["facultyId"],
              "reason": f"No-due clearance for {allocation.get('subjectName') or allocation['subjectCode']}",
              "requestsEnabled": True}
    fields["department"] = student.get("department") or student.get("branch") or allocation.get("department") or ""
    fields["branch"] = student.get("branch") or allocation.get("branch") or ""
    fields["year"] = student.get("year") or allocation.get("year") or ""
    fields["semester"] = student.get("semester") or allocation.get("semester") or ""
    fields["section"] = student.get("section") or allocation.get("section") or ""
    if existing is None or existing.get("facultyId") != allocation["facultyId"]:
        fields.update(_BLANK_REVIEW)  # new request, or re-routed to a different faculty -> start fresh
    db.upsert(db.requests(), flt, fields, insert_only=dict(_BLANK_REVIEW), drop_none=False)


def ensure_requests_for_subject(subject: dict | None) -> None:
    """Create missing requests for every student the subject applies to."""
    if not _requests_enabled(subject):
        return
    code, name = subject.get("subjectCode"), subject.get("subjectName")
    branches = [b for b in (subject.get("branches") or []) if b] or ([subject["branch"]] if subject.get("branch") else [])
    year, semester = subject.get("year"), subject.get("semester")
    if not (code and branches and year and semester):
        return
    try:
        allocs = list(db.allocations().find({"subjectCode": code}))
        class_students = list(db.students().find({"branch": {"$in": branches}, "year": year, "semester": semester}))
        section_faculty = {s(x.get("section")): s(x.get("facultyId")) for x in (subject.get("sectionFaculty") or [])
                           if s(x.get("section")) and s(x.get("facultyId"))}
        default_fid = next((s(i) for i in (subject.get("facultyIds") or []) if s(i)), None)
        class_rolls = {upper(st.get("rollNumber")) for st in class_students}
        alloc_by_roll = {upper(a.get("studentRollNumber")): a for a in allocs if upper(a.get("studentRollNumber")) in class_rolls}
        partial = bool(alloc_by_roll)
        if not partial and not default_fid and not section_faculty:
            return
        targets = [st for st in class_students if upper(st["rollNumber"]) in alloc_by_roll] if partial else class_students
        if not targets:
            return
        existing = {upper(r.get("rollNumber")) for r in db.requests().find(
            {"subjectCode": code, "rollNumber": {"$in": [t["rollNumber"] for t in targets]}}, {"rollNumber": 1})}
        ts, docs = db.now(), []
        for stu in targets:
            roll = upper(stu["rollNumber"])
            if roll in existing:
                continue
            if partial:
                fid = (alloc_by_roll.get(roll) or {}).get("facultyId")
            else:
                fid = section_faculty.get(s(stu.get("section"))) or default_fid
            if not fid:
                continue
            docs.append({**_student_fields(stu), "subjectCode": code, "subjectName": name, "facultyId": fid,
                         "reason": f"No-due clearance for {name}", "requestsEnabled": True,
                         **_BLANK_REVIEW, "createdAt": ts, "updatedAt": ts})
        if docs:
            db.requests().insert_many(docs)
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure requests for subject %s", code)


def sync_subject_requests_faculty(subject: dict | None) -> None:
    """Keep Request.facultyId aligned with the subject's (section-level) faculty assignment."""
    if not subject or not subject.get("subjectCode"):
        return
    default_fid = next((s(i) for i in (subject.get("facultyIds") or []) if s(i)), None)
    flt: dict = {"subjectCode": subject["subjectCode"]}
    for key in ("branch", "year", "semester"):
        if subject.get(key):
            flt[key] = subject[key]
    try:
        section_map = {s(x.get("section")): s(x.get("facultyId")) for x in (subject.get("sectionFaculty") or [])
                       if x.get("section") and x.get("facultyId")}
        for section, fid in section_map.items():
            db.requests().update_many({**flt, "section": section}, {"$set": db.touch({"facultyId": fid})})
        if default_fid:
            unmapped = [{"section": {"$exists": False}}, {"section": None}, {"section": ""}]
            if section_map:
                unmapped.append({"section": {"$nin": list(section_map)}})
            db.requests().update_many({**flt, "$or": unmapped}, {"$set": db.touch({"facultyId": default_fid})})
    except Exception:  # noqa: BLE001
        log.exception("Failed to sync subject request faculty")


def refresh_subject(subject: dict | None) -> None:
    ensure_requests_for_subject(subject)
    sync_subject_requests_faculty(subject)


# --- mentors --------------------------------------------------------------------------------
def ensure_mentor_requests_for_faculty(faculty_id: str) -> None:
    if not faculty_id:
        return
    try:
        db.requests().delete_many({"reason": "Mentor objectives: Achievements & Mentoring feedback",
                                   "subjectCode": {"$in": [None, ""]}})
        mentees = list(db.students().find({"mentorFacultyId": faculty_id}))
        mentor_subjects = list(db.mentor_subjects().find().sort("code", 1))
        if not mentees or not mentor_subjects:
            return
        ops: list[UpdateOne] = []
        for stu in mentees:
            for ms in mentor_subjects:
                code = f"{MENTOR_PREFIX}{ms['code']}"
                if not _requests_enabled(ms):
                    continue
                if is_student_in_years(stu.get("year"), ms.get("years")):
                    reason = f"Mentor objective: {ms['code']}"
                    flt = {"rollNumber": stu["rollNumber"], "facultyId": faculty_id, "subjectCode": code, "reason": reason}
                    # status is insert-only: re-running must never undo an approval
                    ops.append(_upsert_op(flt, {**_student_fields(stu), "facultyId": faculty_id, "subjectCode": code,
                                                "subjectName": ms["name"], "reason": reason, "requestsEnabled": True},
                                          {"status": PENDING_FACULTY}))
                else:
                    db.requests().delete_one({"rollNumber": stu["rollNumber"], "facultyId": faculty_id, "subjectCode": code})
        _flush(ops)
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure mentor requests for %s", faculty_id)


# --- objectives -----------------------------------------------------------------------------
def ensure_objective_requests_for_objective(objective: dict | None) -> None:
    if not _requests_enabled(objective) or not objective.get("code") or not objective.get("facultyId"):
        return
    try:
        code = f"{OBJECTIVE_PREFIX}{objective['code']}"
        reason = f"Objective approval: {objective['code']}"
        everyone = list(db.students().find())
        targets = [st for st in everyone if is_student_in_years(st.get("year"), objective.get("years"))]
        existing = {r["rollNumber"]: r for r in db.requests().find(
            {"rollNumber": {"$in": [t["rollNumber"] for t in targets]}, "subjectCode": code})}
        ops = []
        for stu in targets:
            fields = {**_student_fields(stu), "subjectCode": code, "subjectName": objective["name"],
                      "facultyId": objective["facultyId"], "reason": reason, "requestsEnabled": True}
            row = existing.get(stu["rollNumber"])
            if row is None or row.get("facultyId") != objective["facultyId"]:
                fields.update(_BLANK_REVIEW)
            ops.append(_upsert_op({"rollNumber": stu["rollNumber"], "subjectCode": code}, fields, dict(_BLANK_REVIEW)))
        _flush(ops)
        stale = [st["rollNumber"] for st in everyone if not is_student_in_years(st.get("year"), objective.get("years"))]
        if stale:
            db.requests().delete_many({"rollNumber": {"$in": stale}, "subjectCode": code})
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure objective requests")


def ensure_objective_requests_for_all() -> None:
    for objective in list(db.objective_approvals().find()):
        ensure_objective_requests_for_objective(objective)


def ensure_objective_requests_for_student(student: dict | None) -> None:
    if not student or not student.get("rollNumber"):
        return
    try:
        ops = []
        for obj in db.objective_approvals().find():
            code = f"{OBJECTIVE_PREFIX}{obj['code']}"
            if not _requests_enabled(obj):
                continue
            if not is_student_in_years(student.get("year"), obj.get("years")):
                db.requests().delete_one({"rollNumber": student["rollNumber"], "subjectCode": code})
                continue
            ops.append(_upsert_op({"rollNumber": student["rollNumber"], "subjectCode": code}, {},
                                  {**_student_fields(student), "subjectCode": code, "subjectName": obj["name"],
                                   "facultyId": obj["facultyId"], "reason": f"Objective approval: {obj['code']}",
                                   "requestsEnabled": True,
                                   **_BLANK_REVIEW}))
        _flush(ops)
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure objective requests for student")


# --- category verification -----------------------------------------------------------------
def ensure_category_requests_for_item(item: dict | None) -> None:
    if not item or not item.get("code"):
        return
    try:
        ensure_legacy_category_subcategories()
        item = db.verification_items().find_one({"_id": item["_id"]}) or item
        if not _category_item_enabled(item):
            return
        category = db.verification_categories().find_one({"code": item.get("categoryCode")})
        subcategory = db.verification_subcategories().find_one({"code": item.get("subcategoryCode")})
        if not category or not subcategory:
            return
        code = f"{CATEGORY_PREFIX}{item['code']}"
        reason = f"Category verification: {item['code']}"
        everyone = list(db.students().find())
        targets = [stu for stu in everyone if is_student_in_years(stu.get("year"), item.get("years"))]
        target_rows = []
        for stu in targets:
            faculty_id = category_item_faculty(item, stu)
            if faculty_id:
                target_rows.append((stu, faculty_id))
        existing = {row["rollNumber"]: row for row in db.requests().find({"subjectCode": code})}
        ops = []
        for stu, faculty_id in target_rows:
            old = existing.get(stu["rollNumber"])
            fields = {
                **_student_fields(stu), "subjectCode": code, "subjectName": item["name"],
                "facultyId": faculty_id, "reason": reason, "categoryCode": category["code"],
                "categoryName": category["name"], "subcategoryCode": subcategory["code"],
                "subcategoryName": subcategory["name"], "verificationItemCode": item["code"],
                "assignmentMode": item["assignmentMode"], "requestsEnabled": True,
            }
            if old is None or old.get("facultyId") != faculty_id:
                fields.update(_BLANK_REVIEW)
            ops.append(_upsert_op({"rollNumber": stu["rollNumber"], "subjectCode": code},
                                  fields, dict(_BLANK_REVIEW)))
        _flush(ops)
        target_rolls = [stu["rollNumber"] for stu, _ in target_rows]
        stale = [roll for roll in existing if roll not in target_rolls]
        if stale:
            db.requests().delete_many({"subjectCode": code, "rollNumber": {"$in": stale}})
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure category verification requests for %s", item.get("code"))


def ensure_category_requests_for_all() -> None:
    ensure_legacy_category_subcategories()
    for item in db.verification_items().find():
        ensure_category_requests_for_item(item)


def ensure_category_requests_for_student(student: dict | None) -> None:
    if not student or not student.get("rollNumber"):
        return
    try:
        ensure_legacy_category_subcategories()
        for item in db.verification_items().find():
            code = f"{CATEGORY_PREFIX}{item['code']}"
            if not _category_item_enabled(item):
                continue
            if not is_student_in_years(student.get("year"), item.get("years")):
                db.requests().delete_one({"rollNumber": student["rollNumber"], "subjectCode": code})
                continue
            faculty_id = category_item_faculty(item, student)
            if not faculty_id:
                db.requests().delete_one({"rollNumber": student["rollNumber"], "subjectCode": code})
                continue
            category = db.verification_categories().find_one({"code": item.get("categoryCode")})
            subcategory = db.verification_subcategories().find_one({"code": item.get("subcategoryCode")})
            if not category or not subcategory:
                continue
            existing = db.requests().find_one({"rollNumber": student["rollNumber"], "subjectCode": code})
            fields = {
                **_student_fields(student), "subjectCode": code, "subjectName": item["name"],
                "facultyId": faculty_id, "reason": f"Category verification: {item['code']}",
                "categoryCode": category["code"], "categoryName": category["name"],
                "subcategoryCode": subcategory["code"], "subcategoryName": subcategory["name"],
                "verificationItemCode": item["code"], "assignmentMode": item["assignmentMode"],
                "requestsEnabled": True,
            }
            if existing is None or existing.get("facultyId") != faculty_id:
                fields.update(_BLANK_REVIEW)
            db.upsert(db.requests(), {"rollNumber": student["rollNumber"], "subjectCode": code},
                      fields, insert_only=dict(_BLANK_REVIEW))
    except Exception:  # noqa: BLE001
        log.exception("Failed to ensure category verification requests for student %s", student.get("rollNumber"))


def category_item_faculty(item: dict, student: dict) -> str | None:
    if item.get("assignmentMode") == "mentor":
        return s(student.get("mentorFacultyId")) or None

    mappings = item.get("facultyAssignments") or []
    if mappings:
        for mapping in mappings:
            if (normalize_year_token(mapping.get("year")) == normalize_year_token(student.get("year"))
                    and (not s(mapping.get("branch")) or upper(mapping.get("branch")) == upper(student.get("branch")))
                    and (not s(mapping.get("section")) or upper(mapping.get("section")) == upper(student.get("section")))):
                return s(mapping.get("facultyId")) or None
        return None

    # Keep previously configured global-faculty items working until they are edited.
    if is_student_in_years(student.get("year"), item.get("years")):
        return s(item.get("facultyId")) or None
    return None


def ensure_legacy_category_subcategories() -> None:
    for item in db.verification_items().find({"$or": [
            {"subcategoryCode": {"$exists": False}}, {"subcategoryCode": None}, {"subcategoryCode": ""}]}):
        category_code = s(item.get("categoryCode"))
        if not category_code:
            continue
        category = db.verification_categories().find_one({"code": category_code})
        if not category:
            continue
        subcategory = db.verification_subcategories().find_one({"categoryCode": category_code, "name": "General"})
        if not subcategory:
            code = f"{category_code}-general"
            subcategory = db.verification_subcategories().find_one({"code": code})
            if not subcategory:
                subcategory = db.upsert(
                    db.verification_subcategories(),
                    {"code": code},
                    {"categoryCode": category_code, "name": "General"},
                )
        db.verification_items().update_one(
            {"_id": item["_id"]},
            {"$set": db.touch({"subcategoryCode": subcategory["code"]})},
        )


# --- cascades -------------------------------------------------------------------------------
def cascade_faculty_id(old: str, new: str) -> None:
    """A faculty ID changed: re-point every record that references it."""
    if not old or not new or old == new:
        return
    db.requests().update_many({"facultyId": old}, {"$set": db.touch({"facultyId": new})})
    db.students().update_many({"mentorFacultyId": old}, {"$set": db.touch({"mentorFacultyId": new})})
    db.objective_approvals().update_many({"facultyId": old}, {"$set": db.touch({"facultyId": new})})
    db.verification_items().update_many({"facultyId": old}, {"$set": db.touch({"facultyId": new})})
    for item in db.verification_items().find({"facultyAssignments.facultyId": old}):
        assignments = [
            {**assignment, "facultyId": new if assignment.get("facultyId") == old else assignment.get("facultyId")}
            for assignment in item.get("facultyAssignments", [])
        ]
        db.verification_items().update_one(
            {"_id": item["_id"]},
            {"$set": db.touch({"facultyAssignments": assignments})},
        )
    db.allocations().update_many({"facultyId": old}, {"$set": db.touch({"facultyId": new})})
    # Subjects reference faculty inside arrays; rewrite them so later syncs don't revert the change.
    for sub in db.subjects().find({"$or": [{"facultyIds": old}, {"sectionFaculty.facultyId": old}]}):
        db.subjects().update_one({"_id": sub["_id"]}, {"$set": db.touch({
            "facultyIds": [new if x == old else x for x in sub.get("facultyIds", [])],
            "sectionFaculty": [{**x, "facultyId": new if x.get("facultyId") == old else x.get("facultyId")}
                               for x in sub.get("sectionFaculty", [])],
        })})


def cascade_subject_code(old: str, new: str, branch: str | None) -> None:
    if old and new and old != new:
        flt = {"subjectCode": old, **({"branch": branch} if branch else {})}
        db.requests().update_many(flt, {"$set": db.touch({"subjectCode": new})})
        db.allocations().update_many({"subjectCode": old}, {"$set": db.touch({"subjectCode": new})})


def cascade_subject_name(code: str, name: str, branch: str | None) -> None:
    if code and name:
        flt = {"subjectCode": code, **({"branch": branch} if branch else {})}
        db.requests().update_many(flt, {"$set": db.touch({"subjectName": name})})


def cascade_student_name(roll: str, name: str) -> None:
    if roll and name:
        db.requests().update_many({"rollNumber": roll}, {"$set": db.touch({"studentName": name})})
