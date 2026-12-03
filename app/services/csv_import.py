"""CSV imports for students, faculty, subjects and allotments (validated, with a clear summary)."""
from __future__ import annotations

import csv
import io

from .. import db
from ..constants import ROLE_FACULTY, ROLE_HOD
from ..core.security import hash_password
from ..utils import s, upper
from . import admin, sync
from .admin import Result, fail, ok

SAMPLE_SUBJECT_ALLOCATION = "rollNumber\n21A01\n21A02\n21A05\n"
SAMPLE_SUBJECTS = ("subjectCode,subjectName,branch,year,semester,facultyId\n"
                   "CS101,Programming Fundamentals,CSE,II,I,\nCS102,Data Structures,CSM,II,I,\n")
SAMPLE_FACULTY = "name,facultyId,password,department,role\nSample Faculty,FAC001,ReplaceWithTempPassword,CSE,faculty\n"
SAMPLE_STUDENTS = ("rollNumber,name,branch,department,year,semester,section,mentorFacultyId\n"
                   "24695A4006,Sample Student,CSM,CSE (AI & ML),II,I,A,FAC001\n")

MAX_BYTES = 2 * 1024 * 1024


def _read(data: bytes) -> list[dict[str, str]]:
    if len(data) > MAX_BYTES:
        raise ValueError("CSV file is too large (limit 2 MB).")
    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("The CSV file is empty.")
    reader.fieldnames = [(h or "").strip().lower() for h in reader.fieldnames]
    return [{k: (v or "").strip() for k, v in row.items() if k} for row in reader if any((v or "").strip() for v in row.values())]


def import_students(data: bytes) -> Result:
    try:
        rows = _read(data)
    except ValueError as exc:
        return fail(str(exc))
    if rows and not {"rollnumber", "name"} <= set(rows[0]):
        return fail("Students CSV must include rollNumber and name columns.")
    count = 0
    for r in rows:
        roll, name = r.get("rollnumber"), r.get("name")
        if not roll or not name:
            continue
        db.upsert(db.students(), {"rollNumber": roll}, {
            "rollNumber": roll, "name": name, "branch": r.get("branch") or None, "department": r.get("department") or None,
            "year": r.get("year") or None, "semester": r.get("semester") or None, "section": r.get("section") or None,
            "mentorFacultyId": r.get("mentorfacultyid") or None})
        count += 1
    if count:
        sync.ensure_objective_requests_for_all()
    return ok(f"Imported {count} student(s).")


def import_faculty(data: bytes) -> Result:
    """All-or-nothing: any invalid row aborts the whole import so you never get a half-applied file."""
    try:
        rows = _read(data)
        if not rows:
            raise ValueError("Faculty CSV contains no data rows.")
        if not {"name", "facultyid", "department"} <= set(rows[0]):
            raise ValueError("Faculty CSV must include name, facultyId, and department columns.")
        seen: set[str] = set()
        prepared = []
        for i, r in enumerate(rows, start=2):
            name, fid, dept = r.get("name", ""), r.get("facultyid", ""), r.get("department", "")
            role = r.get("role", "").lower()
            if not (name and fid and dept):
                raise ValueError(f"Row {i} must include name, facultyId, and department.")
            if fid.lower() in seen:
                raise ValueError(f"Duplicate facultyId in file: {fid}")
            if role and role not in (ROLE_FACULTY, ROLE_HOD):
                raise ValueError(f"Row {i} has an invalid role “{role}”.")
            seen.add(fid.lower())
            prepared.append((name, fid, dept, r.get("password", ""), role))
        existing = {f["facultyId"]: f for f in db.faculties().find({"facultyId": {"$in": [p[1] for p in prepared]}})}
        for name, fid, dept, pw, role in prepared:
            if fid not in existing and not pw:
                raise ValueError(f"A password is required for new faculty ID {fid}.")
        for name, fid, dept, pw, role in prepared:
            fields = {"name": name, "facultyId": fid, "department": dept,
                      "role": role or (existing.get(fid) or {}).get("role") or ROLE_FACULTY}
            if pw:
                fields["password"] = hash_password(pw)
            db.upsert(db.faculties(), {"facultyId": fid}, fields)
        return ok(f"Imported {len(prepared)} faculty record(s).")
    except ValueError as exc:
        return fail(str(exc))


def import_subjects(data: bytes) -> Result:
    try:
        rows = _read(data)
        if rows and not {"subjectcode", "subjectname"} <= set(rows[0]):
            raise ValueError("Subjects CSV must include subjectCode and subjectName columns.")
        offerings: dict[tuple, dict] = {}
        for r in rows:
            code, name = r.get("subjectcode", ""), r.get("subjectname", "")
            if not code or not name:
                raise ValueError("Every subject row must include subjectCode and subjectName.")
            branch = r.get("branch", "")
            offerings[(upper(code), upper(branch))] = {**r, "code": code, "name": name, "branch": branch}
    except ValueError as exc:
        return fail(str(exc))
    for o in offerings.values():
        sub = db.upsert(db.subjects(), {"subjectCode": o["code"], "branch": o["branch"] or None}, {
            "subjectCode": o["code"], "subjectName": o["name"], "branch": o["branch"] or None,
            "branches": [o["branch"]] if o["branch"] else [], "year": o.get("year") or None,
            "semester": o.get("semester") or None, "facultyIds": [o["facultyid"]] if o.get("facultyid") else []},
            insert_only={"sectionFaculty": []})
        sync.refresh_subject(sub)
    return ok(f"Imported {len(offerings)} subject offering(s).")


def import_allotments(data: bytes, form: dict) -> Result:
    rolls = []
    for line in data.decode("utf-8-sig", errors="replace").splitlines():
        first = line.split(",")[0].strip()
        if first and first.lower() != "rollnumber":
            rolls.append(first)
    return admin.allocate_students(form, rolls)
