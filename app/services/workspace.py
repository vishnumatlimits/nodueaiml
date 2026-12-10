"""Read models for the faculty and HOD pages (what each screen needs, nothing more)."""
from __future__ import annotations

from typing import Any

from .. import db
from ..constants import APPROVED, MENTOR_PREFIX, OBJECTIVE_PREFIX, PENDING_FACULTY, PENDING_HOD
from ..utils import approval_row_key, natural_key, s, upper, year_key
from .domain import (build_faculty_analytics, build_hod_analytics, group_by_year_section_department,
                     enabled_request_filter,
                     group_mentor_requests, group_subjects, is_category_request, is_mentor_request, is_objective_request,
                     partition_requests)
from .student_status import subject_faculty_assignments


# --- faculty ----------------------------------------------------------------------------------
class FacultyWorkspace:
    """All requests visible to one faculty member, split by category."""

    def __init__(self, me: dict):
        self.me = me
        flt = enabled_request_filter(
            {"$or": [{"facultyId": me["facultyId"]}, {"facultyId": {"$exists": False}}, {"facultyId": None}]})
        self.rows = db.with_ids(list(db.requests().find(flt).sort("createdAt", -1)))
        self.parts = partition_requests(self.rows)

    @property
    def analytics(self) -> dict:
        return build_faculty_analytics(self.parts)

    @property
    def subject_groups(self) -> list[dict]:
        return group_subjects(self.parts["subject"])

    @property
    def sidebar_subjects(self) -> list[dict]:
        return [{"code": g["subjectCode"], "name": g["subjectName"]} for g in self.subject_groups if g["subjectCode"]]

    @property
    def mentor_groups(self) -> list[dict]:
        rows = sorted((r for r in self.parts["mentor"] if (r.get("subjectCode") or "").startswith(MENTOR_PREFIX)),
                      key=approval_row_key)
        return group_mentor_requests(rows)

    @property
    def mentor_rows(self) -> list[dict]:
        return sorted(self.parts["mentor"], key=approval_row_key)

    @property
    def objective_groups(self) -> list[dict]:
        objectives = list(db.objective_approvals().find({"facultyId": self.me["facultyId"]}).sort("name", 1))
        by_code: dict[str, list[dict]] = {}
        for r in self.parts["objective"]:
            by_code.setdefault((r.get("subjectCode") or "").strip() or (r.get("subjectName") or "").strip(), []).append(r)
        groups, seen = [], set()
        for o in objectives:
            key = f"{OBJECTIVE_PREFIX}{o['code']}"
            rows = sorted(by_code.get(key, []), key=approval_row_key)
            groups.append({"code": o["code"], "scopeCode": key, "name": o["name"], "years": o.get("years") or [],
                           "rows": rows, "grouped": group_by_year_section_department(rows)})
            seen.add(key)
        for key, rows in by_code.items():  # legacy rows whose objective definition no longer exists
            if key not in seen:
                rows = sorted(rows, key=approval_row_key)
                groups.append({"code": key, "scopeCode": key, "name": rows[0].get("subjectName") or "Objective",
                               "years": [], "rows": rows, "grouped": group_by_year_section_department(rows)})
        return groups

    @property
    def category_groups(self) -> list[dict]:
        return category_approval_groups(self.parts["category"])

    @property
    def mentees(self) -> list[dict]:
        return list(db.students().find({"mentorFacultyId": self.me["facultyId"]}).sort("rollNumber", 1))


# --- HOD ----------------------------------------------------------------------------------------
def hod_analytics() -> dict:
    rows = list(db.requests().find(enabled_request_filter(), {"status": 1, "subjectCode": 1, "reason": 1, "rollNumber": 1,
                                                               "assignment1": 1, "assignment2": 1}))
    return build_hod_analytics(rows)


def hod_own_requests(me: dict) -> list[dict]:
    return db.with_ids(list(db.requests().find(enabled_request_filter({"facultyId": me["facultyId"]})).sort("createdAt", -1)))


def category_approval_groups(rows: list[dict]) -> list[dict]:
    category_list = list(db.verification_categories().find().sort("createdAt", 1))
    item_list = list(db.verification_items().find().sort("createdAt", 1))
    subcategory_list = list(db.verification_subcategories().find().sort("createdAt", 1))
    categories = {category["code"]: category for category in category_list}
    items = {item["code"]: item for item in item_list}
    subcategories = {subcategory["code"]: subcategory for subcategory in subcategory_list}
    category_order = {doc["code"]: index for index, doc in enumerate(category_list, 1)}
    subcategory_order = {}
    item_order = {}
    for subcategory in subcategory_list:
        subcategory_order.setdefault(subcategory["categoryCode"], {})[subcategory["code"]] = (
            len(subcategory_order.get(subcategory["categoryCode"], {})) + 1
        )
    for item in item_list:
        item_order.setdefault(item.get("subcategoryCode"), {})[item["code"]] = (
            len(item_order.get(item.get("subcategoryCode"), {})) + 1
        )
    grouped: dict[str, dict[str, dict[str, list[dict]]]] = {}
    for row in rows:
        category_code = s(row.get("categoryCode"))
        subcategory_code = s(row.get("subcategoryCode")) or "general"
        item_code = s(row.get("verificationItemCode"))
        if not category_code or not item_code:
            continue
        grouped.setdefault(category_code, {}).setdefault(subcategory_code, {}).setdefault(item_code, []).append(row)

    result = []
    for category_code, subcategory_groups in sorted(
        grouped.items(),
        key=lambda pair: category_order.get(pair[0], 9999),
    ):
        category = categories.get(category_code, {})
        subcategory_groups_out = []
        for subcategory_code, item_rows in sorted(
            subcategory_groups.items(),
            key=lambda pair: subcategory_order.get(category_code, {}).get(pair[0], 9999),
        ):
            subcategory = subcategories.get(subcategory_code, {})
            item_groups = []
            for item_code, rows_for_item in sorted(
                item_rows.items(),
                key=lambda pair: item_order.get(subcategory_code, {}).get(pair[0], 9999),
            ):
                item = items.get(item_code, {})
                sorted_rows = sorted(rows_for_item, key=approval_row_key)
                item_groups.append({
                    "code": item_code,
                    "serial": (
                        f"{category_order.get(category_code, 0)}."
                        f"{subcategory_order.get(category_code, {}).get(subcategory_code, 0)}."
                        f"{item_order.get(subcategory_code, {}).get(item_code, 0)}"
                    ),
                    "name": item.get("name") or sorted_rows[0].get("subjectName") or item_code,
                    "assignmentMode": item.get("assignmentMode") or sorted_rows[0].get("assignmentMode") or "faculty",
                    "rows": sorted_rows,
                    "grouped": group_by_year_section_department(sorted_rows),
                })
            first_row = next(iter(item_rows.values()))[0]
            subcategory_groups_out.append({
                "code": subcategory_code,
                "serial": (
                    f"{category_order.get(category_code, 0)}."
                    f"{subcategory_order.get(category_code, {}).get(subcategory_code, 0)}"
                ),
                "name": subcategory.get("name") or first_row.get("subcategoryName") or "General",
                "items": item_groups,
            })
        first_row = next(iter(next(iter(subcategory_groups.values())).values()))[0]
        result.append({
            "code": category_code,
            "serial": category_order.get(category_code, len(result) + 1),
            "name": category.get("name") or first_row.get("categoryName") or category_code,
            "subcategories": subcategory_groups_out,
        })
    return result


def hod_category_groups(me: dict) -> list[dict]:
    return category_approval_groups(
        [row for row in hod_own_requests(me) if is_category_request(row)])


def hod_subject_groups(me: dict) -> list[dict]:
    rows = [r for r in hod_own_requests(me) if r.get("subjectCode") and not is_mentor_request(r) and not is_objective_request(r)]
    return group_subjects(rows)


def subject_category_view(group: dict, year: str = "", section: str = "") -> dict:
    rows = group["rows"]
    years = sorted({s(row.get("year")) or "No Year" for row in rows}, key=natural_key)
    selected_year = year if year in years else ""
    sections = sorted({
        s(row.get("section")) or "No Section" for row in rows
        if selected_year and (s(row.get("year")) or "No Year") == selected_year
    }, key=natural_key)
    selected_section = section if section in sections else ""
    selected_rows = [
        row for row in rows
        if selected_year and selected_section
        and (s(row.get("year")) or "No Year") == selected_year
        and (s(row.get("section")) or "No Section") == selected_section
    ]
    return {
        "year_options": years,
        "section_options": sections,
        "selected_year": selected_year,
        "selected_section": selected_section,
        "selected_group": {
            **group,
            "rows": selected_rows,
            "totalCount": len(selected_rows),
            "pendingCount": sum(row.get("status") != APPROVED for row in selected_rows),
        },
    }


def hod_mentee_groups(me: dict) -> list[dict]:
    rows = sorted((r for r in hod_own_requests(me) if is_mentor_request(r)), key=approval_row_key)
    return group_mentor_requests(rows)


def students_by_department() -> list[dict]:
    pending = {upper(r["rollNumber"]) for r in db.requests().find(
        enabled_request_filter({"status": {"$in": [PENDING_FACULTY, PENDING_HOD]}}),
        {"rollNumber": 1}) if r.get("rollNumber")}
    tree: dict[str, dict[str, dict[str, list]]] = {}
    for st in db.students().find().sort("rollNumber", 1):
        dept = s(st.get("department")) or "Unassigned Department"
        year, section = s(st.get("year")) or "No Year", s(st.get("section")) or "No Section"
        tree.setdefault(dept, {}).setdefault(year, {}).setdefault(section, []).append({
            "name": st.get("name") or "-", "rollNumber": st.get("rollNumber") or "-",
            "approvalStatus": "Pending" if upper(st.get("rollNumber")) in pending else "Approved",
            "hodApproved": bool((st.get("hodApproval") or {}).get("approved"))})
    return [{"department": dept, "count": sum(len(v) for y in years.values() for v in y.values()), "years": [
        {"year": year, "count": sum(len(v) for v in sections.values()), "sections": [
            {"section": sec, "students": sorted(sections[sec], key=lambda x: upper(x["rollNumber"]))}
            for sec in sorted(sections, key=natural_key)]}
        for year, sections in sorted(years.items(), key=lambda kv: year_key(kv[0]))]}
        for dept, years in sorted(tree.items(), key=lambda kv: natural_key(kv[0]))]


def student_pending_approvals(roll: str) -> dict | None:
    roll = s(roll)
    student = db.students().find_one({"rollNumber": db.ci_exact(roll)}) if roll else None
    if not student:
        return None
    assignments = subject_faculty_assignments(student)
    pending = [r for r in db.requests().find(
        enabled_request_filter({"rollNumber": student["rollNumber"]})).sort("createdAt", -1)
               if s(r.get("status")) in (PENDING_FACULTY, PENDING_HOD)]
    pending = [r for r in pending if is_mentor_request(r) or is_objective_request(r) or
               is_category_request(r) or
               (assignments.get(upper(r.get("subjectCode"))) and
                s(r.get("facultyId")) == assignments[upper(r.get("subjectCode"))])]
    names = {f["facultyId"]: f.get("name") or f["facultyId"] for f in db.faculties().find(
        {"facultyId": {"$in": list({r.get("facultyId") for r in pending if r.get("facultyId")})}})}
    groups: dict[str, dict] = {}
    for r in pending:
        fid = s(r.get("facultyId")) or "UNASSIGNED"
        g = groups.setdefault(fid, {"facultyId": "" if fid == "UNASSIGNED" else fid,
                                    "facultyName": names.get(fid, fid if fid != "UNASSIGNED" else "Unassigned"),
                                    "requests": []})
        g["requests"].append({"id": str(r["_id"]), "subjectCode": r.get("subjectCode") or "",
                              "subjectName": r.get("subjectName") or r.get("reason") or "No-due request",
                              "status": r.get("status") or PENDING_FACULTY, "reason": r.get("reason") or "",
                              "facultyNote": r.get("facultyNote") or "", "adminNote": r.get("adminNote") or ""})
    approvals = sorted(groups.values(), key=lambda g: natural_key(g["facultyName"]))
    hod = student.get("hodApproval") or {}
    return {"student": {k: student.get(k) or "" for k in ("rollNumber", "name", "branch", "year", "section", "semester")}
                       | {"department": student.get("department") or student.get("branch") or "",
                          "hodApproval": {"approved": bool(hod.get("approved")), "approvedAt": hod.get("approvedAt")}},
            "pendingApprovals": approvals, "overallStatus": PENDING_FACULTY if approvals else APPROVED,
            "totalPending": len(pending)}


def force_approved_items() -> list[dict]:
    approved = list(db.students().find({"hodApproval.approved": True}).sort(
        [("hodApproval.updatedAt", -1), ("rollNumber", 1)]))
    rows_by_roll: dict[str, list[dict]] = {}
    for r in db.requests().find(enabled_request_filter(
            {"rollNumber": {"$in": [a["rollNumber"] for a in approved]}})).sort("createdAt", -1):
        rows_by_roll.setdefault(upper(r.get("rollNumber")), []).append(r)
    items = []
    for st in approved:
        rows = rows_by_roll.get(upper(st["rollNumber"]), [])
        def summarize(sel, name_key):
            seen, out = set(), []
            for r in rows:
                if not sel(r):
                    continue
                key = f"{r.get('subjectCode') or 'GENERAL'}::{r.get('subjectName') or ''}"
                if key in seen:
                    continue
                seen.add(key)
                out.append({"code": r.get("subjectCode") or "", "name": r.get(name_key) or r.get("subjectName") or "General",
                            "status": r.get("status") or PENDING_FACULTY})
            return out
        h = st.get("hodApproval") or {}
        items.append({"rollNumber": st["rollNumber"], "name": st.get("name") or "-",
                      "department": st.get("department") or st.get("branch") or "Unassigned",
                      "year": st.get("year") or "-", "section": st.get("section") or "-",
                      "approvedAt": h.get("approvedAt"), "approvedBy": h.get("approvedBy"),
                      "subjects": summarize(lambda r: not is_mentor_request(r) and not is_objective_request(r), "subjectName"),
                      "mentors": summarize(is_mentor_request, "subjectName"),
                      "objectives": summarize(is_objective_request, "subjectName")})
    return items
