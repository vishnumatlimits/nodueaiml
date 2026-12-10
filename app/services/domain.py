"""Request classification, grouping and analytics (pure functions, no I/O)."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Iterable

from ..constants import (APPROVED, CATEGORY_PREFIX, DENIED_STATUSES, MENTOR_PREFIX, OBJECTIVE_PREFIX, PENDING_FACULTY,
                         PENDING_HOD)
from ..utils import approval_row_key, natural_key, s, upper, year_key


# --- classification ---------------------------------------------------------------------
def is_mentor_request(r: dict) -> bool:
    reason, code = r.get("reason") or "", r.get("subjectCode") or ""
    return reason.startswith(("Mentor objective:", "Mentor objectives:")) or code.startswith(MENTOR_PREFIX)


def is_objective_request(r: dict) -> bool:
    reason, code = r.get("reason") or "", r.get("subjectCode") or ""
    return reason.startswith("Objective approval:") or code.startswith(OBJECTIVE_PREFIX)


def is_category_request(r: dict) -> bool:
    reason, code = r.get("reason") or "", r.get("subjectCode") or ""
    return reason.startswith("Category verification:") or code.startswith(CATEGORY_PREFIX)


def enabled_request_filter(criteria: dict | None = None) -> dict:
    """Match active requests while keeping legacy records active by default."""
    return {"$and": [criteria or {}, {"requestsEnabled": {"$ne": False}}]}


def partition_requests(rows: Iterable[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {"subject": [], "mentor": [], "objective": [], "category": [], "general": []}
    for r in rows:
        if is_mentor_request(r):
            out["mentor"].append(r)
        elif is_objective_request(r):
            out["objective"].append(r)
        elif is_category_request(r):
            out["category"].append(r)
        elif r.get("subjectCode"):
            out["subject"].append(r)
        else:
            out["general"].append(r)
    return out


def pick_best_mentor_request(rows: list[dict]) -> dict | None:
    if not rows:
        return None
    priority = {APPROVED: 5, "Rejected by Faculty": 4, "Rejected by HOD": 4, PENDING_HOD: 3, PENDING_FACULTY: 2}

    def key(r: dict):
        ts = r.get("updatedAt")
        return (priority.get(r.get("status"), 1), ts.timestamp() if ts else 0)

    return max(rows, key=key)


# --- grouping ---------------------------------------------------------------------------
def group_subjects(rows: list[dict]) -> list[dict]:
    groups: "OrderedDict[str, dict]" = OrderedDict()
    for r in rows:
        key = r.get("subjectCode") or r.get("subjectName") or "Unknown"
        g = groups.setdefault(key, {"subjectCode": r.get("subjectCode") or "",
                                    "subjectName": r.get("subjectName") or "Unknown Subject", "rows": []})
        g["rows"].append(r)
    result = sorted(groups.values(), key=lambda g: natural_key(g["subjectCode"]))
    for g in result:
        g["rows"].sort(key=approval_row_key)
        g["pendingRows"] = [r for r in g["rows"] if r.get("status") != APPROVED]
        g["pendingCount"] = len(g["pendingRows"])
        g["totalCount"] = len(g["rows"])
    return result


def group_by_year_section_department(rows: list[dict]) -> list[dict]:
    tree: dict[str, dict[str, dict[str, list]]] = {}
    for r in rows:
        year = s(r.get("year")) or "No Year"
        section = s(r.get("section")) or "No Section"
        dept = s(r.get("department")) or "Unassigned Department"
        tree.setdefault(year, {}).setdefault(section, {}).setdefault(dept, []).append(r)
    return [
        {"year": year, "sections": [
            {"section": section, "departments": [
                {"department": dept, "rows": sorted(dept_rows, key=approval_row_key)}
                for dept, dept_rows in sorted(sections[section].items(), key=lambda kv: natural_key(kv[0]))]}
            for section in sorted(sections, key=natural_key)]}
        for year, sections in sorted(tree.items(), key=lambda kv: year_key(kv[0]))
    ]


def group_mentor_requests(rows: list[dict]) -> list[dict]:
    by_subject: "OrderedDict[str, dict]" = OrderedDict()
    for r in rows:
        code = s(r.get("subjectCode"))
        name = s(r.get("subjectName") or r.get("reason")) or "General Mentor Subject"
        g = by_subject.setdefault(code or name, {"subjectCode": code, "subjectName": name, "rows": []})
        g["rows"].append(r)
    result = []
    for g in sorted(by_subject.values(), key=lambda g: natural_key(g["subjectName"] or g["subjectCode"])):
        result.append({"subjectCode": g["subjectCode"], "subjectName": g["subjectName"],
                       "years": group_by_year_section_department(g["rows"])})
    return result


# --- analytics --------------------------------------------------------------------------
def _unique_students(rows: Iterable[dict]) -> int:
    return len({upper(r.get("rollNumber")) for r in rows if upper(r.get("rollNumber"))})


def _bucket(row: dict, use_assignment_pair: bool) -> str:
    status = s(row.get("status"))
    if status == APPROVED or (use_assignment_pair and row.get("assignment1") and row.get("assignment2")):
        return "approved"
    return "denied" if status in DENIED_STATUSES else "pending"


def _rate(approved: int, total: int) -> int:
    return round(approved / total * 100) if total else 0


def build_faculty_analytics(parts: dict[str, list[dict]]) -> dict[str, Any]:
    spec = [("subject", "Subject approvals", True), ("mentor", "Mentor approvals", True),
            ("objective", "Objective approvals", True), ("category", "Category-wise approvals", True),
            ("general", "General approvals", False)]
    categories = []
    for key, label, pair in spec:
        rows = parts.get(key, [])
        t = {"approved": 0, "pending": 0, "denied": 0, "actionablePending": 0}
        for r in rows:
            t[_bucket(r, pair)] += 1
            if s(r.get("status")) == PENDING_FACULTY:
                t["actionablePending"] += 1
        categories.append({"key": key, "label": label, "total": len(rows), "students": _unique_students(rows),
                           **t, "approvalRate": _rate(t["approved"], len(rows))})
    overall = {k: sum(c[k] for c in categories)
               for k in ("total", "students", "approved", "pending", "denied", "actionablePending")}
    overall["approvalRate"] = _rate(overall["approved"], overall["total"])
    return {"categories": categories, "overall": overall}


def build_hod_analytics(all_requests: list[dict]) -> dict[str, Any]:
    parts = partition_requests(all_requests)
    spec = [("subject", "Subject approvals"), ("mentor", "Mentor approvals"),
            ("objective", "Objective approvals"), ("category", "Category-wise approvals"),
            ("general", "General approvals")]
    categories = []
    for key, label in spec:
        rows = parts[key]
        t = {"approved": 0, "pending": 0, "denied": 0, "pendingHod": 0, "pendingFaculty": 0}
        for r in rows:
            st = s(r.get("status"))
            if st == APPROVED:
                t["approved"] += 1
            elif st in DENIED_STATUSES:
                t["denied"] += 1
            else:
                t["pending"] += 1
            t["pendingHod"] += st == PENDING_HOD
            t["pendingFaculty"] += st == PENDING_FACULTY
        categories.append({"key": key, "label": label, "total": len(rows), "students": _unique_students(rows),
                           **t, "approvalRate": _rate(t["approved"], len(rows))})
    keys = ("total", "students", "approved", "pending", "denied", "pendingHod", "pendingFaculty")
    overall = {k: sum(c[k] for c in categories) for k in keys}
    overall["approvalRate"] = _rate(overall["approved"], overall["total"])
    return {"categories": categories, "overall": overall}
