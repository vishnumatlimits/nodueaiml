from app import db
from app.services import sync
from app.services.student_status import build_student_status
from app.services.workspace import student_pending_approvals
from app.utils import approval_row_key, is_student_in_years, normalize_year_token, safe_next
from .conftest import csrf_of, login


def test_pure_helpers():
    assert normalize_year_token("ii") == "2" and normalize_year_token("3RD") == "3"
    assert is_student_in_years("II", ["2"]) and not is_student_in_years("I", ["II"]) and is_student_in_years("I", [])
    assert safe_next("//evil.com", "/x") == "/x" and safe_next("/faculty", "/x") == "/faculty"
    rows = [{"year": "II", "section": "A10", "rollNumber": "b"}, {"year": "I", "section": "A2", "rollNumber": "a"},
            {"year": "II", "section": "A2", "rollNumber": "c"}]
    assert [r["rollNumber"] for r in sorted(rows, key=approval_row_key)] == ["a", "c", "b"]


def test_public_pages(seeded):
    assert seeded.get("/").status_code == 200
    r = seeded.get("/status/21a01")
    assert (r.status_code == 200 and "Programming" in r.text and "Prof. Rao" in r.text
            and "Print / Save as PDF" in r.text and "/static/js/app.js?v=" in r.text
            and "/static/css/app.css?v=" in r.text)
    assert r.headers["cache-control"] == "no-store"
    assert seeded.get("/static/js/app.js").headers["cache-control"] == "no-cache, must-revalidate"
    assert seeded.get("/status/NOPE").status_code == 404
    api = seeded.get("/api/status/21A01").json()
    assert "mentorNotes" not in api["student"] and api["subjects"][0]["hasRequest"]
    assert seeded.get("/status?roll=21a01").headers["location"] == "/status/21A01"


def test_auth_required_and_csrf(seeded):
    assert seeded.get("/faculty").headers["location"] == "/login"
    assert seeded.get("/hod").headers["location"] == "/login"
    r = seeded.post("/login", data={"staffId": "FAC1", "password": "facpass"})
    assert r.status_code == 403                                   # missing CSRF
    tok = csrf_of(seeded)
    assert seeded.post("/login", data={"staffId": "FAC1", "password": "bad", "csrf_token": tok}).status_code == 401


def test_faculty_flow_and_ownership(seeded):
    tok = login(seeded)
    for path in ("/faculty", "/faculty/subjects", "/faculty/subjects/CS101", "/faculty/mentor-approvals",
                 "/faculty/objectives", "/faculty/mentees", "/faculty/profile"):
        assert seeded.get(path).status_code == 200, path
    assert seeded.get("/faculty/subjects/NOPE").status_code == 404
    reqs = list(db.requests().find({"subjectCode": "CS101"}))
    assert len(reqs) == 2
    rid = str(reqs[0]["_id"])
    h = {"X-CSRF-Token": tok}
    r = seeded.post("/faculty/requests/bulk-assignments", headers=h, json={"assignments": {
        rid: {"assignment1": True, "assignment2": True, "facultyNote": ""}}})
    assert r.json()["saved"] == 1
    assert db.requests().find_one({"_id": reqs[0]["_id"]})["status"] == "Approved"
    assert build_student_status(reqs[0]["rollNumber"])["subjects"][0]["assignment2"] is True
    # another faculty member must not touch FAC1's request
    seeded.post("/logout", data={"csrf_token": tok})
    tok2 = login(seeded, "FAC2")
    r = seeded.post(f"/faculty/requests/{rid}/autosave-status", headers={"X-CSRF-Token": tok2}, json={"action": "deny"})
    assert r.status_code == 403


def test_bulk_approve_and_revoke(seeded):
    tok = login(seeded)
    h = {"X-CSRF-Token": tok, "Accept": "application/json"}
    r = seeded.post("/faculty/requests/approve-all", headers=h, json={"scope": "subject", "subjectCode": "CS101", "bulkAction": "approve"})
    assert r.json()["updatedCount"] == 2
    r = seeded.post("/faculty/requests/approve-all", headers=h, json={"scope": "subject", "subjectCode": "CS101", "bulkAction": "revoke"})
    assert r.json()["updatedCount"] == 2
    assert {x["status"] for x in db.requests().find()} == {"Pending Faculty"}


def test_hod_pages_and_final_approval(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    for path in ("/hod", "/hod/approvals/subjects", "/hod/approvals/mentees", "/hod/clearance", "/hod/clearance/21A01",
                 "/hod/approved", "/hod/profile", "/hod/manage/faculty", "/hod/manage/students", "/hod/manage/subjects",
                 "/hod/manage/mentors", "/hod/manage/objectives", "/hod/sample-faculty-csv"):
        assert seeded.get(path).status_code == 200, path
    assert seeded.get("/faculty").headers["location"] == "/hod"
    r = seeded.post("/hod/students/21A01/final-approve", headers={"X-CSRF-Token": tok, "Accept": "application/json"})
    assert r.json() == {"ok": True, "approved": True, "status": "Approved"}
    assert seeded.get("/api/hod/force-approved").json()["items"][0]["rollNumber"] == "21A01"


def test_mentor_requests_do_not_reset_approvals(seeded):
    db.mentor_subjects().insert_one({"code": "feedback", "name": "Feedback", "years": []})
    sync.ensure_mentor_requests_for_faculty("FAC2")
    row = db.requests().find_one({"subjectCode": "MENTOR::feedback"})
    db.requests().update_one({"_id": row["_id"]}, {"$set": {"status": "Approved"}})
    sync.ensure_mentor_requests_for_faculty("FAC2")                  # re-running must be idempotent
    assert db.requests().count_documents({"subjectCode": "MENTOR::feedback"}) == 1
    assert db.requests().find_one({"_id": row["_id"]})["status"] == "Approved"


def test_hod_crud_and_csv_import(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    h = {"X-CSRF-Token": tok}
    r = seeded.post("/hod/faculty/import", headers=h, files={"csv": ("f.csv", b"name,facultyId,password,department,role\nNew Guy,FAC9,pw123,CSE,faculty\n")})
    assert r.status_code == 303 and db.faculties().find_one({"facultyId": "FAC9"})
    bad = seeded.post("/hod/faculty/import", headers=h, files={"csv": ("f.csv", b"name,facultyId,department\nNo Pass,FAC10,CSE\n")})
    assert db.faculties().find_one({"facultyId": "FAC10"}) is None     # all-or-nothing + password required
    seeded.post("/hod/faculty/FAC1/update", headers=h, data={"newFacultyId": "FAC1X"})
    assert db.requests().count_documents({"facultyId": "FAC1X"}) == 2    # cascade kept requests attached
    assert db.subjects().find_one({"subjectCode": "CS101"})["facultyIds"] == ["FAC1X"]
    seeded.post("/hod/students/21A02/delete", headers=h)
    assert db.requests().count_documents({"rollNumber": "21A02"}) == 0
    assert seeded.post("/hod/faculty/HOD1/delete", headers=h).status_code == 303 and db.faculties().find_one({"facultyId": "HOD1"})


def test_error_pages_and_headers(seeded):
    r = seeded.get("/nope")
    assert r.status_code == 404 and "Page not found" in r.text
    assert r.headers["x-frame-options"] == "DENY" and "default-src" in r.headers["content-security-policy"]
    assert seeded.get("/healthz").json() == {"status": "ok"}


def test_hod_clearance_search_and_full_record(seeded):
    login(seeded, "HOD1", "hodpass")
    assert seeded.get("/hod/clearance?roll=21a01").headers["location"] == "/hod/clearance/21A01"
    page = seeded.get("/hod/clearance/21A01").text
    assert "Complete clearance record" in page and "Programming" in page and "Prof. Rao" in page
    assert "Search a student by roll number" in seeded.get("/hod/clearance").text


def test_clearance_category_drilldown(seeded):
    login(seeded, "HOD1", "hodpass")

    departments = seeded.get("/hod/clearance").text
    assert "CSE" in departments and "Asha" not in departments and "Ravi" not in departments

    years = seeded.get("/hod/clearance/category/CSE").text
    assert "Year II" in years and "Asha" not in years

    sections = seeded.get("/hod/clearance/category/CSE/year/II").text
    assert "Section A" in sections and "Asha" not in sections

    students = seeded.get("/hod/clearance/category/CSE/year/II/section/A").text
    assert "Asha" in students and "Ravi" not in students
    assert seeded.get("/hod/clearance/category/CSE/year/NOPE").status_code == 404


def test_subject_approval_category_and_year_section_filter(seeded):
    tok = login(seeded)

    categories = seeded.get("/faculty/subjects").text
    assert "Programming" in categories and "Asha" not in categories and "Ravi" not in categories

    year = seeded.get("/faculty/subjects/CS101?year=II").text
    assert "Select section" in year and "Asha" not in year and "Ravi" not in year

    section = seeded.get("/faculty/subjects/CS101?year=II&section=A").text
    assert "Asha" in section and "Ravi" not in section

    db.requests().update_many({"subjectCode": "CS101"}, {"$set": {"facultyId": "HOD1"}})
    seeded.post("/logout", data={"csrf_token": tok})
    login(seeded, "HOD1", "hodpass")
    hod_categories = seeded.get("/hod/approvals/subjects").text
    assert "Programming" in hod_categories and "Asha" not in hod_categories
    hod_section = seeded.get("/hod/approvals/subjects/CS101?year=II&section=B").text
    assert "Ravi" in hod_section and "Asha" not in hod_section


def test_management_and_approval_groups_start_collapsed(seeded):
    login(seeded, "HOD1", "hodpass")
    students = seeded.get("/hod/manage/students").text
    assert "<details class=\"card\"><summary><span>Student list</span>" in students
    subjects = seeded.get("/hod/manage/subjects").text
    assert "<details class=\"card\"><summary><span>Subjects</span>" in subjects
    mentees = seeded.get("/hod/approvals/mentees").text
    assert "<details open" not in mentees


def test_requests_management_disables_and_restores_without_deleting(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    headers = {"X-CSRF-Token": tok}

    def toggle(kind, record, enabled):
        response = seeded.post(
            f"/hod/requests-management/{kind}/{record['_id']}",
            headers=headers,
            data={"csrf_token": tok, "enabled": str(enabled).lower()},
        )
        assert response.status_code == 303
        seeded.get("/hod/manage/requests")

    management_page = seeded.get("/hod/manage/requests").text
    assert all(label in management_page for label in (
        "Subject requests", "Mentor requests", "Objective requests", "Category-wise requests",
        "Pause and resume",
    ))
    assert "CS101" not in management_page
    year_three_subject = {
        "subjectCode": "CS303", "subjectName": "Year Three Subject", "branch": "CSM",
        "year": "III", "semester": "I",
    }
    db.subjects().insert_one(year_three_subject)
    year_two_page = seeded.get("/hod/manage/requests?year=II").text
    assert "CS101" in year_two_page and "CS303" not in year_two_page
    assert '<details class="grp">' in year_two_page and '<details class="grp" open>' not in year_two_page
    year_three_page = seeded.get("/hod/manage/requests?year=III").text
    assert "CS303" in year_three_page and "CS101" not in year_three_page

    subject = db.subjects().find_one({"subjectCode": "CS101", "branch": "CSM"})
    db.subjects().update_one({"_id": subject["_id"]}, {"$set": {"branches": ["CSM", "EEE"]}})
    subject["branches"] = ["CSM", "EEE"]
    subject_request = db.requests().find_one({"rollNumber": "21A01", "subjectCode": "CS101"})
    other_branch_request = {
        "rollNumber": "synthetic-branch", "branch": "EEE", "subjectCode": "CS101",
        "year": subject["year"], "semester": subject["semester"], "status": "Approved",
    }
    other_branch_request["_id"] = db.requests().insert_one(other_branch_request).inserted_id
    db.requests().update_one({"_id": subject_request["_id"]}, {"$set": {"status": "Approved", "facultyNote": "Kept"}})
    toggle("subject", subject, False)
    sync.refresh_subject(db.subjects().find_one({"_id": subject["_id"]}))
    disabled_subject_request = db.requests().find_one({"_id": subject_request["_id"]})
    assert disabled_subject_request["requestsEnabled"] is False
    assert disabled_subject_request["status"] == "Approved" and disabled_subject_request["facultyNote"] == "Kept"
    assert db.requests().find_one({"_id": other_branch_request["_id"]})["requestsEnabled"] is False
    assert "Programming" not in seeded.get("/status/21A01").text
    toggle("subject", subject, True)
    assert "Programming" in seeded.get("/status/21A01").text
    assert db.requests().find_one({"_id": subject_request["_id"]})["status"] == "Approved"
    assert db.requests().find_one({"_id": other_branch_request["_id"]})["requestsEnabled"] is True

    mentor = {"code": "managed-mentor", "name": "Managed mentor check", "years": ["II"]}
    mentor["_id"] = db.mentor_subjects().insert_one(mentor).inserted_id
    sync.ensure_mentor_requests_for_faculty("FAC2")
    mentor_request = db.requests().find_one({"rollNumber": "21A01", "subjectCode": "MENTOR::managed-mentor"})
    assert mentor_request
    db.requests().update_one({"_id": mentor_request["_id"]}, {"$set": {"status": "Approved"}})
    toggle("mentor", mentor, False)
    sync.ensure_mentor_requests_for_faculty("FAC2")
    assert db.requests().find_one({"_id": mentor_request["_id"]})["requestsEnabled"] is False
    assert "Managed mentor check" not in seeded.get("/status/21A01").text
    toggle("mentor", mentor, True)
    assert db.requests().find_one({"_id": mentor_request["_id"]})["status"] == "Approved"
    assert "Managed mentor check" in seeded.get("/status/21A01").text

    objective = {"code": "managed-objective", "name": "Managed objective",
                 "facultyId": "FAC1", "years": ["II"]}
    objective["_id"] = db.objective_approvals().insert_one(objective).inserted_id
    sync.ensure_objective_requests_for_objective(objective)
    objective_request = db.requests().find_one({"rollNumber": "21A01", "subjectCode": "OBJECTIVE::managed-objective"})
    db.requests().update_one({"_id": objective_request["_id"]}, {"$set": {"status": "Approved"}})
    toggle("objective", objective, False)
    sync.ensure_objective_requests_for_all()
    assert db.requests().find_one({"_id": objective_request["_id"]})["requestsEnabled"] is False
    assert "Managed objective" not in seeded.get("/status/21A01").text
    toggle("objective", objective, True)
    assert db.requests().find_one({"_id": objective_request["_id"]})["status"] == "Approved"

    category = {"code": "managed-category", "name": "Managed category"}
    category["_id"] = db.verification_categories().insert_one(category).inserted_id
    subcategory = {"code": "managed-subcategory", "categoryCode": category["code"], "name": "Managed subcategory"}
    subcategory["_id"] = db.verification_subcategories().insert_one(subcategory).inserted_id
    disabled_subcategory = {
        "code": "managed-disabled-subcategory", "categoryCode": category["code"],
        "name": "Managed disabled subcategory",
    }
    disabled_subcategory["_id"] = db.verification_subcategories().insert_one(disabled_subcategory).inserted_id
    item = {
        "code": "managed-item", "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "Managed category item", "assignmentMode": "faculty", "facultyId": "FAC1", "years": ["II"],
    }
    db.verification_items().insert_one(item)
    disabled_child_item = {
        "code": "managed-disabled-child-item", "categoryCode": category["code"],
        "subcategoryCode": disabled_subcategory["code"], "name": "Managed disabled child item",
        "assignmentMode": "faculty", "facultyId": "FAC1", "years": ["II"],
    }
    db.verification_items().insert_one(disabled_child_item)
    sync.ensure_category_requests_for_all()
    category_request = db.requests().find_one({"rollNumber": "21A01", "subjectCode": "CATEGORY::managed-item"})
    assert category_request
    db.requests().update_one({"_id": category_request["_id"]}, {"$set": {"status": "Approved"}})
    db.requests().update_one(
        {"_id": category_request["_id"]},
        {"$unset": {"categoryCode": "", "subcategoryCode": "", "verificationItemCode": ""}},
    )
    toggle("subcategory", subcategory, False)
    sync.ensure_category_requests_for_all()
    disabled_category_request = db.requests().find_one({"_id": category_request["_id"]})
    assert disabled_category_request["requestsEnabled"] is False
    assert disabled_category_request["verificationItemCode"] == item["code"]
    assert "Managed category item" not in seeded.get("/status/21A01").text
    toggle("subcategory", subcategory, True)
    assert db.requests().find_one({"_id": category_request["_id"]})["status"] == "Approved"
    disabled_child_request = db.requests().find_one({
        "rollNumber": "21A01", "subjectCode": "CATEGORY::managed-disabled-child-item",
    })
    toggle("subcategory", disabled_subcategory, False)
    assert db.requests().find_one({"_id": disabled_child_request["_id"]})["requestsEnabled"] is False
    toggle("category", category, False)
    assert db.requests().find_one({"_id": category_request["_id"]})["requestsEnabled"] is False
    toggle("category", category, True)
    assert db.requests().find_one({"_id": category_request["_id"]})["status"] == "Approved"
    assert db.requests().find_one({"_id": disabled_child_request["_id"]})["requestsEnabled"] is False
    assert "Managed category item" in seeded.get("/status/21A01").text
    assert "Managed disabled child item" not in seeded.get("/status/21A01").text


def test_category_verification_faculty_and_mentor_assignments(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    headers = {"X-CSRF-Token": tok}
    db.students().insert_one({
        "rollNumber": "21A03", "name": "Mina", "branch": "CSM", "department": "CSE",
        "year": "III", "semester": "I", "section": "A", "mentorFacultyId": "FAC2",
    })

    created = seeded.post("/hod/verification-categories", headers=headers, data={
        "csrf_token": tok, "name": "Academic credentials",
    })
    assert created.status_code == 303
    category = db.verification_categories().find_one({"name": "Academic credentials"})
    assert category

    created = seeded.post("/hod/verification-subcategories", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "name": "Digital credentials",
    })
    assert created.status_code == 303
    subcategory = db.verification_subcategories().find_one({"name": "Digital credentials"})

    created = seeded.post("/hod/verification-items", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "DigiLocker verification", "assignmentMode": "faculty",
        "assignmentYears": ["II", "II"], "assignmentBranches": ["CSM", "CSM"],
        "assignmentSections": ["A", "B"], "assignmentFacultyIds": ["FAC1", "FAC1"],
    })
    assert created.status_code == 303
    fixed_item = db.verification_items().find_one({"name": "DigiLocker verification"})
    fixed_requests = list(db.requests().find({"verificationItemCode": fixed_item["code"]}))
    assert {row["rollNumber"] for row in fixed_requests} == {"21A01", "21A02"}
    assert {row["facultyId"] for row in fixed_requests} == {"FAC1"}

    created = seeded.post("/hod/verification-items", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "Internship proof",
        "assignmentMode": "mentor", "years": ["III"],
    })
    assert created.status_code == 303
    mentor_item = db.verification_items().find_one({"name": "Internship proof"})
    mentor_requests = list(db.requests().find({"verificationItemCode": mentor_item["code"]}))
    assert [(row["rollNumber"], row["facultyId"]) for row in mentor_requests] == [("21A03", "FAC2")]

    created = seeded.post("/hod/verification-items", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "Department release", "assignmentMode": "faculty",
        "assignmentYears": ["III"], "assignmentBranches": ["CSM"],
        "assignmentSections": ["A"], "assignmentFacultyIds": ["HOD1"],
    })
    assert created.status_code == 303
    hod_item = db.verification_items().find_one({"name": "Department release"})
    assert "Department release" in seeded.get("/hod/approvals/categories").text
    hod_request = db.requests().find_one({"verificationItemCode": hod_item["code"]})
    result = seeded.post(
        f"/hod/requests/{hod_request['_id']}/autosave-status",
        headers={"X-CSRF-Token": tok, "Accept": "application/json"},
        json={"action": "approve"},
    )
    assert result.json()["status"] == "Approved"

    db.requests().update_one(
        {"rollNumber": "21A01", "subjectCode": f"CATEGORY::{fixed_item['code']}"},
        {"$set": {"status": "Approved", "assignment1": True}},
    )
    from app.services.sync import ensure_category_requests_for_all
    ensure_category_requests_for_all()
    assert db.requests().find_one(
        {"rollNumber": "21A01", "subjectCode": f"CATEGORY::{fixed_item['code']}"})["status"] == "Approved"

    seeded.post("/logout", data={"csrf_token": tok})
    faculty_token = login(seeded, "FAC1")
    page = seeded.get("/faculty/category-approvals").text
    assert "Academic credentials" in page and "Digital credentials" in page and "DigiLocker verification" in page
    assert "Internship proof" not in page
    assert seeded.get("/status/21A01").status_code == 200
    status_page = seeded.get("/status/21A01").text
    assert ("DigiLocker verification" in status_page and "Digital credentials" in status_page
            and "Faculty: Prof. Rao" in status_page)
    mentor_status_page = seeded.get("/status/21A03").text
    assert "Mentor: Prof. Sen" in mentor_status_page

    row = db.requests().find_one({"rollNumber": "21A02", "subjectCode": f"CATEGORY::{fixed_item['code']}"})
    approved = seeded.post(
        "/faculty/requests/approve-all",
        headers={"X-CSRF-Token": faculty_token, "Accept": "application/json"},
        json={"scope": "category", "categoryCode": fixed_item["code"], "bulkAction": "approve"},
    )
    assert approved.json()["updatedCount"] == 1
    assert db.requests().count_documents({
        "verificationItemCode": fixed_item["code"], "status": "Approved"}) == 2
    assert db.requests().find_one({"_id": row["_id"]})["status"] == "Approved"

    seeded.post("/logout", data={"csrf_token": faculty_token})
    login(seeded, "HOD1", "hodpass")
    management_page = seeded.get("/hod/manage/categories").text
    assert ("Category-wise approvals" in management_page and "Each student's assigned mentor" in management_page
            and "Digital credentials" in management_page)


def test_faculty_can_approve_all_pending_requests_in_category(seeded):
    tok = login(seeded, "FAC1")
    db.verification_categories().insert_one({"code": "bulk-category", "name": "Bulk category"})
    db.requests().insert_many([
        {"rollNumber": "21A01", "subjectCode": "CATEGORY::bulk-one", "categoryCode": "bulk-category",
         "verificationItemCode": "bulk-one", "facultyId": "FAC1", "status": "Pending Faculty"},
        {"rollNumber": "21A02", "subjectCode": "CATEGORY::bulk-two", "categoryCode": "bulk-category",
         "verificationItemCode": "bulk-two", "facultyId": "FAC1", "status": "Pending Faculty"},
        {"rollNumber": "21A03", "subjectCode": "CATEGORY::other", "categoryCode": "another-category",
         "verificationItemCode": "other", "facultyId": "FAC1", "status": "Pending Faculty"},
        {"rollNumber": "21A04", "subjectCode": "CATEGORY::other-faculty", "categoryCode": "bulk-category",
         "verificationItemCode": "other-faculty", "facultyId": "FAC2", "status": "Pending Faculty"},
    ])

    page = seeded.get("/faculty/category-approvals").text
    assert "Approve all in category" in page and "Jump to category" in page and "Expand all" in page
    response = seeded.post(
        "/faculty/requests/approve-all",
        headers={"X-CSRF-Token": tok, "Accept": "application/json"},
        json={"scope": "category_group", "categoryCode": "bulk-category", "bulkAction": "approve"},
    )

    assert response.json()["updatedCount"] == 2
    assert db.requests().find_one({"subjectCode": "CATEGORY::bulk-one"})["status"] == "Approved"
    assert db.requests().find_one({"subjectCode": "CATEGORY::bulk-two"})["status"] == "Approved"
    assert db.requests().find_one({"subjectCode": "CATEGORY::other"})["status"] == "Pending Faculty"
    assert db.requests().find_one({"subjectCode": "CATEGORY::other-faculty"})["status"] == "Pending Faculty"


def test_category_item_routes_faculty_by_year_branch_and_section(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    headers = {"X-CSRF-Token": tok}
    db.students().insert_one({
        "rollNumber": "21A04", "name": "Nila", "branch": "ECE", "department": "ECE",
        "year": "II", "semester": "I", "section": "A",
    })
    category = db.verification_categories().insert_one({"code": "scoped", "name": "Scoped category"}).inserted_id
    category = db.verification_categories().find_one({"_id": category})
    subcategory = db.verification_subcategories().insert_one({
        "code": "scoped-sub", "categoryCode": category["code"], "name": "Scoped subcategory",
    }).inserted_id
    subcategory = db.verification_subcategories().find_one({"_id": subcategory})
    response = seeded.post("/hod/verification-items", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "Scoped faculty check", "assignmentMode": "faculty",
        "assignmentYears": ["II", "II"], "assignmentBranches": ["CSM", "ECE"],
        "assignmentSections": ["A", "A"], "assignmentFacultyIds": ["FAC1", "FAC2"],
    })

    assert response.status_code == 303
    item = db.verification_items().find_one({"name": "Scoped faculty check"})
    requests = list(db.requests().find({"verificationItemCode": item["code"]}))
    assert {(row["rollNumber"], row["facultyId"]) for row in requests} == {
        ("21A01", "FAC1"), ("21A04", "FAC2"),
    }

    response = seeded.post("/hod/verification-items", headers=headers, data={
        "csrf_token": tok, "categoryCode": category["code"], "subcategoryCode": subcategory["code"],
        "name": "Year-wide faculty check", "assignmentMode": "faculty",
        "assignmentYears": "II", "assignmentBranches": "", "assignmentSections": "",
        "assignmentFacultyIds": "FAC2",
    })
    assert response.status_code == 303
    wide_item = db.verification_items().find_one({"name": "Year-wide faculty check"})
    wide_requests = list(db.requests().find({"verificationItemCode": wide_item["code"]}))
    assert {(row["rollNumber"], row["facultyId"]) for row in wide_requests} == {
        ("21A01", "FAC2"), ("21A02", "FAC2"), ("21A04", "FAC2"),
    }

    # A student moved out of a mapped cohort no longer keeps a stale request.
    db.students().update_one({"rollNumber": "21A01"}, {"$set": {"section": "B"}})
    from app.services.sync import ensure_category_requests_for_student
    ensure_category_requests_for_student(db.students().find_one({"rollNumber": "21A01"}))
    assert not db.requests().find_one({"rollNumber": "21A01", "verificationItemCode": item["code"]})


def test_legacy_category_items_get_general_subcategory(seeded):
    login(seeded, "HOD1", "hodpass")
    category = db.verification_categories().insert_one({
        "code": "legacy-category", "name": "Legacy category",
    }).inserted_id
    category = db.verification_categories().find_one({"_id": category})
    item_id = db.verification_items().insert_one({
        "code": "legacy-item", "categoryCode": category["code"], "name": "Legacy item",
        "assignmentMode": "faculty", "facultyId": "FAC1", "years": ["II"],
    }).inserted_id

    sync.ensure_legacy_category_subcategories()

    subcategory = db.verification_subcategories().find_one({
        "categoryCode": category["code"], "name": "General",
    })
    assert subcategory
    assert db.verification_items().find_one({"_id": item_id})["subcategoryCode"] == subcategory["code"]
    assert seeded.get("/hod/manage/categories").status_code == 200


def test_category_management_order_is_created_order_with_serials(seeded):
    from datetime import timedelta

    login(seeded, "HOD1", "hodpass")
    created = db.now()
    db.verification_categories().insert_many([
        {"code": "order-z", "name": "Z category", "createdAt": created},
        {"code": "order-a", "name": "A category", "createdAt": created + timedelta(seconds=1)},
    ])
    db.verification_subcategories().insert_many([
        {"code": "order-z-sub-z", "categoryCode": "order-z", "name": "Z subcategory", "createdAt": created},
        {"code": "order-z-sub-a", "categoryCode": "order-z", "name": "A subcategory",
         "createdAt": created + timedelta(seconds=1)},
    ])
    db.verification_items().insert_many([
        {"code": "order-item-z", "categoryCode": "order-z", "subcategoryCode": "order-z-sub-z",
         "name": "Z item", "assignmentMode": "mentor", "years": [], "createdAt": created},
        {"code": "order-item-a", "categoryCode": "order-z", "subcategoryCode": "order-z-sub-z",
         "name": "A item", "assignmentMode": "mentor", "years": [], "createdAt": created + timedelta(seconds=1)},
    ])

    page = seeded.get("/hod/manage/categories").text

    assert page.index("1. Z category") < page.index("2. A category")
    assert page.index("1.1 Z subcategory") < page.index("1.2 A subcategory")
    assert page.index("1.1.1 Z item") < page.index("1.1.2 A item")


def test_student_category_status_preserves_creation_order(seeded):
    from datetime import timedelta

    created = db.now()
    db.verification_categories().insert_many([
        {"code": "student-order-z", "name": "Z first category", "createdAt": created},
        {"code": "student-order-a", "name": "A second category", "createdAt": created + timedelta(seconds=1)},
    ])
    db.verification_subcategories().insert_many([
        {"code": "student-order-sub-z", "categoryCode": "student-order-z", "name": "Z first subcategory",
         "createdAt": created},
        {"code": "student-order-sub-a", "categoryCode": "student-order-z", "name": "A second subcategory",
         "createdAt": created + timedelta(seconds=1)},
        {"code": "student-order-sub-last", "categoryCode": "student-order-a", "name": "Last subcategory",
         "createdAt": created + timedelta(seconds=2)},
    ])
    db.verification_items().insert_many([
        {"code": "student-order-item-z", "categoryCode": "student-order-z", "subcategoryCode": "student-order-sub-z",
         "name": "Z first item", "createdAt": created},
        {"code": "student-order-item-a", "categoryCode": "student-order-z", "subcategoryCode": "student-order-sub-z",
         "name": "A second item", "createdAt": created + timedelta(seconds=1)},
        {"code": "student-order-item-middle", "categoryCode": "student-order-z",
         "subcategoryCode": "student-order-sub-a", "name": "Middle subcategory item",
         "createdAt": created + timedelta(seconds=2)},
        {"code": "student-order-item-b", "categoryCode": "student-order-a", "subcategoryCode": "student-order-sub-last",
         "name": "B last category item", "createdAt": created + timedelta(seconds=3)},
    ])
    for category_code, subcategory_code, item_code, name in [
        ("student-order-z", "student-order-sub-z", "student-order-item-z", "Z first item"),
        ("student-order-z", "student-order-sub-z", "student-order-item-a", "A second item"),
        ("student-order-z", "student-order-sub-a", "student-order-item-middle", "Middle subcategory item"),
        ("student-order-a", "student-order-sub-last", "student-order-item-b", "B last category item"),
    ]:
        db.requests().insert_one({
            "rollNumber": "21A01", "subjectCode": f"CATEGORY::{item_code}", "subjectName": name,
            "categoryCode": category_code, "categoryName": "Z first category" if category_code == "student-order-z" else "A second category",
            "subcategoryCode": subcategory_code,
            "subcategoryName": {
                "student-order-sub-a": "A second subcategory",
                "student-order-sub-last": "Last subcategory",
            }.get(subcategory_code, "Z first subcategory"),
            "verificationItemCode": item_code, "facultyId": "FAC1", "assignmentMode": "faculty",
        })

    info = build_student_status("21A01")["categoryInfo"]
    assert [category["name"] for category in info] == ["Z first category", "A second category"]
    assert [subcategory["name"] for subcategory in info[0]["subcategories"]] == [
        "Z first subcategory", "A second subcategory",
    ]
    assert [item["name"] for item in info[0]["subcategories"][0]["items"]] == ["Z first item", "A second item"]
    assert [item["serial"] for item in info[0]["subcategories"][0]["items"]] == ["1.1.1", "1.1.2"]
    page = seeded.get("/status/21A01").text
    assert page.index("Z first category") < page.index("A second category")
    assert page.index("1.1.1 Z first item") < page.index("1.1.2 A second item")


def test_hod_clearance_omits_requests_for_reassigned_subjects(seeded):
    db.upsert(db.subjects(), {"subjectCode": "HR101", "branch": "CSM"}, {
        "subjectCode": "HR101", "subjectName": "HR Analytics", "branch": "CSM", "branches": ["CSM"],
        "year": "II", "semester": "I", "facultyIds": ["FAC2"], "sectionFaculty": []})
    db.requests().insert_one({
        "rollNumber": "21A01", "subjectCode": "HR101", "subjectName": "HR Analytics",
        "facultyId": "FAC1", "status": "Pending Faculty",
    })

    data = student_pending_approvals("21A01")

    assert data["totalPending"] == 1
    assert [r["subjectCode"] for group in data["pendingApprovals"] for r in group["requests"]] == ["CS101"]


def test_subject_section_mapping_roundtrip(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    h = {"X-CSRF-Token": tok}
    page = seeded.get("/hod/manage/subjects").text
    assert 'class="sec-tpl"' in page and "Select subject" in page and 'data-key="branch"' in page
    seeded.post("/hod/subjects/CS101/update", headers=h, data={
        "subjectCode": "CS101", "subjectName": "Programming", "branches": "CSM", "originalBranch": "CSM", "year": "II",
        "semester": "I", "facultyIds": "FAC1", "sectionNames": ["A", "B"], "sectionFacultyIds": ["FAC1", "FAC2"]})
    assert len(db.subjects().find_one({"subjectCode": "CS101"})["sectionFaculty"]) == 2
    assert "&#34;sections&#34;" in seeded.get("/hod/manage/subjects").text      # prefilled for the edit dialog
    seeded.post("/hod/subjects/CS101/update", headers=h, data={          # removing the mapping must be possible
        "subjectCode": "CS101", "subjectName": "Programming", "branches": "CSM", "originalBranch": "CSM", "year": "II",
        "semester": "I", "facultyIds": "FAC1"})
    assert db.subjects().find_one({"subjectCode": "CS101"})["sectionFaculty"] == []


def test_partial_allotment_with_overrides(seeded):
    tok = login(seeded, "HOD1", "hodpass")
    r = seeded.post("/hod/student-subject-allocations", headers={"X-CSRF-Token": tok}, data={
        "subjectCode": "CS101", "facultyId": "FAC2", "rollNumbers": "21A01, 21A02", "section": "Z"})
    assert r.status_code == 303 and db.allocations().count_documents({"subjectCode": "CS101"}) == 2
    assert db.allocations().find_one({"studentRollNumber": "21A01"})["section"] == "Z"


def test_faculty_extras_and_misc(seeded):
    db.requests().insert_one({"rollNumber": "", "studentName": "Legacy", "department": "CSE", "reason": "Library dues",
                              "status": "Pending Faculty", "facultyId": None})
    assert "Sign in with Microsoft" in seeded.get("/login").text
    login(seeded)
    page = seeded.get("/faculty").text
    assert "Open actionable pending list (1)" in page and "Library dues" in page
    assert "Backup save all" in seeded.get("/faculty/subjects/CS101?year=II&section=A").text
    db.mentor_subjects().insert_one({"code": "fb", "name": "Feedback", "years": []})
    sync.ensure_mentor_requests_for_faculty("FAC2")
    seeded.post("/logout", data={"csrf_token": seeded.get("/faculty").text.split('csrf-token" content="')[1].split('"')[0]})
    login(seeded, "FAC2")
    assert "Backup save all" in seeded.get("/faculty/mentees").text
    assert "data-key=\"department\"" in seeded.get("/faculty/mentees").text
    assert seeded.get("/favicon.ico").status_code == 204
