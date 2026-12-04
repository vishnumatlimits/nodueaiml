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
    assert r.status_code == 200 and "Programming" in r.text and "Prof. Rao" in r.text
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
