"""Seed a demo dataset (works with a real MongoDB or MONGO_URI=mongomock://).

    python -m scripts.seed_demo        # logins: HOD1 / hod12345  and  FAC1 / fac12345
"""
from app import db
from app.core.security import hash_password
from app.services import sync


def seed() -> None:
    db.init_db()
    f = db.faculties()
    for name, fid, pw, role in [("Dr. Anitha Rao", "HOD1", "hod12345", "hod"), ("Prof. Suresh Kumar", "FAC1", "fac12345", "faculty"),
                                ("Prof. Meera Nair", "FAC2", "fac12345", "faculty")]:
        db.upsert(f, {"facultyId": fid}, {"name": name, "facultyId": fid, "password": hash_password(pw), "department": "CSE (AI & ML)", "role": role})
    for i in range(1, 13):
        db.upsert(db.students(), {"rollNumber": f"24695A40{i:02d}"}, {
            "rollNumber": f"24695A40{i:02d}", "name": f"Student {i:02d}", "branch": "CSM", "department": "CSE (AI & ML)",
            "year": "II", "semester": "I", "section": "A" if i <= 6 else "B", "mentorFacultyId": "FAC2"})
    for code, name, fid in [("CS201", "Data Structures", "FAC1"), ("CS202", "Machine Learning", "FAC2")]:
        sub = db.upsert(db.subjects(), {"subjectCode": code, "branch": "CSM"}, {
            "subjectCode": code, "subjectName": name, "branch": "CSM", "branches": ["CSM"], "year": "II", "semester": "I",
            "facultyIds": [fid], "sectionFaculty": []})
        sync.refresh_subject(sub)
    db.upsert(db.mentor_subjects(), {"code": "achievements"}, {"code": "achievements", "name": "Achievements & mentoring feedback", "years": []})
    obj = db.upsert(db.objective_approvals(), {"code": "nasscom"}, {"code": "nasscom", "name": "NASSCOM", "facultyId": "FAC1", "years": ["II"]})
    sync.ensure_objective_requests_for_objective(obj)
    sync.ensure_mentor_requests_for_faculty("FAC2")
    first = db.requests().find_one({"subjectCode": "CS201"})
    db.requests().update_one({"_id": first["_id"]}, {"$set": {"assignment1": True, "status": "Partially Cleared"}})
    print("Seeded demo data.")


if __name__ == "__main__":
    seed()
