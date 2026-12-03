import os

os.environ["MONGO_URI"] = "mongomock://"
os.environ["SESSION_SECRET"] = "test-secret"

import mongomock.collection
import pytest
from fastapi.testclient import TestClient
from pymongo import UpdateOne


def _bulk_write(self, requests, ordered=True, **kwargs):
    """mongomock lags behind pymongo's bulk API; apply ops one by one (test double only)."""
    for op in requests:
        assert isinstance(op, UpdateOne)
        self.update_one(op._filter, op._doc, upsert=op._upsert)


mongomock.collection.Collection.bulk_write = _bulk_write

from app import db
from app.core.config import get_settings
from app.core.rate_limit import limiter
from app.core.security import hash_password


@pytest.fixture()
def client():
    get_settings.cache_clear()
    from app.main import create_app
    db.init_db(get_settings())
    limiter.reset()
    app = create_app()
    with TestClient(app, follow_redirects=False) as c:   # runs lifespan -> re-inits the mock DB
        db.faculties().insert_many([
            {"name": "Dr. Head", "facultyId": "HOD1", "password": hash_password("hodpass"), "department": "CSE", "role": "hod"},
            {"name": "Prof. Rao", "facultyId": "FAC1", "password": hash_password("facpass"), "department": "CSE", "role": "faculty"},
            {"name": "Prof. Sen", "facultyId": "FAC2", "password": hash_password("facpass"), "department": "CSE", "role": "faculty"},
        ])
        yield c


def csrf_of(client, path="/login"):
    import re
    html = client.get(path).text
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def login(client, who="FAC1", pw="facpass"):
    tok = csrf_of(client)
    r = client.post("/login", data={"staffId": who, "password": pw, "csrf_token": tok})
    assert r.status_code == 303, r.text
    return csrf_of(client, "/faculty" if who.startswith("FAC") else "/hod")


@pytest.fixture()
def seeded(client):
    """Two students, one subject taught by FAC1, requests generated."""
    from app.services import sync
    db.students().insert_many([
        {"rollNumber": "21A01", "name": "Asha", "branch": "CSM", "department": "CSE", "year": "II", "semester": "I", "section": "A", "mentorFacultyId": "FAC2"},
        {"rollNumber": "21A02", "name": "Ravi", "branch": "CSM", "department": "CSE", "year": "II", "semester": "I", "section": "B"},
    ])
    sub = db.upsert(db.subjects(), {"subjectCode": "CS101", "branch": "CSM"}, {
        "subjectCode": "CS101", "subjectName": "Programming", "branch": "CSM", "branches": ["CSM"], "year": "II",
        "semester": "I", "facultyIds": ["FAC1"], "sectionFaculty": []})
    sync.refresh_subject(sub)
    return client
