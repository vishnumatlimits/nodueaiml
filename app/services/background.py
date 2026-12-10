"""Long-running HOD maintenance jobs (run in worker threads, progress polled by the UI)."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .. import db
from ..constants import PENDING_FACULTY
from ..core.logging import log
from . import sync
from .domain import enabled_request_filter

TASKS = [
    ("hod-reset-all-default", "Reset all requests to default pending"),
    ("hod-generate-all-requests", "Generate all subject/objective requests"),
    ("hod-generate-mentor-subjects", "Generate mentor requests"),
    ("hod-generate-objective-approvals", "Generate objective approvals"),
]

_state: dict[str, dict] = {}
_lock = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="nodue-task")


class Progress:
    def __init__(self, key: str):
        self.key = key

    def set_total(self, n: int) -> None:
        self._patch(lambda st: st.update(totalItems=max(0, int(n))))

    def advance(self, n: int = 1) -> None:
        self._patch(lambda st: st.update(processedItems=st.get("processedItems", 0) + n))

    def _patch(self, fn: Callable[[dict], None]) -> None:
        with _lock:
            fn(_state[self.key])


def summaries() -> list[dict]:
    with _lock:
        return [{"key": k, "label": label, "running": bool(_state.get(k, {}).get("running")),
                 "startedAt": _state.get(k, {}).get("startedAt"), "lastCompletedAt": _state.get(k, {}).get("lastCompletedAt"),
                 "lastError": _state.get(k, {}).get("lastError"), "processedItems": _state.get(k, {}).get("processedItems", 0),
                 "totalItems": _state.get(k, {}).get("totalItems", 0)} for k, label in TASKS]


def run(key: str, fn: Callable[[Progress], None]) -> bool:
    """Start a job unless it is already running. Returns False if it was already running."""
    with _lock:
        cur = _state.get(key, {})
        if cur.get("running"):
            return False
        _state[key] = {"running": True, "startedAt": time.time() * 1000, "lastCompletedAt": cur.get("lastCompletedAt"),
                       "lastError": None, "processedItems": 0, "totalItems": cur.get("totalItems", 0)}

    def job() -> None:
        error = None
        try:
            fn(Progress(key))
        except Exception as exc:  # noqa: BLE001
            log.exception("Background task failed: %s", key)
            error = str(exc) or "Unknown error"
        with _lock:
            _state[key].update(running=False, lastCompletedAt=time.time() * 1000, lastError=error)

    _pool.submit(job)
    return True


# --- the jobs -----------------------------------------------------------------------------------
def _mentor_faculty_ids() -> list[str]:
    return db.students().distinct("mentorFacultyId", {"mentorFacultyId": {"$nin": [None, ""]}})


def reset_all_default(p: Progress) -> None:
    db.requests().update_many(enabled_request_filter(), {"$set": db.touch({
        "status": PENDING_FACULTY, "assignment1": False, "assignment2": False,
        "facultyNote": "", "adminNote": ""})})
    subjects, mentors = list(db.subjects().find()), _mentor_faculty_ids()
    p.set_total(1 + len(subjects) + len(mentors) + 1)
    p.advance()
    for sub in subjects:
        sync.refresh_subject(sub)
        p.advance()
    for fid in mentors:
        sync.ensure_mentor_requests_for_faculty(fid)
        p.advance()
    sync.ensure_objective_requests_for_all()
    p.advance()


def generate_all(p: Progress) -> None:
    subjects = list(db.subjects().find())
    p.set_total(len(subjects) + 1)
    for sub in subjects:
        sync.refresh_subject(sub)
        p.advance()
    sync.ensure_objective_requests_for_all()
    p.advance()


def generate_mentor_subjects(p: Progress) -> None:
    ids = _mentor_faculty_ids()
    p.set_total(len(ids))
    for fid in ids:
        sync.ensure_mentor_requests_for_faculty(fid)
        p.advance()


def generate_objective_approvals(p: Progress) -> None:
    p.set_total(1)
    sync.ensure_objective_requests_for_all()
    p.advance()


JOBS = {"hod-reset-all-default": reset_all_default, "hod-generate-all-requests": generate_all,
        "hod-generate-mentor-subjects": generate_mentor_subjects,
        "hod-generate-objective-approvals": generate_objective_approvals}
