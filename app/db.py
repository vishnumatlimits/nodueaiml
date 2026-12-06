"""MongoDB access layer.

Collection names match what Mongoose generated for the original Node app, so an existing
`nodue` database can be reused unchanged (same documents, same bcrypt hashes).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING, MongoClient, ReturnDocument
from pymongo.collection import Collection
from pymongo.database import Database

from .core.config import Settings, get_settings
from .core.logging import log

_client: MongoClient | None = None
_db: Database | None = None


def init_db(settings: Settings | None = None) -> Database:
    global _client, _db
    s = settings or get_settings()
    if s.mongo_uri.startswith("mongomock://"):  # in-memory DB for tests / demos only
        import mongomock
        _client = mongomock.MongoClient(tz_aware=True)
    else:
        _client = MongoClient(s.mongo_uri, tz_aware=True, serverSelectionTimeoutMS=8000)
    _db = _client[s.mongo_db]
    return _db


def get_db() -> Database:
    if _db is None:
        init_db()
    assert _db is not None
    return _db


def close_db() -> None:
    global _client, _db
    if _client is not None:
        _client.close()
    _client = _db = None


# --- collection accessors -------------------------------------------------------------
def students() -> Collection: return get_db()["students"]
def faculties() -> Collection: return get_db()["faculties"]
def subjects() -> Collection: return get_db()["subjects"]
def mentor_subjects() -> Collection: return get_db()["mentorsubjects"]
def objective_approvals() -> Collection: return get_db()["objectiveapprovals"]
def verification_categories() -> Collection: return get_db()["verificationcategories"]
def verification_subcategories() -> Collection: return get_db()["verificationsubcategories"]
def verification_items() -> Collection: return get_db()["verificationitems"]
def allocations() -> Collection: return get_db()["studentsubjectallocations"]
def requests() -> Collection: return get_db()["requests"]


# --- helpers ----------------------------------------------------------------------------
def now() -> datetime:
    return datetime.now(timezone.utc)


def oid(value: Any) -> ObjectId | None:
    try:
        return ObjectId(str(value))
    except (InvalidId, TypeError):
        return None


def oids(values: Iterable[Any]) -> list[ObjectId]:
    return [o for o in (oid(v) for v in values) if o is not None]


def ci_exact(value: str) -> dict:
    """Case-insensitive exact match (what the Node app did with escaped regexes)."""
    return {"$regex": f"^{re.escape((value or '').strip())}$", "$options": "i"}


def with_id(doc: dict | None) -> dict | None:
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc["_id"])
    return doc


def with_ids(docs: Iterable[dict]) -> list[dict]:
    return [with_id(d) for d in docs]  # type: ignore[misc]


def upsert(coll: Collection, flt: dict, fields: dict, *, insert_only: dict | None = None,
           drop_none: bool = True) -> dict:
    """find-one-and-update with upsert, maintaining createdAt/updatedAt like Mongoose timestamps."""
    ts = now()
    fields = {k: v for k, v in fields.items() if not (drop_none and v is None)}
    on_insert = {"createdAt": ts, **(insert_only or {})}
    for key in list(on_insert):
        if key in fields or key in flt:
            on_insert.pop(key)
    update: dict[str, Any] = {"$set": {**fields, "updatedAt": ts}}
    if on_insert:
        update["$setOnInsert"] = on_insert
    return coll.find_one_and_update(flt, update, upsert=True, return_document=ReturnDocument.AFTER)


def touch(fields: dict) -> dict:
    """Add updatedAt to a $set payload."""
    return {**fields, "updatedAt": now()}


# --- indexes & startup maintenance -----------------------------------------------------
def init_indexes() -> None:
    specs = [
        (students(), [("rollNumber", ASCENDING)], {"unique": True}),
        (faculties(), [("facultyId", ASCENDING)], {"unique": True}),
        (subjects(), [("subjectCode", ASCENDING), ("branch", ASCENDING)], {"unique": True}),
        (mentor_subjects(), [("code", ASCENDING)], {"unique": True}),
        (objective_approvals(), [("code", ASCENDING)], {"unique": True}),
        (verification_categories(), [("code", ASCENDING)], {"unique": True}),
        (verification_subcategories(), [("code", ASCENDING)], {"unique": True}),
        (verification_subcategories(), [("categoryCode", ASCENDING)], {}),
        (verification_items(), [("code", ASCENDING)], {"unique": True}),
        (verification_items(), [("categoryCode", ASCENDING)], {}),
        (verification_items(), [("subcategoryCode", ASCENDING)], {}),
        (allocations(), [("studentRollNumber", ASCENDING), ("subjectCode", ASCENDING)], {"unique": True}),
        (requests(), [("rollNumber", ASCENDING)], {}),
        (requests(), [("facultyId", ASCENDING), ("subjectCode", ASCENDING)], {}),
    ]
    for coll, keys, opts in specs:
        try:
            coll.create_index(keys, **opts)
        except Exception as exc:  # noqa: BLE001 - never block startup on an index conflict
            log.warning("Index creation skipped for %s %s: %s", coll.name, keys, exc)


def run_startup_maintenance() -> None:
    """Best-effort cleanups carried over from the Node app."""
    try:
        subjects().drop_index("subjectCode_1")  # legacy globally-unique index
    except Exception:  # noqa: BLE001 - index usually does not exist
        pass
    try:
        hod = faculties().find_one({"role": "hod"})
        if hod and hod.get("facultyId"):
            requests().update_many(
                {"subjectCode": {"$nin": [None, ""]},
                 "$or": [{"facultyId": None}, {"facultyId": {"$exists": False}}, {"facultyId": ""}]},
                {"$set": {"facultyId": hod["facultyId"]}},
            )
    except Exception as exc:  # noqa: BLE001
        log.warning("Failed to backfill subject request faculty: %s", exc)
