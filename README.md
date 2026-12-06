# NoDue Portal (Python / FastAPI)

Enterprise-style rewrite of the Node.js/Express **nodueaiml** project. It uses the **same MongoDB
database and collections** (`nodue` DB; bcrypt hashes from the Node app still work), so you can point it at
your existing data and switch over without a migration.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env            # set MONGO_URI and SESSION_SECRET
python run.py                   # http://localhost:3000
# no MongoDB handy? MONGO_URI=mongomock://  python -m scripts.seed_demo  (in-memory demo; HOD1/hod12345, FAC1/fac12345)
pytest                          # 13 tests, run against an in-memory Mongo
docker compose up --build       # app + MongoDB
```

## Architecture

```
app/
  main.py            app factory, middleware (sessions, CSP/security headers), error pages
  core/              config (pydantic-settings), security (bcrypt, CSRF, RBAC), rate limiting, templating
  db.py              MongoDB access, indexes, startup maintenance
  routers/           HTTP layer only: public, auth, faculty, hod, hod_manage
  services/          business logic: approvals (state machine), sync (request generation + cascades),
                     student_status, workspace (read models), admin (CRUD), csv_import, background jobs, auth/SSO
  templates/ static/ Jinja2 pages, one design system (navy & gold), small vanilla JS layer
tests/               pytest suite
```

## Navigation (real URLs instead of `#panel` hashes)

| Area | URLs |
|---|---|
| Public | `/` · `/status/{roll}` (shareable link) · `/login` |
| Faculty | `/faculty` · `/faculty/subjects[/{code}]` · `/faculty/category-approvals` · `/faculty/mentor-approvals` · `/faculty/objectives` · `/faculty/mentees` · `/faculty/profile` |
| HOD | `/hod` · `/hod/approvals/{subjects,categories,mentees}` · `/hod/clearance[/{roll}]` · `/hod/approved` · `/hod/manage/{faculty,students,subjects,mentors,objectives,categories}` · `/hod/profile` |

All Node POST/JSON endpoints keep their original paths (`/hod/students/import`, `/faculty/requests/bulk-assignments`, `/api/hod/force-approved`, …).

## Deliberate differences from the Node version

**Security:** CSRF tokens on every state-changing request; faculty can only act on their own requests
(Node let any faculty act on any request ID); the public status API no longer returns the whole student
record (mentor notes/IDs); session reset on login; CSP + security headers; HOD cannot delete themself or drop their own HOD role.

**Bug fixes:** opening the HOD mentee page no longer resets mentee approvals to *Pending*; re-uploading
an allotment no longer wipes approvals unless the faculty changed; changing a faculty ID (also via *Profile*)
now updates subjects, allotments, requests, mentees and objectives; renaming a roll number updates
allotments; deleting a student removes their requests/allotments; the missing
`/hod/mentor-subjects/:id/update` and `/hod/objective-approvals/:id/update` routes the UI called now exist.

**UX:** CSV imports and every action report success/errors (Node swallowed errors); faculty CSV is validated all-or-nothing.

**Dropped (dead code in the Node app):** `/student`, `/student/requests`, `/admin`, `/admin/requests/*`. The
Faculty schema only allows the roles `faculty` and `hod`, so no session could ever reach them, the
`adminDashboard` template never existed, and the student view referenced an undefined variable. Also not ported:
two unused helper functions (`ensureStudentSubjectRequestsForStudent`, `getFallbackFacultyId`).

## Feature parity checklist (from the original views)

HOD: roll-number clearance lookup with the full subject / mentor / objective record · force-approve and final
HOD approval · HOD-approved list · branch / year / section dropdown filters on students, subjects and allotments ·
partial allotment with subject dropdown and optional overrides · allotment by section and by CSV · section-wise
faculty mapping with add/remove rows (prefilled when editing) · request maintenance jobs with live progress ·
mentor mapping, mentor objectives, objective approvals · sample CSV downloads.
Faculty: subject approvals with two-assignment tables and **Backup save all** · approve/revoke all (subject, mentor,
objective, category item) · category-wise checklist verification assigned to one faculty member or each student's
mentor, scoped to selected years · mentee list with department/year/section filters · actionable pending list for
general requests · profile.

HODs configure verification categories, subcategories, and items at `/hod/manage/categories`. Faculty-assigned items
map each year / branch / section combination to its verifier; mentor-assigned items target each applicable student's
assigned mentor for the selected years. Requests are generated when items or student mentor/year assignments change;
the Generate requests action can also reconcile all configured items. Faculty review their assigned items at
`/faculty/category-approvals`; HODs review items assigned to their own faculty account at `/hod/approvals/categories`.
