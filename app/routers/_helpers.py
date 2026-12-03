from __future__ import annotations

import re
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse

from ..utils import safe_next

_NESTED = re.compile(r"^assignments\[([^\]]+)\]\[([^\]]+)\]$")


async def read_json(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


async def read_form(request: Request) -> dict[str, Any]:
    """Form (or JSON) fields as a plain dict; repeated keys (checkboxes, sectionNames[]) become lists."""
    if request.headers.get("content-type", "").startswith("application/json"):
        return await read_json(request)
    form = await request.form()
    out: dict[str, Any] = {}
    for key in form.keys():
        values = form.getlist(key)
        out[key] = values if len(values) > 1 else values[0]
    return out


async def read_assignments(request: Request) -> dict[str, Any]:
    """Bulk-assignment payload from JSON (autosave) or classic nested form fields (no-JS fallback)."""
    if request.headers.get("content-type", "").startswith("application/json"):
        return await read_json(request)
    form = await read_form(request)
    assignments: dict[str, dict] = {}
    for key, value in form.items():
        m = _NESTED.match(key)
        if m:
            rid, field = m.groups()
            row = assignments.setdefault(rid, {"assignment1": False, "assignment2": False})
            row[field] = str(value) if field == "facultyNote" else True  # unchecked boxes are simply absent
    return {"assignments": assignments, "subjectCode": form.get("subjectCode", ""), "next": form.get("next")}


FormDep = Annotated[dict, Depends(read_form)]
JsonDep = Annotated[dict, Depends(read_json)]
AssignDep = Annotated[dict, Depends(read_assignments)]


def go(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def go_next(form: dict, default: str) -> RedirectResponse:
    return go(safe_next(form.get("next"), default))


def wants_json(request: Request) -> bool:
    return "application/json" in request.headers.get("accept", "") or request.headers.get("x-requested-with") == "fetch"


def jerr(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "error": message}, status_code=status)
