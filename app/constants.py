"""Domain constants shared across services (single source of truth for status strings)."""

PENDING_FACULTY = "Pending Faculty"
PENDING_HOD = "Pending HOD"
APPROVED = "Approved"
PARTIALLY_CLEARED = "Partially Cleared"
REJECTED_BY_FACULTY = "Rejected by Faculty"
REJECTED_BY_HOD = "Rejected by HOD"

DENIED_STATUSES = {"Rejected by Faculty", "Rejected by HOD", "Denied", "Rejected"}
PENDING_STATUSES = {PENDING_FACULTY, PENDING_HOD}

MENTOR_PREFIX = "MENTOR::"
OBJECTIVE_PREFIX = "OBJECTIVE::"
CATEGORY_PREFIX = "CATEGORY::"

ROLE_FACULTY = "faculty"
ROLE_HOD = "hod"
