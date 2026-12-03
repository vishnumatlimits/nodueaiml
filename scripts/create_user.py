"""Create or update a staff account from the command line (use this for your first HOD/admin)."""
import argparse
import getpass
import sys

from app import db
from app.core.security import hash_password


def main() -> int:
    ap = argparse.ArgumentParser(description="Create or update a faculty/HOD account")
    ap.add_argument("--id", required=True, help="Staff ID used to log in")
    ap.add_argument("--name", help="Full name (required for new accounts)")
    ap.add_argument("--role", choices=["faculty", "hod"], default="hod")
    ap.add_argument("--department", default="CSE (AI & ML)")
    ap.add_argument("--reset-password", action="store_true", help="Only change the password of an existing account")
    ap.add_argument("--password", help=argparse.SUPPRESS)
    args = ap.parse_args()

    db.get_db()
    existing = db.faculties().find_one({"facultyId": args.id})
    if args.reset_password and not existing:
        print(f"No account with ID {args.id}.", file=sys.stderr)
        return 1
    if not existing and not args.name:
        print("--name is required when creating a new account.", file=sys.stderr)
        return 1

    pw = args.password or getpass.getpass("Password: ")
    if len(pw) < 8:
        print("Use a password of at least 8 characters.", file=sys.stderr)
        return 1
    if not args.password and pw != getpass.getpass("Confirm password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 1

    fields = {"facultyId": args.id, "password": hash_password(pw)}
    if not args.reset_password:
        fields.update(name=args.name or existing["name"], role=args.role, department=args.department)
    db.upsert(db.faculties(), {"facultyId": args.id}, fields)
    print(f"{'Updated' if existing else 'Created'} {args.role if not args.reset_password else 'account'} '{args.id}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
