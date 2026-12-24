from access_engine import read_file, register_user, revoke_and_rotate, share_file, upload_file
from db import fetch_audit_logs, init_db


def main() -> None:
    init_db()
    register_user("alice", "owner")
    register_user("bob", "viewer")

    upload_file("alice", "doc_01", "architecture_notes.txt", b"Top-secret dual-layer payload")
    print("Bob before share:", read_file("bob", "doc_01"))

    share_file("alice", "doc_01", "bob")
    print("Bob after share:", read_file("bob", "doc_01"))

    revoke_and_rotate("alice", "doc_01", "bob")
    print("Bob after revoke + key rotation:", read_file("bob", "doc_01"))
    print("Alice still has access:", read_file("alice", "doc_01"))

    print("\n--- Audit Logs ---")
    for row in fetch_audit_logs():
        print(row)


if __name__ == "__main__":
    main()
