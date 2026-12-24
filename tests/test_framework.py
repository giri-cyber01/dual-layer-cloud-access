from pathlib import Path
import config
from access_engine import read_file, register_user, revoke_and_rotate, share_file, upload_file
from db import init_db, verify_audit_chain


def test_end_to_end_access_and_revocation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "STORAGE_DIR", tmp_path / "storage")
    monkeypatch.setattr(config, "KEYS_DIR", tmp_path / "keys")

    # Rebind module-level references used by db and access_engine
    import db
    import access_engine

    monkeypatch.setattr(db, "DB_PATH", config.DB_PATH)
    monkeypatch.setattr(access_engine, "DB_PATH", config.DB_PATH, raising=False)
    monkeypatch.setattr(access_engine, "STORAGE_DIR", config.STORAGE_DIR)
    monkeypatch.setattr(access_engine, "KEYS_DIR", config.KEYS_DIR)

    init_db()
    register_user("alice", "owner")
    register_user("bob", "viewer")

    upload_file("alice", "doc_t1", "spec.txt", b"Secret BTech project payload")
    assert read_file("bob", "doc_t1") is None

    assert share_file("alice", "doc_t1", "bob") is True
    assert read_file("bob", "doc_t1") == b"Secret BTech project payload"

    assert revoke_and_rotate("alice", "doc_t1", "bob") is True
    assert read_file("bob", "doc_t1") is None
    assert read_file("alice", "doc_t1") == b"Secret BTech project payload"

    chain_ok, count = verify_audit_chain()
    assert chain_ok is True
    assert count == 7
