import datetime
import hashlib
import sqlite3
from config import DB_PATH


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                public_key_path TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                file_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                owner TEXT NOT NULL REFERENCES users(username),
                nonce BLOB NOT NULL,
                key_version INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS access_policies (
                file_id TEXT NOT NULL REFERENCES files(file_id),
                username TEXT NOT NULL REFERENCES users(username),
                wrapped_key BLOB,
                key_version INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                PRIMARY KEY (file_id, username)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                file_id TEXT NOT NULL,
                action TEXT NOT NULL,
                result TEXT NOT NULL CHECK(result IN ('ALLOWED', 'DENIED')),
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
        """)


def _compute_hash(ts: str, username: str, file_id: str, action: str, result: str, prev_hash: str) -> str:
    payload = f"{ts}|{username}|{file_id}|{action}|{result}|{prev_hash}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def log_event(username: str, file_id: str, action: str, result: str) -> None:
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    with get_conn() as conn:
        last = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last[0] if last else "GENESIS"
        entry_hash = _compute_hash(ts, username, file_id, action, result, prev_hash)
        conn.execute(
            """
            INSERT INTO audit_logs
                (timestamp, username, file_id, action, result, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, username, file_id, action, result, prev_hash, entry_hash),
        )


def fetch_audit_logs() -> list[tuple]:
    with get_conn() as conn:
        return conn.execute(
            """
            SELECT timestamp, username, file_id, action, result, prev_hash, entry_hash
            FROM audit_logs ORDER BY id ASC
            """
        ).fetchall()


def verify_audit_chain() -> tuple[bool, int]:
    rows = fetch_audit_logs()
    expected_prev = "GENESIS"
    for idx, (ts, user, fid, action, result, prev_hash, entry_hash) in enumerate(rows, start=1):
        if prev_hash != expected_prev:
            return False, idx
        recomputed = _compute_hash(ts, user, fid, action, result, prev_hash)
        if recomputed != entry_hash:
            return False, idx
        expected_prev = entry_hash
    return True, len(rows)
