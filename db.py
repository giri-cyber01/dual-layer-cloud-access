import datetime
import hashlib
import os
import sqlite3
from config import DB_PATH

try:
    import psycopg2
except ImportError:
    psycopg2 = None

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()


def is_postgres() -> bool:
    return bool(DATABASE_URL)


class _PGConnWrapper:
    """Thin wrapper so psycopg2 connections behave like sqlite3 connections."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql: str, params=()):
        cur = self._conn.cursor()
        cur.execute(sql.replace("?", "%s"), params)
        return cur

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self._conn.commit()
        else:
            self._conn.rollback()
        self._conn.close()
        return False


def get_conn():
    if is_postgres():
        if psycopg2 is None:
            raise RuntimeError("psycopg2-binary is required when DATABASE_URL is set.")
        return _PGConnWrapper(psycopg2.connect(DATABASE_URL))
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    if is_postgres():
        with get_conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    public_key_path TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    owner TEXT NOT NULL REFERENCES users(username),
                    nonce BYTEA NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS access_policies (
                    file_id TEXT NOT NULL REFERENCES files(file_id),
                    username TEXT NOT NULL REFERENCES users(username),
                    wrapped_key BYTEA,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                    PRIMARY KEY (file_id, username)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id SERIAL PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    result TEXT NOT NULL CHECK(result IN ('ALLOWED', 'DENIED')),
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
    else:
        with get_conn() as conn:
            conn.executescript(
                """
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
                """
            )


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
