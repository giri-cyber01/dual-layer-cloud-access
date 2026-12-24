import os
import sqlite3
from contextlib import contextmanager

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None
    RealDictCursor = None

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
SQLITE_PATH = os.environ.get("SQLITE_PATH", "vaultlayer.db")


def is_postgres() -> bool:
    return bool(DATABASE_URL)


def _normalize_sql(sql: str) -> str:
    if not is_postgres():
        return sql
    return sql.replace("?", "%s")


@contextmanager
def get_conn():
    if is_postgres():
        if psycopg2 is None:
            raise RuntimeError("psycopg2-binary is required when DATABASE_URL is set.")
        conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        conn = sqlite3.connect(SQLITE_PATH)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db():
    with get_conn() as conn:
        cur = conn.cursor()
        if is_postgres():
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    public_key TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    wrapped_owner_key TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS grants (
                    id SERIAL PRIMARY KEY,
                    file_id TEXT NOT NULL,
                    grantee TEXT NOT NULL,
                    wrapped_key TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    UNIQUE(file_id, grantee)
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id SERIAL PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    result TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
        else:
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    public_key TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    wrapped_owner_key TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS grants (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_id TEXT NOT NULL,
                    grantee TEXT NOT NULL,
                    wrapped_key TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    UNIQUE(file_id, grantee)
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    result TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )


def execute(sql: str, params=()):
    with get_conn() as conn:
        cur = conn.cursor()
        cur.execute(_normalize_sql(sql), params)
        if cur.description:
            return [dict(row) for row in cur.fetchall()]
        return []
