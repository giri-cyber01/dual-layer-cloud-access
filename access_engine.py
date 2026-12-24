from config import KEYS_DIR, STORAGE_DIR
from crypto_layer import (
    decrypt_file_aes_gcm,
    encrypt_file_aes_gcm,
    generate_rsa_keypair,
    load_private_key,
    load_public_key,
    unwrap_key,
    wrap_key,
)
from db import get_conn, log_event


def register_user(username: str, role: str = "user") -> None:
    pub_path = generate_rsa_keypair(username, KEYS_DIR)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO users (username, role, public_key_path)
            VALUES (?, ?, ?)
            """,
            (username, role, str(pub_path)),
        )


def upload_file(owner: str, file_id: str, filename: str, plaintext: bytes) -> None:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    aes_key, nonce, ciphertext = encrypt_file_aes_gcm(plaintext)
    (STORAGE_DIR / f"{file_id}.enc").write_bytes(ciphertext)

    wrapped_owner_key = wrap_key(aes_key, load_public_key(owner, KEYS_DIR))

    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO files (file_id, filename, owner, nonce, key_version)
            VALUES (?, ?, ?, ?, 1)
            """,
            (file_id, filename, owner, nonce),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO access_policies (file_id, username, wrapped_key, key_version, status)
            VALUES (?, ?, ?, 1, 'active')
            """,
            (file_id, owner, wrapped_owner_key),
        )

    log_event(owner, file_id, "UPLOAD", "ALLOWED")


def share_file(owner: str, file_id: str, target_user: str) -> bool:
    with get_conn() as conn:
        file_row = conn.execute(
            "SELECT owner, key_version FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        owner_policy = conn.execute(
            "SELECT wrapped_key, status FROM access_policies WHERE file_id = ? AND username = ?",
            (file_id, owner),
        ).fetchone()

        if not file_row or file_row[0] != owner or not owner_policy or owner_policy[1] != "active":
            log_event(owner, file_id, f"SHARE:{target_user}", "DENIED")
            return False

        aes_key = unwrap_key(owner_policy[0], load_private_key(owner, KEYS_DIR))
        wrapped_target_key = wrap_key(aes_key, load_public_key(target_user, KEYS_DIR))

        conn.execute(
            """
            INSERT OR REPLACE INTO access_policies (file_id, username, wrapped_key, key_version, status)
            VALUES (?, ?, ?, ?, 'active')
            """,
            (file_id, target_user, wrapped_target_key, file_row[1]),
        )

    log_event(owner, file_id, f"SHARE:{target_user}", "ALLOWED")
    return True


def revoke_and_rotate(owner: str, file_id: str, target_user: str) -> bool:
    with get_conn() as conn:
        file_row = conn.execute(
            "SELECT owner, nonce, key_version FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        owner_policy = conn.execute(
            "SELECT wrapped_key, status FROM access_policies WHERE file_id = ? AND username = ?",
            (file_id, owner),
        ).fetchone()

        if not file_row or file_row[0] != owner or not owner_policy or owner_policy[1] != "active":
            log_event(owner, file_id, f"REVOKE:{target_user}", "DENIED")
            return False

        old_aes_key = unwrap_key(owner_policy[0], load_private_key(owner, KEYS_DIR))
        enc_path = STORAGE_DIR / f"{file_id}.enc"
        plaintext = decrypt_file_aes_gcm(old_aes_key, file_row[1], enc_path.read_bytes())

        new_aes_key, new_nonce, new_ciphertext = encrypt_file_aes_gcm(plaintext)
        enc_path.write_bytes(new_ciphertext)
        new_version = file_row[2] + 1

        conn.execute(
            "UPDATE files SET nonce = ?, key_version = ? WHERE file_id = ?",
            (new_nonce, new_version, file_id),
        )

        conn.execute(
            """
            UPDATE access_policies
            SET status = 'revoked', wrapped_key = NULL
            WHERE file_id = ? AND username = ?
            """,
            (file_id, target_user),
        )

        active_users = conn.execute(
            """
            SELECT username FROM access_policies
            WHERE file_id = ? AND status = 'active'
            """,
            (file_id,),
        ).fetchall()

        for (user,) in active_users:
            rewrapped = wrap_key(new_aes_key, load_public_key(user, KEYS_DIR))
            conn.execute(
                """
                UPDATE access_policies
                SET wrapped_key = ?, key_version = ?
                WHERE file_id = ? AND username = ?
                """,
                (rewrapped, new_version, file_id, user),
            )

    log_event(owner, file_id, f"REVOKE_ROTATE:{target_user}", "ALLOWED")
    return True


def read_file(username: str, file_id: str) -> bytes | None:
    with get_conn() as conn:
        file_row = conn.execute(
            "SELECT nonce, key_version FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        policy = conn.execute(
            """
            SELECT wrapped_key, key_version, status
            FROM access_policies
            WHERE file_id = ? AND username = ?
            """,
            (file_id, username),
        ).fetchone()

    if (
        not file_row
        or not policy
        or policy[2] != "active"
        or policy[0] is None
        or policy[1] != file_row[1]
    ):
        log_event(username, file_id, "READ", "DENIED")
        return None

    aes_key = unwrap_key(policy[0], load_private_key(username, KEYS_DIR))
    ciphertext = (STORAGE_DIR / f"{file_id}.enc").read_bytes()
    plaintext = decrypt_file_aes_gcm(aes_key, file_row[0], ciphertext)
    log_event(username, file_id, "READ", "ALLOWED")
    return plaintext
