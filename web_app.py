from flask import Flask, flash, redirect, render_template, request, url_for
from access_engine import read_file, register_user, revoke_and_rotate, share_file, upload_file
from db import fetch_audit_logs, get_conn, init_db, verify_audit_chain

app = Flask(__name__)
app.secret_key = "dev-secret-change-for-production"
init_db()


def _snapshot():
    with get_conn() as conn:
        users = conn.execute("SELECT username, role FROM users ORDER BY username").fetchall()
        files = conn.execute(
            "SELECT file_id, filename, owner, key_version FROM files ORDER BY file_id"
        ).fetchall()
        policies = conn.execute(
            """
            SELECT file_id, username, key_version, status
            FROM access_policies ORDER BY file_id, username
            """
        ).fetchall()
    logs = fetch_audit_logs()
    chain_ok, chain_count = verify_audit_chain()
    return users, files, policies, logs, chain_ok, chain_count


@app.route("/")
def index():
    users, files, policies, logs, chain_ok, chain_count = _snapshot()
    decrypted_preview = request.args.get("preview")
    return render_template(
        "index.html",
        users=users,
        files=files,
        policies=policies,
        logs=reversed(logs),
        chain_ok=chain_ok,
        chain_count=chain_count,
        decrypted_preview=decrypted_preview,
    )


@app.post("/users")
def add_user():
    username = request.form["username"].strip()
    role = request.form.get("role", "viewer").strip() or "viewer"
    if username:
        register_user(username, role)
        flash(f"Registered '{username}' ({role}) with RSA-2048 keypair.", "ok")
    return redirect(url_for("index"))


@app.post("/upload")
def upload():
    owner = request.form["owner"].strip()
    file_id = request.form["file_id"].strip()
    filename = request.form["filename"].strip() or f"{file_id}.txt"
    content = request.form["content"].encode("utf-8")
    upload_file(owner, file_id, filename, content)
    flash(f"Encrypted & uploaded '{file_id}' with AES-256-GCM.", "ok")
    return redirect(url_for("index"))


@app.post("/share")
def share():
    ok = share_file(
        request.form["owner"].strip(),
        request.form["file_id"].strip(),
        request.form["target_user"].strip(),
    )
    flash("Shared & wrapped AES key." if ok else "Share denied by policy.", "ok" if ok else "err")
    return redirect(url_for("index"))


@app.post("/revoke")
def revoke():
    ok = revoke_and_rotate(
        request.form["owner"].strip(),
        request.form["file_id"].strip(),
        request.form["target_user"].strip(),
    )
    flash(
        "Revoked access & rotated AES-256 key." if ok else "Revocation denied.",
        "ok" if ok else "err",
    )
    return redirect(url_for("index"))


@app.post("/read")
def read():
    data = read_file(request.form["username"].strip(), request.form["file_id"].strip())
    if data is None:
        flash("Access DENIED by Layer 1 policy or key version check.", "err")
        return redirect(url_for("index"))
    flash("Access ALLOWED: decrypted payload.", "ok")
    return redirect(url_for("index", preview=data.decode("utf-8", errors="replace")))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
