# VaultLayer — Dual-Layer Access Control Framework for Cloud Data Storage and Secure Sharing

Final-year B.Tech (CSE - IoT & CSBT) project implementing policy enforcement and hybrid cryptography for cloud file sharing.

Live Demo: [https://vaultlayer-sec.onrender.com](https://vaultlayer-sec.onrender.com)

## Architecture
- Layer 1 (Policy & Audit): SQLite-backed ownership, delegation, and revocation checks with SHA-256 hash-chained audit logs (db.py, access_engine.py).
- Layer 2 (Cryptography): Per-file AES-256-GCM encryption with RSA-2048 OAEP (SHA-256) key wrapping and key rotation on revocation (crypto_layer.py).
- Web UI: Flask dashboard (web_app.py, templates/index.html) for testing uploads, delegation, revocation, decryption, and audit-chain integrity.

## Run Locally
    python -m pip install -r requirements.txt
    python -m pytest -v
    python web_app.py

Open [http://127.0.0.1:5000](http://127.0.0.1:5000)
