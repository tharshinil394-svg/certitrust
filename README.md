# CertiTrust

**Your Achievement. Our Digital Trust.**

CertiTrust is a Flask + SQLite digital certificate generation and verification platform with Ed25519 digital signatures, SHA-256 integrity hashing, QR-based verification, an interactive drag-and-drop certificate layout editor, and Magic Eraser template cleanup.

## Features

- **Participant Certificate Portal (`/`)**: Lookup and download personal PDF certificates (requires matching full name + registered email) and verify certificates by ID or QR URL (`/verify/<certificate_id>`).
- **Admin Login & MFA (`/admin/login`, `/admin/mfa`)**: Session-based authentication with Werkzeug password hashing, CSRF protection, session fixation protection, and optional TOTP MFA.
- **Admin Dashboard (`/admin/dashboard`)**: Live SQLite statistics and recent certificate activity.
- **Interactive Certificate Layout Editor & Bulk Generation (`/admin/generate`)**: Upload PDF/PNG/JPG templates, erase unwanted text with Magic Eraser, drag-and-drop dynamic fields, upload Excel/CSV participant lists, and export individual PDFs or ZIP archives.
- **Certificate & Participant Management (`/admin/certificates`, `/admin/participants`, `/admin/downloads`)**: Search, filter, edit, revoke, restore, and reissue certificates.
- **Security & Audit (`/admin/security`)**: Ed25519 signing key rotation/revocation, suspicious activity alerts, and SHA-256 hash-chained audit logs.

## Local Setup

```powershell
pip install -r requirements.txt
copy .env.example .env
# Edit .env and set a strong SECRET_KEY
python -m flask --app app create-admin
python app.py
```

## Run Tests

```powershell
python -m pytest -v
```
