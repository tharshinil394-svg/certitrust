import base64
import csv
from datetime import date, datetime, timezone
from functools import wraps
import hmac
import io
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import zipfile
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from PIL import Image
from pypdf import PdfReader
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config
from database.db import get_db, init_app as init_db_app, init_db
from utils.batch_utils import (
    build_sample_excel,
    parse_participant_file,
    validate_participant_rows,
)
from utils.crypto_utils import (
    compute_audit_entry_hash,
    compute_payload_hash,
    decrypt_sensitive_data,
    encrypt_sensitive_data,
    ensure_keypair,
    generate_ed25519_keypair,
    generate_totp_secret,
    load_private_key,
    sign_payload_hash,
    sign_payload_hash_with_key,
    verify_signature,
    verify_signature_with_pem,
    verify_totp_code,
)
from utils.eraser_utils import apply_magic_eraser, decode_mask_data_url
from utils.pdf_utils import PreparedTemplate, generate_certificate_pdf
from utils.qr_utils import generate_qr_buffer


def _get_serializer(app: Flask) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="certitrust-download")


def _get_active_event(db) -> dict:
    row = db.execute(
        "SELECT id, event_name, event_date, organizer FROM events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row:
        return dict(row)
    return {
        "id": None,
        "event_name": "JANUS 2027",
        "event_date": "2027-01-15",
        "organizer": "JANUS 2027 Organizing Committee",
    }


def _record_audit_log(
    db,
    admin_id: int | None,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    details: str | None = None,
    ip_address: str | None = None,
) -> None:
    """Append a tamper-evident hash-chained entry to audit_logs."""
    last = db.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last and last["entry_hash"] else ""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    entry_hash = compute_audit_entry_hash(
        prev_hash=prev_hash,
        admin_id=admin_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        created_at=created_at,
    )
    db.execute(
        """
        INSERT INTO audit_logs (
            admin_id, action, target_type, target_id, details, ip_address, prev_hash, entry_hash, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (admin_id, action, target_type, target_id, details, ip_address, prev_hash, entry_hash, created_at),
    )


def _verify_audit_log_chain(db) -> dict:
    """Verify the SHA-256 hash chain across all audit_logs entries."""
    rows = db.execute(
        """
        SELECT id, admin_id, action, target_type, target_id, details, prev_hash, entry_hash, created_at
        FROM audit_logs
        ORDER BY id ASC
        """
    ).fetchall()
    expected_prev = ""
    for r in rows:
        if not r["entry_hash"]:
            # Legacy unchained row before migration; reset chain anchor if empty
            expected_prev = r["entry_hash"] or ""
            continue
        if (r["prev_hash"] or "") != expected_prev:
            return {"intact": False, "broken_id": r["id"], "total_entries": len(rows)}
        recomputed = compute_audit_entry_hash(
            prev_hash=r["prev_hash"] or "",
            admin_id=r["admin_id"],
            action=r["action"],
            target_type=r["target_type"],
            target_id=r["target_id"],
            details=r["details"],
            created_at=str(r["created_at"]),
        )
        if not hmac.compare_digest(recomputed, r["entry_hash"]):
            return {"intact": False, "broken_id": r["id"], "total_entries": len(rows)}
        expected_prev = r["entry_hash"]
    return {"intact": True, "broken_id": None, "total_entries": len(rows)}


def _ensure_initial_signing_key(app: Flask, db) -> None:
    """Register the initial server Ed25519 keypair in signing_keys if empty."""
    pub_pem = ensure_keypair(app.config["PRIVATE_KEY_PATH"], app.config["PUBLIC_KEY_PATH"])
    existing = db.execute("SELECT id FROM signing_keys LIMIT 1").fetchone()
    if not existing:
        db.execute(
            """
            INSERT INTO signing_keys (key_id, public_key_pem, private_key_path, status)
            VALUES ('ed25519-v1', ?, ?, 'active')
            """,
            (pub_pem, app.config["PRIVATE_KEY_PATH"]),
        )
        db.commit()


def _get_active_signing_key(app: Flask, db) -> dict:
    """Return the currently active signing key metadata (server-side only)."""
    row = db.execute(
        "SELECT key_id, public_key_pem, private_key_path, status FROM signing_keys WHERE status = 'active' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row:
        return dict(row)
    return {
        "key_id": "ed25519-v1",
        "public_key_pem": Path(app.config["PUBLIC_KEY_PATH"]).read_text(encoding="utf-8"),
        "private_key_path": app.config["PRIVATE_KEY_PATH"],
        "status": "active",
    }


def _verify_certificate_record(app: Flask, db, certificate_id: str) -> dict:
    """Verify certificate ID, data integrity, Ed25519 signature, key status, and revocation status."""
    cleaned_id = certificate_id.strip()
    row = db.execute(
        """
        SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name
        FROM certificates c
        LEFT JOIN events e ON c.event_id = e.id
        WHERE UPPER(c.certificate_id) = UPPER(?)
        """,
        (cleaned_id,),
    ).fetchone()

    ip_addr = request.remote_addr
    user_agent = request.headers.get("User-Agent", "")[:255]

    if not row:
        db.execute(
            """
            INSERT INTO verification_logs (certificate_id, verification_result, ip_address, user_agent)
            VALUES (?, 'not_found', ?, ?)
            """,
            (cleaned_id, ip_addr, user_agent),
        )
        db.commit()
        return {
            "status": "INVALID",
            "message": "Certificate could not be verified. Please check the certificate ID.",
            "certificate": None,
        }

    # Check signing key status
    key_row = db.execute(
        "SELECT public_key_pem, status FROM signing_keys WHERE key_id = ?",
        (row["key_id"],),
    ).fetchone()
    if key_row and key_row["status"] == "revoked":
        db.execute(
            """
            INSERT INTO verification_logs (certificate_id, verification_result, ip_address, user_agent)
            VALUES (?, 'revoked', ?, ?)
            """,
            (row["certificate_id"], ip_addr, user_agent),
        )
        db.commit()
        return {
            "status": "REVOKED",
            "message": "This certificate has been revoked. Contact the event organisers for assistance.",
            "certificate": None,
        }

    expected_hash = compute_payload_hash(
        certificate_id=row["certificate_id"],
        participant_name=row["participant_name"],
        participant_email=row["participant_email"],
        category=row["category"],
        issue_date=row["issue_date"],
        event_id=row["event_id"],
    )

    hash_matches = expected_hash == row["payload_hash"]
    if key_row:
        sig_valid = verify_signature_with_pem(
            row["payload_hash"],
            row["digital_signature"],
            key_row["public_key_pem"],
        )
    else:
        sig_valid = verify_signature(
            row["payload_hash"],
            row["digital_signature"],
            app.config["PUBLIC_KEY_PATH"],
        )

    if not (hash_matches and sig_valid):
        db.execute(
            """
            INSERT INTO verification_logs (certificate_id, verification_result, ip_address, user_agent)
            VALUES (?, 'tampered', ?, ?)
            """,
            (row["certificate_id"], ip_addr, user_agent),
        )
        db.commit()
        return {
            "status": "INVALID",
            "message": "Certificate could not be verified. Please check the certificate ID.",
            "certificate": None,
        }

    cert_summary = {
        "certificate_id": row["certificate_id"],
        "participant_name": row["participant_name"],
        "event_name": row["event_name"],
        "category": row["category"],
        "issue_date": row["issue_date"],
    }

    if row["status"] == "revoked":
        db.execute(
            """
            INSERT INTO verification_logs (certificate_id, verification_result, ip_address, user_agent)
            VALUES (?, 'revoked', ?, ?)
            """,
            (row["certificate_id"], ip_addr, user_agent),
        )
        db.commit()
        return {
            "status": "REVOKED",
            "message": "This certificate has been revoked. Contact the event organisers for assistance.",
            "certificate": None,
        }

    db.execute(
        """
        INSERT INTO verification_logs (certificate_id, verification_result, ip_address, user_agent)
        VALUES (?, 'valid', ?, ?)
        """,
        (row["certificate_id"], ip_addr, user_agent),
    )
    db.commit()
    return {
        "status": "VALID",
        "message": "Certificate Verified.",
        "certificate": cert_summary,
    }


def _is_localhost_url(url: str) -> bool:
    low = (url or "").strip().lower()
    return "127.0.0.1" in low or "localhost" in low


def _get_public_base_url(app: Flask) -> str:
    """Return the public base URL, preferring APP_BASE_URL / RENDER_EXTERNAL_URL and never emitting localhost in production."""
    configured = (
        app.config.get("APP_BASE_URL")
        or os.environ.get("APP_BASE_URL")
        or os.environ.get("RENDER_EXTERNAL_URL")
        or ""
    ).strip().rstrip("/")

    is_prod = (
        os.environ.get("FLASK_ENV") == "production"
        or bool(os.environ.get("RENDER"))
        or bool(os.environ.get("RENDER_EXTERNAL_URL"))
    )

    if configured and not (is_prod and _is_localhost_url(configured)):
        return configured

    try:
        from flask import has_request_context
        if has_request_context():
            req_root = (request.url_root or "").strip().rstrip("/")
            if req_root and not (is_prod and _is_localhost_url(req_root)):
                return req_root
    except Exception:
        pass

    return configured or "http://127.0.0.1:5000"


def _build_verification_url(app: Flask, certificate_id: str) -> str:
    return f"{_get_public_base_url(app)}/verify/{certificate_id}"


def create_app(config_class=Config) -> Flask:
    """Application factory for CertiTrust."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

    # Ensure required runtime directories and Ed25519 keypair exist
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["KEYS_DIR"], exist_ok=True)
    os.makedirs(app.config["CERTIFICATES_DIR"], exist_ok=True)
    app.config["TEMPLATES_UPLOAD_DIR"] = str(
        Path(app.config["DATABASE_PATH"]).resolve().parent / "certificate_templates"
    )
    os.makedirs(app.config["TEMPLATES_UPLOAD_DIR"], exist_ok=True)
    ensure_keypair(app.config["PRIVATE_KEY_PATH"], app.config["PUBLIC_KEY_PATH"])

    # Register database helpers & CLI commands
    init_db_app(app)

    # Initialize database schema, signing key, and optional env-var admin on startup
    with app.app_context():
        init_db()
        db_conn = get_db()
        _ensure_initial_signing_key(app, db_conn)
        if db_conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0:
            env_user = (os.environ.get("ADMIN_USERNAME") or "").strip()
            env_email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
            env_name = (os.environ.get("ADMIN_FULL_NAME") or "Student Admin").strip()
            env_pass = os.environ.get("ADMIN_PASSWORD") or ""
            if env_user and env_email and len(env_pass) >= 8:
                db_conn.execute(
                    """
                    INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
                    VALUES (?, ?, ?, ?, 'student_admin', 1)
                    """,
                    (env_user, env_email, generate_password_hash(env_pass), env_name),
                )
                db_conn.commit()

    @app.route("/health", methods=["GET"])
    def health_check():
        """Health check endpoint confirming CertiTrust backend is operational."""
        return jsonify(
            {
                "status": "ok",
                "application": app.config["APP_NAME"],
                "tagline": app.config["APP_TAGLINE"],
            }
        ), 200

    # ==========================================================
    # PAGE 1: PARTICIPANT CERTIFICATE PORTAL
    # ==========================================================
    @app.route("/", methods=["GET"])
    def portal_home():
        """Render the Participant Certificate Portal."""
        db = get_db()
        event = _get_active_event(db)
        return render_template(
            "portal.html",
            event_name=event["event_name"],
            event_organizer=event["organizer"],
            initial_verify_id=None,
            initial_verify_result=None,
        )

    @app.route("/verify", methods=["GET"])
    def verify_landing():
        """Redirect /verify to the verification section on the Participant Portal."""
        return redirect(url_for("portal_home") + "#verify")

    @app.route("/verify/<certificate_id>", methods=["GET"])
    def verify_via_qr(certificate_id: str):
        """QR-based verification endpoint rendering the portal with immediate verification status."""
        db = get_db()
        event = _get_active_event(db)
        result = _verify_certificate_record(app, db, certificate_id)
        return render_template(
            "portal.html",
            event_name=event["event_name"],
            event_organizer=event["organizer"],
            initial_verify_id=certificate_id.strip(),
            initial_verify_result=result,
        )

    @app.route("/api/certificates/lookup", methods=["POST"])
    def lookup_certificate():
        """Find a participant's certificate by matching both full name and registered email."""
        data = request.get_json(silent=True) or {}
        full_name = (data.get("participant_name") or "").strip()
        email = (data.get("participant_email") or "").strip().lower()

        if len(full_name) < 2 or "@" not in email or "." not in email:
            return jsonify(
                {
                    "found": False,
                    "error": "Please provide both your full name and a valid registered email address.",
                }
            ), 400

        db = get_db()
        row = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE LOWER(TRIM(c.participant_name)) = LOWER(?)
              AND LOWER(TRIM(c.participant_email)) = ?
            ORDER BY c.id DESC
            LIMIT 1
            """,
            (full_name, email),
        ).fetchone()

        if not row:
            return jsonify(
                {
                    "found": False,
                    "error": "No certificate found matching that full name and registered email. Please check your details.",
                }
            ), 404

        serializer = _get_serializer(app)
        token = serializer.dumps(
            {
                "certificate_id": row["certificate_id"],
                "participant_email": row["participant_email"].lower(),
            }
        )

        verification_url = _build_verification_url(app, row["certificate_id"])
        download_url = url_for(
            "download_certificate",
            certificate_id=row["certificate_id"],
            token=token,
        )

        return jsonify(
            {
                "found": True,
                "certificate": {
                    "certificate_id": row["certificate_id"],
                    "participant_name": row["participant_name"],
                    "event_name": row["event_name"],
                    "team_name": row["team_name"],
                    "project_title": row["project_title"],
                    "category": row["category"],
                    "issue_date": row["issue_date"],
                    "status": row["status"],
                    "revocation_reason": row["revocation_reason"],
                    "verification_url": verification_url,
                    "download_url": download_url,
                },
            }
        ), 200

    @app.route("/certificates/download/<certificate_id>", methods=["GET"])
    def download_certificate(certificate_id: str):
        """Download the certificate PDF after validating the participant's signed token."""
        token = request.args.get("token", "")
        if not token:
            abort(403, description="Verification token required to download certificate.")

        serializer = _get_serializer(app)
        try:
            payload = serializer.loads(token, max_age=3600)
        except (BadSignature, SignatureExpired):
            abort(403, description="Download link expired or invalid. Please verify your details again.")

        if payload.get("certificate_id") != certificate_id:
            abort(403, description="Token does not match requested certificate.")

        db = get_db()
        row = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                   COALESCE(e.event_date, c.issue_date) AS event_date
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,),
        ).fetchone()

        if not row or row["participant_email"].lower() != payload.get("participant_email"):
            abort(404, description="Certificate not found.")

        if row["status"] == "revoked":
            abort(403, description="Revoked certificates cannot be downloaded.")

        pdf_file = (
            Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
        )
        verification_url = _build_verification_url(app, row["certificate_id"])
        generate_certificate_pdf(
            cert_data=dict(row),
            event_name=row["event_name"],
            verification_url=verification_url,
            output_path=str(pdf_file),
            template_config=_get_active_template(db),
        )

        db.execute(
            """
            UPDATE certificates
            SET pdf_path = ?,
                download_count = COALESCE(download_count, 0) + 1,
                last_downloaded_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (str(pdf_file), row["id"]),
        )
        db.commit()

        return send_file(
            str(pdf_file),
            as_attachment=True,
            download_name=f"CertiTrust_{row['certificate_id']}.pdf",
            mimetype="application/pdf",
        )

    @app.route("/api/verify/<certificate_id>", methods=["GET"])
    def verify_certificate_api(certificate_id: str):
        """JSON endpoint for certificate verification."""
        db = get_db()
        result = _verify_certificate_record(app, db, certificate_id)
        return jsonify(result), 200

    # ==========================================================
    # ADMIN AUTHENTICATION (PAGE 2) & DASHBOARD (PAGE 3)
    # ==========================================================
    def _get_csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    def _validate_csrf() -> bool:
        expected = session.get("csrf_token")
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not submitted:
            return False
        return hmac.compare_digest(expected, submitted)

    def admin_required(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            admin_id = session.get("admin_id")
            if not admin_id:
                if request.path.startswith("/admin/api/"):
                    return jsonify({"error": "Authentication required."}), 401
                return redirect(url_for("admin_login"))

            db = get_db()
            admin = db.execute(
                "SELECT id, username, email, full_name, role, is_active FROM admins WHERE id = ?",
                (admin_id,),
            ).fetchone()
            if not admin or admin["is_active"] != 1:
                session.clear()
                if request.path.startswith("/admin/api/"):
                    return jsonify({"error": "Invalid or inactive admin session."}), 401
                return redirect(url_for("admin_login"))

            g.admin = dict(admin)
            return view(*args, **kwargs)

        return wrapped_view

    def role_required(*allowed_roles):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if not getattr(g, "admin", None):
                    return jsonify({"error": "Authentication required."}), 401
                if g.admin.get("role") not in allowed_roles:
                    return jsonify({"error": "Insufficient role permissions."}), 403
                return view(*args, **kwargs)

            return wrapped

        return decorator

    def _get_active_template(db) -> dict | None:
        row = db.execute(
            "SELECT * FROM certificate_templates WHERE is_active = 1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        tpl = dict(row)
        if not tpl.get("file_path") or not os.path.exists(tpl["file_path"]):
            return None
        return tpl

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        """Authenticate an admin user with CSRF and session fixation protection."""
        if session.get("admin_id"):
            db = get_db()
            active = db.execute(
                "SELECT id FROM admins WHERE id = ? AND is_active = 1",
                (session["admin_id"],),
            ).fetchone()
            if active:
                return redirect(url_for("admin_dashboard"))
            session.clear()

        if request.method == "GET":
            return render_template(
                "admin_login.html",
                csrf_token=_get_csrf_token(),
                error=None,
                identifier="",
            )

        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""

        if not _validate_csrf():
            return (
                render_template(
                    "admin_login.html",
                    csrf_token=_get_csrf_token(),
                    error="Invalid or expired security token. Please try again.",
                    identifier=identifier,
                ),
                400,
            )

        if not identifier or not password:
            return (
                render_template(
                    "admin_login.html",
                    csrf_token=_get_csrf_token(),
                    error="Both username/email and password are required.",
                    identifier=identifier,
                ),
                400,
            )

        db = get_db()
        admin = db.execute(
            """
            SELECT id, username, email, password_hash, full_name, is_active, mfa_enabled, mfa_secret
            FROM admins
            WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
            LIMIT 1
            """,
            (identifier, identifier),
        ).fetchone()

        if not admin or not check_password_hash(admin["password_hash"], password):
            _record_audit_log(
                db,
                admin["id"] if admin else None,
                "ADMIN_LOGIN_FAILED",
                "admin",
                identifier,
                "Invalid credentials attempt",
                request.remote_addr,
            )
            recent_fails = db.execute(
                """
                SELECT COUNT(*) AS cnt FROM audit_logs
                WHERE action = 'ADMIN_LOGIN_FAILED'
                  AND (target_id = ? OR ip_address = ?)
                  AND created_at >= datetime('now', '-10 minutes')
                """,
                (identifier, request.remote_addr),
            ).fetchone()["cnt"]
            if int(recent_fails) >= 5:
                _record_audit_log(
                    db,
                    admin["id"] if admin else None,
                    "SUSPICIOUS_LOGIN_ACTIVITY",
                    "admin",
                    identifier,
                    f"{recent_fails} failed login attempts in 10 minutes",
                    request.remote_addr,
                )
            db.commit()
            return (
                render_template(
                    "admin_login.html",
                    csrf_token=_get_csrf_token(),
                    error="Invalid username/email or password.",
                    identifier=identifier,
                ),
                401,
            )

        if admin["is_active"] != 1:
            return (
                render_template(
                    "admin_login.html",
                    csrf_token=_get_csrf_token(),
                    error="This admin account is inactive. Contact the system administrator.",
                    identifier=identifier,
                ),
                403,
            )

        # Regenerate session state to prevent session fixation
        session.clear()
        session.permanent = True
        session["csrf_token"] = secrets.token_urlsafe(32)

        if admin["mfa_enabled"] == 1 and admin["mfa_secret"]:
            session["pending_mfa_admin_id"] = admin["id"]
            _record_audit_log(
                db,
                admin["id"],
                "ADMIN_MFA_CHALLENGE",
                "admin",
                admin["username"],
                "Password verified; awaiting MFA TOTP code",
                request.remote_addr,
            )
            db.commit()
            return redirect(url_for("admin_mfa"))

        session["admin_id"] = admin["id"]
        session["admin_username"] = admin["username"]

        db.execute(
            "UPDATE admins SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
            (admin["id"],),
        )
        _record_audit_log(
            db,
            admin["id"],
            "ADMIN_LOGIN",
            "admin",
            admin["username"],
            "Successful admin login",
            request.remote_addr,
        )
        db.commit()

        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/mfa", methods=["GET", "POST"])
    def admin_mfa():
        """Verify 6-digit TOTP MFA code before granting admin dashboard access."""
        pending_id = session.get("pending_mfa_admin_id")
        if not pending_id:
            return redirect(url_for("admin_login"))

        if request.method == "GET":
            return render_template(
                "admin_mfa.html",
                csrf_token=_get_csrf_token(),
                error=None,
            )

        if not _validate_csrf():
            return (
                render_template(
                    "admin_mfa.html",
                    csrf_token=_get_csrf_token(),
                    error="Invalid or expired security token. Please try again.",
                ),
                400,
            )

        code = (request.form.get("totp_code") or "").strip()
        db = get_db()
        admin = db.execute(
            "SELECT id, username, mfa_enabled, mfa_secret, is_active FROM admins WHERE id = ?",
            (pending_id,),
        ).fetchone()

        if not admin or admin["is_active"] != 1 or not admin["mfa_secret"]:
            session.clear()
            return redirect(url_for("admin_login"))

        if not verify_totp_code(decrypt_sensitive_data(admin["mfa_secret"], app.config["SECRET_KEY"]), code):
            _record_audit_log(
                db,
                admin["id"],
                "ADMIN_MFA_FAILED",
                "admin",
                admin["username"],
                "Invalid TOTP code entered",
                request.remote_addr,
            )
            db.commit()
            return (
                render_template(
                    "admin_mfa.html",
                    csrf_token=_get_csrf_token(),
                    error="Invalid 6-digit authentication code. Please try again.",
                ),
                401,
            )

        session.pop("pending_mfa_admin_id", None)
        session["admin_id"] = admin["id"]
        session["admin_username"] = admin["username"]
        session["csrf_token"] = secrets.token_urlsafe(32)

        db.execute(
            "UPDATE admins SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?",
            (admin["id"],),
        )
        _record_audit_log(
            db,
            admin["id"],
            "ADMIN_LOGIN_MFA",
            "admin",
            admin["username"],
            "Successful admin login with MFA",
            request.remote_addr,
        )
        db.commit()
        return redirect(url_for("admin_dashboard"))

    def _get_dashboard_stats(db) -> dict:
        target = int(app.config.get("HACKATHON_TARGET_CERTIFICATES", 400))
        row = db.execute(
            """
            SELECT
                COUNT(DISTINCT LOWER(participant_email)) AS total_participants,
                COUNT(*) AS certificates_generated,
                COALESCE(SUM(CASE WHEN status = 'valid' THEN 1 ELSE 0 END), 0) AS valid_certificates,
                COALESCE(SUM(CASE WHEN status = 'revoked' THEN 1 ELSE 0 END), 0) AS revoked_certificates,
                COALESCE(SUM(CASE WHEN COALESCE(download_count, 0) > 0 THEN 1 ELSE 0 END), 0) AS certificates_downloaded
            FROM certificates
            """
        ).fetchone()
        deleted_row = db.execute(
            "SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'CERTIFICATE_DELETED'"
        ).fetchone()

        generated = int(row["certificates_generated"])
        pending = max(0, target - generated)
        pct = round(min(100.0, (generated / target) * 100.0), 1) if target > 0 else 0.0

        return {
            "target_certificates": target,
            "total_participants": int(row["total_participants"]),
            "certificates_generated": generated,
            "pending_certificates": pending,
            "certificates_remaining": pending,
            "valid_certificates": int(row["valid_certificates"]),
            "revoked_certificates": int(row["revoked_certificates"]),
            "deleted_certificates": int(deleted_row["cnt"]) if deleted_row else 0,
            "certificates_downloaded": int(row["certificates_downloaded"]),
            "generation_percentage": pct,
        }

    def _get_downloaded_certificates(db, limit: int = 15) -> list[dict]:
        rows = db.execute(
            """
            SELECT certificate_id, participant_name, participant_email, download_count, last_downloaded_at, status
            FROM certificates
            WHERE COALESCE(download_count, 0) > 0
            ORDER BY last_downloaded_at DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "certificate_id": r["certificate_id"],
                "participant_name": r["participant_name"],
                "participant_email": r["participant_email"],
                "download_count": int(r["download_count"]),
                "last_downloaded_at": str(r["last_downloaded_at"] or ""),
                "status": r["status"],
            }
            for r in rows
        ]

    def _get_recent_certificates(db, limit: int = 8) -> list[dict]:
        rows = db.execute(
            """
            SELECT certificate_id, participant_name, issue_date, created_at, status
            FROM certificates
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "certificate_id": r["certificate_id"],
                "participant_name": r["participant_name"],
                "issue_date": r["issue_date"],
                "created_at": str(r["created_at"]),
                "status": r["status"],
            }
            for r in rows
        ]

    @app.route("/admin/dashboard", methods=["GET"])
    @admin_required
    def admin_dashboard():
        """Render the authenticated Admin Dashboard overview."""
        db = get_db()
        event = _get_active_event(db)
        stats = _get_dashboard_stats(db)
        recent_certificates = _get_recent_certificates(db)

        return render_template(
            "admin_dashboard.html",
            admin=g.admin,
            event_name=event["event_name"],
            stats=stats,
            recent_certificates=recent_certificates,
            csrf_token=_get_csrf_token(),
            active_page="dashboard",
        )

    @app.route("/admin/downloads", methods=["GET"])
    @admin_required
    def admin_downloads_page():
        """Render the dedicated Downloaded by Participants page."""
        db = get_db()
        event = _get_active_event(db)
        downloaded = _get_downloaded_certificates(db, limit=200)
        return render_template(
            "admin_downloads.html",
            admin=g.admin,
            event_name=event["event_name"],
            downloaded_certificates=downloaded,
            csrf_token=_get_csrf_token(),
            active_page="downloads",
        )

    @app.route("/admin/api/downloads", methods=["GET"])
    @admin_required
    def admin_downloads_api():
        """Search participants who have downloaded their certificates."""
        query = (request.args.get("q") or "").strip()
        db = get_db()
        sql = """
            SELECT certificate_id, participant_name, participant_email, download_count, last_downloaded_at, status
            FROM certificates
            WHERE COALESCE(download_count, 0) > 0
        """
        params: list = []
        if query:
            like_q = f"%{query}%"
            sql += """
                AND (
                    UPPER(certificate_id) LIKE UPPER(?)
                    OR LOWER(participant_name) LIKE LOWER(?)
                    OR LOWER(participant_email) LIKE LOWER(?)
                )
            """
            params.extend([like_q, like_q, like_q])
        sql += " ORDER BY last_downloaded_at DESC, id DESC LIMIT 200"

        rows = db.execute(sql, tuple(params)).fetchall()
        return jsonify(
            {
                "downloaded_certificates": [
                    {
                        "certificate_id": r["certificate_id"],
                        "participant_name": r["participant_name"],
                        "participant_email": r["participant_email"],
                        "download_count": int(r["download_count"]),
                        "last_downloaded_at": str(r["last_downloaded_at"] or ""),
                        "status": r["status"],
                    }
                    for r in rows
                ]
            }
        ), 200

    @app.route("/admin/certificates", methods=["GET"])
    @admin_required
    def admin_certificates_page():
        """Render the dedicated Manage Certificates page."""
        db = get_db()
        event = _get_active_event(db)
        certs = db.execute(
            """
            SELECT serial_number, certificate_id, participant_name, participant_email, team_name, project_title,
                   category, issue_date, status, reissued_from, COALESCE(download_count, 0) AS download_count
            FROM certificates
            ORDER BY COALESCE(serial_number, id) ASC, id ASC
            LIMIT 500
            """
        ).fetchall()
        return render_template(
            "admin_certificates.html",
            admin=g.admin,
            event_name=event["event_name"],
            certificates=[dict(c) for c in certs],
            csrf_token=_get_csrf_token(),
            active_page="certificates",
        )

    @app.route("/admin/participants", methods=["GET"])
    @admin_required
    def admin_participants_page():
        """Render the dedicated Manage Participants page."""
        db = get_db()
        event = _get_active_event(db)
        participants = db.execute(
            """
            SELECT serial_number, certificate_id, participant_name, participant_email, team_name, project_title,
                   category, issue_date, status, reissued_from
            FROM certificates
            ORDER BY COALESCE(serial_number, id) ASC, id ASC
            LIMIT 500
            """
        ).fetchall()
        return render_template(
            "admin_participants.html",
            admin=g.admin,
            event_name=event["event_name"],
            participants=[dict(p) for p in participants],
            csrf_token=_get_csrf_token(),
            active_page="participants",
        )

    def _next_serial_number(db) -> int:
        row = db.execute(
            "SELECT COALESCE(MAX(serial_number), 0) AS max_sn FROM certificates"
        ).fetchone()
        return int(row["max_sn"]) + 1

    @app.route("/admin/api/participants", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_add_participant():
        """Add a single real participant and issue a cryptographically signed certificate."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        name = (data.get("participant_name") or "").strip()
        email = (data.get("participant_email") or "").strip().lower()
        team = (data.get("team_name") or "").strip() or None
        project_title = (data.get("project_title") or "").strip() or None
        category = (data.get("certificate_type") or "Participation").strip() or "Participation"

        if len(name) < 2 or "@" not in email or "." not in email:
            return jsonify({"error": "Valid participant name and email are required."}), 400

        db = get_db()
        existing = db.execute(
            "SELECT certificate_id FROM certificates WHERE LOWER(participant_email) = ?",
            (email,),
        ).fetchone()
        if existing:
            return jsonify({"error": f"Participant email already has certificate {existing['certificate_id']}."}), 400

        event = _get_active_event(db)
        event_id = event["id"]
        if event_id is None:
            cur_evt = db.execute(
                "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
                (event["event_name"], event["event_date"], event["organizer"]),
            )
            event_id = cur_evt.lastrowid

        serial_num = _next_serial_number(db)
        cert_id = _generate_unpredictable_cert_id(db)
        issue_date = date.today().isoformat()
        active_key = _get_active_signing_key(app, db)
        active_template = _get_active_template(db)

        payload_hash = compute_payload_hash(
            certificate_id=cert_id,
            participant_name=name,
            participant_email=email,
            category=category,
            issue_date=issue_date,
            event_id=event_id,
        )
        signature = sign_payload_hash(payload_hash, active_key["private_key_path"])
        verify_url = _build_verification_url(app, cert_id)
        pdf_path = Path(app.config["CERTIFICATES_DIR"]) / f"{cert_id}.pdf"

        generate_certificate_pdf(
            cert_data={
                "certificate_id": cert_id,
                "participant_name": name,
                "participant_email": email,
                "category": category,
                "issue_date": issue_date,
                "event_date": event["event_date"],
            },
            event_name=event["event_name"],
            verification_url=verify_url,
            output_path=str(pdf_path),
            template_config=active_template,
        )

        db.execute(
            """
            INSERT INTO certificates (
                serial_number, certificate_id, event_id, participant_name, participant_email,
                team_name, project_title, category, issue_date, payload_hash, digital_signature,
                key_id, pdf_path, qr_data, status, issued_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', ?)
            """,
            (
                serial_num,
                cert_id,
                event_id,
                name,
                email,
                team,
                project_title,
                category,
                issue_date,
                payload_hash,
                signature,
                active_key["key_id"],
                str(pdf_path),
                verify_url,
                g.admin["id"],
            ),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "PARTICIPANT_ADDED",
            "certificate",
            cert_id,
            f"Added participant #{serial_num} {name} ({email})",
            request.remote_addr,
        )
        db.commit()
        return jsonify(
            {
                "serial_number": serial_num,
                "certificate_id": cert_id,
                "participant_name": name,
                "status": "valid",
            }
        ), 201

    def _remove_certificate_pdf(cert_row) -> None:
        """Delete any cached PDF file associated with a certificate record."""
        candidates = {
            Path(app.config["CERTIFICATES_DIR"]) / f"{cert_row['certificate_id']}.pdf",
        }
        if cert_row["pdf_path"]:
            candidates.add(Path(cert_row["pdf_path"]))
        for p in candidates:
            try:
                if p.exists() and p.is_file():
                    p.unlink()
            except OSError:
                pass

    def _reissue_certificate_record(
        db,
        old_row,
        admin_id: int,
        ip_addr: str | None,
        overrides: dict | None = None,
        prepared_tpl=None,
        active_key: dict | None = None,
        active_template: dict | None = None,
    ) -> str:
        """Revoke an existing certificate and issue a new signed certificate with updated fields."""
        overrides = overrides or {}
        new_name = (overrides.get("participant_name") or old_row["participant_name"]).strip()
        new_email = (overrides.get("participant_email") or old_row["participant_email"]).strip().lower()
        new_team = overrides["team_name"] if "team_name" in overrides else old_row["team_name"]
        new_project = overrides["project_title"] if "project_title" in overrides else old_row["project_title"]
        new_category = (overrides.get("category") or old_row["category"] or "Participation").strip()

        new_cert_id = _generate_unpredictable_cert_id(db)
        issue_date = date.today().isoformat()
        active_key = active_key or _get_active_signing_key(app, db)
        active_template = active_template if active_template is not None else _get_active_template(db)

        payload_hash = compute_payload_hash(
            certificate_id=new_cert_id,
            participant_name=new_name,
            participant_email=new_email,
            category=new_category,
            issue_date=issue_date,
            event_id=old_row["event_id"],
        )
        signature = sign_payload_hash(payload_hash, active_key["private_key_path"])
        verify_url = _build_verification_url(app, new_cert_id)
        pdf_path = Path(app.config["CERTIFICATES_DIR"]) / f"{new_cert_id}.pdf"

        cert_dict = {
            "certificate_id": new_cert_id,
            "participant_name": new_name,
            "participant_email": new_email,
            "category": new_category,
            "issue_date": issue_date,
            "event_date": old_row["event_date"],
            "payload_hash": payload_hash,
        }
        generate_certificate_pdf(
            cert_data=cert_dict,
            event_name=old_row["event_name"],
            verification_url=verify_url,
            output_path=str(pdf_path),
            template_config=active_template,
            prepared_template=prepared_tpl,
        )

        kept_serial = old_row["serial_number"] if "serial_number" in old_row.keys() and old_row["serial_number"] is not None else _next_serial_number(db)

        db.execute(
            """
            UPDATE certificates
            SET serial_number = NULL,
                status = 'revoked',
                revocation_reason = ?,
                revoked_at = CURRENT_TIMESTAMP,
                revoked_by = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (f"Reissued as {new_cert_id}", admin_id, old_row["id"]),
        )
        _remove_certificate_pdf(old_row)

        db.execute(
            """
            INSERT INTO certificates (
                serial_number, certificate_id, event_id, participant_name, participant_email,
                team_name, project_title, category, issue_date,
                payload_hash, digital_signature, key_id, pdf_path, qr_data,
                status, issued_by, reissued_from
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', ?, ?)
            """,
            (
                kept_serial,
                new_cert_id,
                old_row["event_id"],
                new_name,
                new_email,
                new_team,
                new_project,
                new_category,
                issue_date,
                payload_hash,
                signature,
                active_key["key_id"],
                str(pdf_path),
                verify_url,
                admin_id,
                old_row["certificate_id"],
            ),
        )
        _record_audit_log(
            db,
            admin_id,
            "CERTIFICATE_REISSUED",
            "certificate",
            new_cert_id,
            f"Reissued from {old_row['certificate_id']} for {new_name} ({new_email}) using key {active_key['key_id']}",
            ip_addr,
        )
        return new_cert_id

    @app.route("/admin/api/participants/<certificate_id>", methods=["POST"])
    @admin_required
    def admin_update_participant(certificate_id: str):
        """Update participant details (metadata update or controlled certificate reissue)."""
        data = request.get_json(silent=True) or {}
        name = (data.get("participant_name") or "").strip()
        email = (data.get("participant_email") or "").strip().lower()
        team = (data.get("team_name") or "").strip() or None
        project_title = (data.get("project_title") or "").strip() or None
        category = (data.get("certificate_type") or data.get("category") or "").strip()
        reissue_cert = bool(data.get("reissue_certificate", False))

        if len(name) < 2 or "@" not in email or "." not in email:
            return jsonify({"error": "Valid participant name and email are required."}), 400

        db = get_db()
        row = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                   COALESCE(e.event_date, c.issue_date) AS event_date
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,),
        ).fetchone()
        if not row:
            return jsonify({"error": "Certificate record not found."}), 404

        new_category = category or row["category"] or "Participation"
        if project_title is None and "project_title" not in data:
            project_title = row["project_title"]

        conflict = db.execute(
            """
            SELECT certificate_id FROM certificates
            WHERE LOWER(participant_email) = ?
              AND status = 'valid'
              AND id != ?
            """,
            (email, row["id"]),
        ).fetchone()
        if conflict:
            return jsonify({"error": f"Email {email} is already assigned to valid certificate {conflict['certificate_id']}."}), 400

        if reissue_cert:
            new_cert_id = _reissue_certificate_record(
                db,
                row,
                g.admin["id"],
                request.remote_addr,
                overrides={
                    "participant_name": name,
                    "participant_email": email,
                    "team_name": team,
                    "project_title": project_title,
                    "category": new_category,
                },
            )
            db.commit()
            return jsonify(
                {
                    "certificate_id": new_cert_id,
                    "old_certificate_id": row["certificate_id"],
                    "reissued": True,
                    "updated": True,
                }
            ), 200

        active_key = _get_active_signing_key(app, db)
        new_hash = compute_payload_hash(
            certificate_id=row["certificate_id"],
            participant_name=name,
            participant_email=email,
            category=new_category,
            issue_date=row["issue_date"],
            event_id=row["event_id"],
        )
        new_sig = sign_payload_hash(new_hash, active_key["private_key_path"])

        db.execute(
            """
            UPDATE certificates
            SET participant_name = ?,
                participant_email = ?,
                team_name = ?,
                project_title = ?,
                category = ?,
                payload_hash = ?,
                digital_signature = ?,
                key_id = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (name, email, team, project_title, new_category, new_hash, new_sig, active_key["key_id"], row["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "PARTICIPANT_UPDATED",
            "certificate",
            row["certificate_id"],
            f"Updated participant {name} ({email}, {new_category})",
            request.remote_addr,
        )
        db.commit()

        pdf_file = Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
        if pdf_file.exists():
            verify_url = _build_verification_url(app, row["certificate_id"])
            updated_dict = dict(row)
            updated_dict.update(
                {
                    "participant_name": name,
                    "participant_email": email,
                    "team_name": team,
                    "project_title": project_title,
                    "category": new_category,
                    "payload_hash": new_hash,
                }
            )
            generate_certificate_pdf(
                cert_data=updated_dict,
                event_name=row["event_name"],
                verification_url=verify_url,
                output_path=str(pdf_file),
                template_config=_get_active_template(db),
            )

        return jsonify({"certificate_id": row["certificate_id"], "reissued": False, "updated": True}), 200

    @app.route("/admin/api/participants/bulk-import-preview", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_bulk_import_preview():
        """Parse an uploaded CSV/Excel file and return a preview diff against existing records."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        file = request.files.get("file")
        if not file or not file.filename:
            return jsonify({"error": "Please choose an Excel (.xlsx) or CSV (.csv) file."}), 400

        ext = Path(file.filename).suffix.lower()
        if ext not in (".csv", ".xlsx"):
            return jsonify({"error": "Only .csv and .xlsx files are supported."}), 400

        raw_bytes = file.read()
        rows: list[list[str]] = []
        try:
            if ext == ".csv":
                text = raw_bytes.decode("utf-8-sig")
                rows = list(csv.reader(io.StringIO(text)))
            else:
                import openpyxl
                wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
                ws = wb.active
                for row in ws.iter_rows(values_only=True):
                    rows.append(["" if v is None else str(v) for v in row])
        except Exception:
            return jsonify({"error": "Unable to read the uploaded file. Check formatting."}), 400

        if len(rows) < 2:
            return jsonify({"error": "Uploaded file contains no data rows."}), 400

        headers = [h.strip().lower() for h in rows[0]]

        def _col(*names):
            for n in names:
                if n in headers:
                    return headers.index(n)
            return -1

        idx_cert = _col("certificate id", "certificate_id", "id")
        idx_email = _col("email address", "email", "participant_email", "registered email")
        idx_name = _col("participant name", "name", "participant_name", "full name")
        idx_type = _col("certificate type", "category", "certificate_type", "type")
        idx_team = _col("team", "team name", "team_name")
        idx_project = _col("project", "project title", "project_title")

        if idx_cert < 0 and idx_email < 0:
            return jsonify({"error": "File must include a 'Certificate ID' or 'Email Address' column to match records."}), 400

        db = get_db()
        matched_updates = []
        unmatched = []

        for row_num, r in enumerate(rows[1:], start=2):
            if not any((c or "").strip() for c in r):
                continue

            def _val(idx):
                return (r[idx] if 0 <= idx < len(r) else "").strip()

            cert_id = _val(idx_cert)
            email_val = _val(idx_email).lower()
            existing = None
            if cert_id:
                existing = db.execute(
                    "SELECT certificate_id, participant_name, participant_email, team_name, project_title, category FROM certificates WHERE UPPER(certificate_id) = UPPER(?)",
                    (cert_id,),
                ).fetchone()
            elif email_val:
                existing = db.execute(
                    "SELECT certificate_id, participant_name, participant_email, team_name, project_title, category FROM certificates WHERE LOWER(participant_email) = ? ORDER BY id DESC LIMIT 1",
                    (email_val,),
                ).fetchone()

            if not existing:
                unmatched.append({"row": row_num, "certificate_id": cert_id, "email": email_val})
                continue

            new_name = _val(idx_name) or existing["participant_name"]
            new_email = email_val or existing["participant_email"]
            new_type = _val(idx_type) or existing["category"]
            new_team = _val(idx_team) if idx_team >= 0 else (existing["team_name"] or "")
            new_project = _val(idx_project) if idx_project >= 0 else (existing["project_title"] or "")

            if len(new_name) < 2 or "@" not in new_email or "." not in new_email:
                unmatched.append({"row": row_num, "certificate_id": existing["certificate_id"], "email": new_email, "reason": "Invalid name or email"})
                continue

            matched_updates.append(
                {
                    "certificate_id": existing["certificate_id"],
                    "old_name": existing["participant_name"],
                    "new_name": new_name,
                    "old_email": existing["participant_email"],
                    "new_email": new_email,
                    "old_type": existing["category"],
                    "new_type": new_type,
                    "team_name": new_team,
                    "project_title": new_project,
                }
            )

        return jsonify(
            {
                "matched_count": len(matched_updates),
                "unmatched_count": len(unmatched),
                "updates": matched_updates,
                "unmatched": unmatched[:25],
            }
        ), 200

    @app.route("/admin/api/participants/bulk-update", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_bulk_update_participants():
        """Bulk update participant records in a single transaction, with optional controlled reissue."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        updates = payload.get("updates")
        reissue_cert = bool(payload.get("reissue_certificate", False))

        if not isinstance(updates, list) or len(updates) == 0:
            return jsonify({"error": "No participant updates provided."}), 400

        db = get_db()
        active_key = _get_active_signing_key(app, db)
        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if (reissue_cert and active_template) else None

        updated_ids: list[str] = []
        reissued_pairs: list[dict] = []

        try:
            db.execute("BEGIN")
            for item in updates:
                cid = str(item.get("certificate_id") or "").strip()
                row = db.execute(
                    """
                    SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                           COALESCE(e.event_date, c.issue_date) AS event_date
                    FROM certificates c
                    LEFT JOIN events e ON c.event_id = e.id
                    WHERE c.certificate_id = ?
                    """,
                    (cid,),
                ).fetchone()
                if not row:
                    raise ValueError(f"Certificate {cid} not found.")

                new_name = (item.get("participant_name") if item.get("participant_name") is not None else row["participant_name"]).strip()
                new_email = (item.get("participant_email") if item.get("participant_email") is not None else row["participant_email"]).strip().lower()
                new_type = (item.get("certificate_type") if item.get("certificate_type") is not None else row["category"]).strip() or "Participation"
                new_team = (item.get("team_name") if "team_name" in item else row["team_name"])
                new_team = new_team.strip() or None if isinstance(new_team, str) else new_team
                new_project = (item.get("project_title") if "project_title" in item else row["project_title"])
                new_project = new_project.strip() or None if isinstance(new_project, str) else new_project

                if len(new_name) < 2 or "@" not in new_email or "." not in new_email:
                    raise ValueError(f"Invalid name or email for {cid}.")

                if reissue_cert:
                    new_id = _reissue_certificate_record(
                        db,
                        row,
                        g.admin["id"],
                        request.remote_addr,
                        overrides={
                            "participant_name": new_name,
                            "participant_email": new_email,
                            "team_name": new_team,
                            "project_title": new_project,
                            "category": new_type,
                        },
                        prepared_tpl=prepared_tpl,
                        active_key=active_key,
                        active_template=active_template,
                    )
                    reissued_pairs.append({"old_certificate_id": cid, "new_certificate_id": new_id})
                    updated_ids.append(new_id)
                else:
                    new_hash = compute_payload_hash(
                        certificate_id=row["certificate_id"],
                        participant_name=new_name,
                        participant_email=new_email,
                        category=new_type,
                        issue_date=row["issue_date"],
                        event_id=row["event_id"],
                    )
                    new_sig = sign_payload_hash_with_key(new_hash, load_private_key(active_key["private_key_path"]))
                    db.execute(
                        """
                        UPDATE certificates
                        SET participant_name = ?,
                            participant_email = ?,
                            team_name = ?,
                            project_title = ?,
                            category = ?,
                            payload_hash = ?,
                            digital_signature = ?,
                            key_id = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (new_name, new_email, new_team, new_project, new_type, new_hash, new_sig, active_key["key_id"], row["id"]),
                    )
                    updated_ids.append(cid)

            _record_audit_log(
                db,
                g.admin["id"],
                "PARTICIPANT_BULK_UPDATED",
                "certificate",
                ",".join(updated_ids[:10]),
                f"Bulk updated {len(updated_ids)} record(s) (reissue={reissue_cert})",
                request.remote_addr,
            )
            db.commit()
        except ValueError as exc:
            db.rollback()
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            db.rollback()
            return jsonify({"error": f"Bulk update failed: {exc}"}), 500

        return jsonify(
            {
                "updated_count": len(updated_ids),
                "reissued": reissue_cert,
                "reissued_pairs": reissued_pairs,
                "certificate_ids": updated_ids,
            }
        ), 200

    def _expand_serial_expression(expr: str) -> tuple[list[int], list[int], str | None]:
        """Parse a mixed string like '1-10, 13, 15, 30-40' into (unique_serials, duplicates, error)."""
        tokens = [t.strip() for t in str(expr or "").split(",") if t.strip()]
        if not tokens:
            return [], [], "Enter at least one serial number or range."
        seen: set[int] = set()
        ordered: list[int] = []
        dups: list[int] = []
        for tok in tokens:
            if "-" in tok:
                parts = [p.strip() for p in tok.split("-")]
                if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                    return [], [], f"Invalid range token '{tok}'. Use format like 1-10."
                s_num, e_num = int(parts[0]), int(parts[1])
                if s_num < 1 or e_num < s_num:
                    return [], [], f"Invalid range '{tok}'. Start must be >= 1 and <= End."
                if (e_num - s_num) > 5000:
                    return [], [], f"Range '{tok}' is too large."
                for n in range(s_num, e_num + 1):
                    if n in seen:
                        dups.append(n)
                    else:
                        seen.add(n)
                        ordered.append(n)
            else:
                if not tok.isdigit():
                    return [], [], f"Invalid serial number '{tok}'. Serial numbers must be positive integers."
                n = int(tok)
                if n < 1:
                    return [], [], f"Invalid serial number '{tok}'. Must be >= 1."
                if n in seen:
                    dups.append(n)
                else:
                    seen.add(n)
                    ordered.append(n)
        return ordered, sorted(set(dups)), None

    def _parse_and_validate_ranges(raw_ranges) -> tuple[list[dict], list[str], list[int], str | None]:
        """Validate range, individual, or mixed serial rules and detect overlaps & duplicates."""
        if not isinstance(raw_ranges, list) or len(raw_ranges) == 0:
            return [], [], [], "Please provide at least one serial number range or selection."

        parsed: list[dict] = []
        all_dups: set[int] = set()
        for idx, item in enumerate(raw_ranges, start=1):
            cert_type = str(item.get("certificate_type") or "").strip()
            if not cert_type:
                return [], [], [], f"Rule #{idx}: Certificate type is required."

            serials_list: list[int] = []
            explicit_serials = item.get("serial_numbers")
            serial_expr = item.get("serial_expression")

            if serial_expr is not None and str(serial_expr).strip():
                serials_list, dups, err = _expand_serial_expression(str(serial_expr))
                if err:
                    return [], [], [], f"Rule #{idx}: {err}"
                all_dups.update(dups)
                label = str(serial_expr).strip()
                parsed.append(
                    {
                        "mode": "mixed",
                        "label": label,
                        "serial_numbers": serials_list,
                        "certificate_type": cert_type,
                    }
                )
            elif isinstance(explicit_serials, list) and len(explicit_serials) > 0:
                seen_local: set[int] = set()
                for val in explicit_serials:
                    try:
                        n = int(val)
                    except (TypeError, ValueError):
                        return [], [], [], f"Rule #{idx}: Invalid serial number '{val}'."
                    if n < 1:
                        return [], [], [], f"Rule #{idx}: Serial numbers must be >= 1."
                    if n in seen_local:
                        all_dups.add(n)
                    else:
                        seen_local.add(n)
                        serials_list.append(n)
                parsed.append(
                    {
                        "mode": "individual",
                        "label": ", ".join(str(s) for s in serials_list[:8]) + ("..." if len(serials_list) > 8 else ""),
                        "serial_numbers": serials_list,
                        "certificate_type": cert_type,
                    }
                )
            else:
                try:
                    start_sn = int(item.get("start_serial"))
                    end_sn = int(item.get("end_serial"))
                except (TypeError, ValueError):
                    return [], [], [], f"Rule #{idx}: Starting and ending serial numbers must be integers."
                if start_sn < 1 or end_sn < start_sn:
                    return [], [], [], f"Rule #{idx}: Invalid range ({start_sn}–{end_sn}). Start must be >= 1 and <= End."
                serials_list = list(range(start_sn, end_sn + 1))
                parsed.append(
                    {
                        "mode": "range",
                        "label": f"{start_sn}–{end_sn}",
                        "start_serial": start_sn,
                        "end_serial": end_sn,
                        "serial_numbers": serials_list,
                        "certificate_type": cert_type,
                    }
                )

        overlaps: list[str] = []
        for i in range(len(parsed)):
            set_a = set(parsed[i]["serial_numbers"])
            for j in range(i + 1, len(parsed)):
                set_b = set(parsed[j]["serial_numbers"])
                shared = set_a & set_b
                if shared:
                    overlaps.append(
                        f"Selection {parsed[i]['label']} ({parsed[i]['certificate_type']}) overlaps with {parsed[j]['label']} ({parsed[j]['certificate_type']}) on {len(shared)} serial(s)"
                    )
        return parsed, overlaps, sorted(all_dups), None

    @app.route("/admin/api/participants/range-preview", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_range_assignment_preview():
        """Preview range, individual, or mixed serial certificate type assignments."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        rules, overlaps, dup_serials, err = _parse_and_validate_ranges(payload.get("ranges"))
        if err:
            return jsonify({"error": err}), 400

        db = get_db()
        matched_map: dict[int, dict] = {}
        range_summaries: list[dict] = []
        missing_serials: list[int] = []

        for r in rules:
            sns = r["serial_numbers"]
            placeholders = ",".join("?" for _ in sns)
            rows = db.execute(
                f"""
                SELECT serial_number, certificate_id, participant_name, participant_email, category
                FROM certificates
                WHERE serial_number IN ({placeholders})
                ORDER BY serial_number ASC
                """,
                tuple(sns),
            ).fetchall()
            found_sns = {int(row["serial_number"]) for row in rows}
            if r["mode"] != "range":
                for sn in sns:
                    if sn not in found_sns and sn not in missing_serials:
                        missing_serials.append(sn)
            elif len(rows) == 0:
                missing_serials.extend(sns[:5])

            range_summaries.append(
                {
                    "label": r["label"],
                    "start_serial": r.get("start_serial"),
                    "end_serial": r.get("end_serial"),
                    "certificate_type": r["certificate_type"],
                    "matched_count": len(rows),
                }
            )
            for row in rows:
                sn = int(row["serial_number"])
                matched_map[sn] = {
                    "serial_number": sn,
                    "certificate_id": row["certificate_id"],
                    "participant_name": row["participant_name"],
                    "participant_email": row["participant_email"],
                    "current_type": row["category"],
                    "new_type": r["certificate_type"],
                }

        participants = [matched_map[sn] for sn in sorted(matched_map.keys())]
        return jsonify(
            {
                "ranges_summary": range_summaries,
                "overlaps": overlaps,
                "has_overlaps": len(overlaps) > 0,
                "duplicate_serials": dup_serials,
                "missing_serials": sorted(missing_serials),
                "total_matched": len(participants),
                "participants": participants,
            }
        ), 200

    @app.route("/admin/api/participants/range-apply", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_range_assignment_apply():
        """Apply range, individual, or mixed serial certificate type assignments in a transaction."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        rules, overlaps, _, err = _parse_and_validate_ranges(payload.get("ranges"))
        if err:
            return jsonify({"error": err}), 400
        if overlaps and not payload.get("allow_overlaps", False):
            return jsonify({"error": overlaps[0], "overlaps": overlaps}), 400

        regenerate_pdfs = bool(payload.get("regenerate_pdfs", True))
        reissue_cert = bool(payload.get("reissue_certificate", True))
        db = get_db()
        active_key = _get_active_signing_key(app, db)
        priv_key = load_private_key(active_key["private_key_path"])
        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if ((regenerate_pdfs or reissue_cert) and active_template) else None

        target_updates: dict[int, tuple[object, str]] = {}
        for r in rules:
            sns = r["serial_numbers"]
            placeholders = ",".join("?" for _ in sns)
            rows = db.execute(
                f"""
                SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                       COALESCE(e.event_date, c.issue_date) AS event_date
                FROM certificates c
                LEFT JOIN events e ON c.event_id = e.id
                WHERE c.serial_number IN ({placeholders})
                ORDER BY c.serial_number ASC
                """,
                tuple(sns),
            ).fetchall()
            for row in rows:
                target_updates[int(row["serial_number"])] = (row, r["certificate_type"])

        if not target_updates:
            return jsonify({"error": "No participants found for the specified serial numbers."}), 404

        updated_count = 0
        reissued_count = 0
        try:
            db.execute("BEGIN")
            for sn in sorted(target_updates.keys()):
                row, new_type = target_updates[sn]
                if reissue_cert:
                    _reissue_certificate_record(
                        db,
                        row,
                        g.admin["id"],
                        request.remote_addr,
                        overrides={"category": new_type},
                        prepared_tpl=prepared_tpl,
                        active_key=active_key,
                        active_template=active_template,
                    )
                    reissued_count += 1
                else:
                    new_hash = compute_payload_hash(
                        certificate_id=row["certificate_id"],
                        participant_name=row["participant_name"],
                        participant_email=row["participant_email"],
                        category=new_type,
                        issue_date=row["issue_date"],
                        event_id=row["event_id"],
                    )
                    new_sig = sign_payload_hash_with_key(new_hash, priv_key)
                    db.execute(
                        """
                        UPDATE certificates
                        SET category = ?,
                            payload_hash = ?,
                            digital_signature = ?,
                            key_id = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        """,
                        (new_type, new_hash, new_sig, active_key["key_id"], row["id"]),
                    )
                    if regenerate_pdfs:
                        pdf_file = Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
                        verify_url = _build_verification_url(app, row["certificate_id"])
                        cert_dict = dict(row)
                        cert_dict.update({"category": new_type, "payload_hash": new_hash})
                        generate_certificate_pdf(
                            cert_data=cert_dict,
                            event_name=row["event_name"],
                            verification_url=verify_url,
                            output_path=str(pdf_file),
                            template_config=active_template,
                            prepared_template=prepared_tpl,
                        )
                updated_count += 1

            summary = ", ".join(f"{r['label']}:{r['certificate_type']}" for r in rules)
            _record_audit_log(
                db,
                g.admin["id"],
                "BULK_RANGE_ASSIGNED",
                "certificate",
                f"{updated_count}_records",
                f"Applied serial assignment ({summary}) to {updated_count} participant(s) (reissued={reissued_count})",
                request.remote_addr,
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            return jsonify({"error": f"Range assignment failed: {exc}"}), 500

        return jsonify({"updated_count": updated_count, "reissued_count": reissued_count, "ranges": rules}), 200

    @app.route("/admin/api/generate/by-serial", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_generate_by_serial():
        """Generate or refresh PDFs for selected serial numbers or a serial range without creating duplicates."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        serial_numbers = payload.get("serial_numbers")
        start_serial = payload.get("start_serial")
        end_serial = payload.get("end_serial")

        db = get_db()
        if isinstance(serial_numbers, list) and len(serial_numbers) > 0:
            try:
                sns = sorted({int(s) for s in serial_numbers})
            except (TypeError, ValueError):
                return jsonify({"error": "Serial numbers must be valid integers."}), 400
            placeholders = ",".join("?" for _ in sns)
            rows = db.execute(
                f"""
                SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                       COALESCE(e.event_date, c.issue_date) AS event_date
                FROM certificates c
                LEFT JOIN events e ON c.event_id = e.id
                WHERE c.serial_number IN ({placeholders})
                ORDER BY c.serial_number ASC
                """,
                tuple(sns),
            ).fetchall()
        elif start_serial is not None and end_serial is not None:
            try:
                s_num = int(start_serial)
                e_num = int(end_serial)
            except (TypeError, ValueError):
                return jsonify({"error": "Start and end serial numbers must be integers."}), 400
            if s_num < 1 or e_num < s_num:
                return jsonify({"error": "Invalid serial number range."}), 400
            rows = db.execute(
                """
                SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                       COALESCE(e.event_date, c.issue_date) AS event_date
                FROM certificates c
                LEFT JOIN events e ON c.event_id = e.id
                WHERE c.serial_number BETWEEN ? AND ?
                ORDER BY c.serial_number ASC
                """,
                (s_num, e_num),
            ).fetchall()
        else:
            return jsonify({"error": "Provide serial_numbers or start_serial/end_serial."}), 400

        if not rows:
            return jsonify({"error": "No matching participants found for the selected serial numbers."}), 404

        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if active_template else None
        generated_list = []

        for row in rows:
            pdf_file = Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
            verify_url = _build_verification_url(app, row["certificate_id"])
            generate_certificate_pdf(
                cert_data=dict(row),
                event_name=row["event_name"],
                verification_url=verify_url,
                output_path=str(pdf_file),
                template_config=active_template,
                prepared_template=prepared_tpl,
            )
            db.execute(
                "UPDATE certificates SET pdf_path = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (str(pdf_file), row["id"]),
            )
            generated_list.append(
                {
                    "serial_number": row["serial_number"],
                    "certificate_id": row["certificate_id"],
                    "participant_name": row["participant_name"],
                    "category": row["category"],
                    "download_url": url_for("admin_download_certificate", certificate_id=row["certificate_id"]),
                }
            )

        _record_audit_log(
            db,
            g.admin["id"],
            "SERIAL_CERTIFICATES_GENERATED",
            "certificate",
            f"{len(generated_list)}_records",
            f"Generated PDFs for {len(generated_list)} selected serial number(s)",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"generated_count": len(generated_list), "certificates": generated_list}), 200

    @app.route("/admin/api/stats", methods=["GET"])
    @admin_required
    def admin_stats_api():
        """Return live SQLite dashboard statistics and recently generated certificates."""
        db = get_db()
        return jsonify(
            {
                "stats": _get_dashboard_stats(db),
                "recent_certificates": _get_recent_certificates(db),
                "downloaded_certificates": _get_downloaded_certificates(db),
            }
        ), 200

    @app.route("/admin/api/certificates", methods=["GET"])
    @admin_required
    def admin_list_certificates():
        """Search and filter certificate records by participant name, Certificate ID, email, or team."""
        query = (request.args.get("q") or "").strip()
        status = (request.args.get("status") or "all").strip().lower()
        category = (request.args.get("category") or "all").strip()

        sql = """
            SELECT serial_number, certificate_id, participant_name, participant_email, team_name, project_title,
                   category, issue_date, status, reissued_from, revocation_reason,
                   COALESCE(download_count, 0) AS download_count, last_downloaded_at
            FROM certificates
            WHERE 1=1
        """
        params: list = []

        if query:
            like_q = f"%{query}%"
            cleaned_sn = query.lstrip("#").strip()
            if cleaned_sn.isdigit():
                sql += """
                    AND (
                        serial_number = ?
                        OR UPPER(certificate_id) LIKE UPPER(?)
                        OR LOWER(participant_name) LIKE LOWER(?)
                        OR LOWER(participant_email) LIKE LOWER(?)
                        OR LOWER(COALESCE(team_name, '')) LIKE LOWER(?)
                    )
                """
                params.extend([int(cleaned_sn), like_q, like_q, like_q, like_q])
            else:
                sql += """
                    AND (
                        UPPER(certificate_id) LIKE UPPER(?)
                        OR LOWER(participant_name) LIKE LOWER(?)
                        OR LOWER(participant_email) LIKE LOWER(?)
                        OR LOWER(COALESCE(team_name, '')) LIKE LOWER(?)
                    )
                """
                params.extend([like_q, like_q, like_q, like_q])

        if status in ("valid", "revoked"):
            sql += " AND status = ?"
            params.append(status)

        if category and category.lower() != "all":
            sql += " AND LOWER(category) = LOWER(?)"
            params.append(category)

        sql += " ORDER BY COALESCE(serial_number, id) ASC, id ASC LIMIT 500"

        db = get_db()
        rows = db.execute(sql, tuple(params)).fetchall()
        certs = []
        for r in rows:
            item = dict(r)
            item["last_downloaded_at"] = str(item.get("last_downloaded_at") or "")
            certs.append(item)
        return jsonify({"certificates": certs}), 200

    @app.route("/admin/api/certificates/<certificate_id>", methods=["GET"])
    @admin_required
    def admin_get_certificate_detail(certificate_id: str):
        """Return safe, non-secret certificate details for the admin details modal."""
        db = get_db()
        row = db.execute(
            """
            SELECT c.serial_number, c.certificate_id, c.participant_name, c.participant_email, c.team_name,
                   c.project_title, c.category, c.issue_date, c.status, c.revocation_reason,
                   c.revoked_at, c.reissued_from, COALESCE(c.download_count, 0) AS download_count,
                   c.last_downloaded_at, c.created_at, c.updated_at,
                   COALESCE(e.event_name, 'JANUS 2027') AS event_name
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,),
        ).fetchone()
        if not row:
            return jsonify({"error": "Certificate not found."}), 404

        detail = dict(row)
        for ts_col in ("revoked_at", "last_downloaded_at", "created_at", "updated_at"):
            detail[ts_col] = str(detail.get(ts_col) or "")
        detail["verification_url"] = _build_verification_url(app, row["certificate_id"])
        return jsonify({"certificate": detail}), 200

    @app.route("/admin/api/certificates/<certificate_id>", methods=["DELETE"])
    @app.route("/admin/api/certificates/<certificate_id>/delete", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_delete_certificate(certificate_id: str):
        """Delete an individual certificate, remove its PDF file, and retain an audit record."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        reason = (data.get("reason") or "Deleted by administrator").strip()

        db = get_db()
        cert = db.execute(
            "SELECT id, certificate_id, participant_name, participant_email, pdf_path FROM certificates WHERE certificate_id = ?",
            (certificate_id,),
        ).fetchone()
        if not cert:
            return jsonify({"error": "Certificate not found."}), 404

        _remove_certificate_pdf(cert)
        db.execute("DELETE FROM certificates WHERE id = ?", (cert["id"],))
        _record_audit_log(
            db,
            g.admin["id"],
            "CERTIFICATE_DELETED",
            "certificate",
            cert["certificate_id"],
            f"Deleted certificate for {cert['participant_name']} ({cert['participant_email']}): {reason}",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"deleted": True, "certificate_id": cert["certificate_id"]}), 200

    @app.route("/admin/api/certificates/bulk-delete", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_bulk_delete_certificates():
        """Delete multiple certificates in a single transaction, remove PDFs, and retain audit records."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        cert_ids = data.get("certificate_ids")
        reason = (data.get("reason") or "Bulk deleted by administrator").strip()

        if not isinstance(cert_ids, list) or len(cert_ids) == 0:
            return jsonify({"error": "No certificates selected for deletion."}), 400

        cleaned_ids = [str(cid).strip() for cid in cert_ids if str(cid).strip()]
        if not cleaned_ids:
            return jsonify({"error": "No valid certificate IDs provided."}), 400

        db = get_db()
        placeholders = ",".join("?" for _ in cleaned_ids)
        rows = db.execute(
            f"SELECT id, certificate_id, participant_name, participant_email, pdf_path FROM certificates WHERE certificate_id IN ({placeholders})",
            tuple(cleaned_ids),
        ).fetchall()
        if not rows:
            return jsonify({"error": "No matching certificates found."}), 404

        deleted_ids: list[str] = []
        try:
            db.execute("BEGIN")
            for row in rows:
                _remove_certificate_pdf(row)
                db.execute("DELETE FROM certificates WHERE id = ?", (row["id"],))
                _record_audit_log(
                    db,
                    g.admin["id"],
                    "CERTIFICATE_DELETED",
                    "certificate",
                    row["certificate_id"],
                    f"Bulk deleted certificate for {row['participant_name']} ({row['participant_email']}): {reason}",
                    request.remote_addr,
                )
                deleted_ids.append(row["certificate_id"])
            db.commit()
        except Exception as exc:
            db.rollback()
            return jsonify({"error": f"Bulk delete failed: {exc}"}), 500

        return jsonify({"deleted_count": len(deleted_ids), "deleted_ids": deleted_ids}), 200

    @app.route("/admin/api/certificates/delete-by-serial", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_delete_by_serial():
        """Delete certificates by serial range, individual serial numbers, or mixed expression."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        reason = (data.get("reason") or "Deleted by serial selection").strip()
        serial_numbers = data.get("serial_numbers")
        raw_ranges = data.get("ranges")

        target_sns: list[int] = []
        if isinstance(serial_numbers, list) and len(serial_numbers) > 0:
            try:
                target_sns = sorted({int(s) for s in serial_numbers if int(s) >= 1})
            except (TypeError, ValueError):
                return jsonify({"error": "Serial numbers must be positive integers."}), 400
        elif isinstance(raw_ranges, list) and len(raw_ranges) > 0:
            # Allow any certificate_type placeholder since we are deleting
            normalized = [
                {**r, "certificate_type": r.get("certificate_type") or "Delete"}
                for r in raw_ranges
            ]
            rules, _, _, err = _parse_and_validate_ranges(normalized)
            if err:
                return jsonify({"error": err}), 400
            sn_set: set[int] = set()
            for rule in rules:
                sn_set.update(rule["serial_numbers"])
            target_sns = sorted(sn_set)
        else:
            return jsonify({"error": "Provide serial_numbers or ranges to delete."}), 400

        if not target_sns:
            return jsonify({"error": "No valid serial numbers provided."}), 400

        db = get_db()
        placeholders = ",".join("?" for _ in target_sns)
        rows = db.execute(
            f"""
            SELECT id, serial_number, certificate_id, participant_name, participant_email, pdf_path
            FROM certificates
            WHERE serial_number IN ({placeholders})
            ORDER BY serial_number ASC
            """,
            tuple(target_sns),
        ).fetchall()
        if not rows:
            return jsonify({"error": "No matching participants found for the selected serial numbers."}), 404

        deleted_ids: list[str] = []
        deleted_serials: list[int] = []
        try:
            db.execute("BEGIN")
            for row in rows:
                _remove_certificate_pdf(row)
                db.execute("DELETE FROM certificates WHERE id = ?", (row["id"],))
                _record_audit_log(
                    db,
                    g.admin["id"],
                    "CERTIFICATE_DELETED",
                    "certificate",
                    row["certificate_id"],
                    f"Deleted S.No. #{row['serial_number']} {row['participant_name']} ({row['participant_email']}): {reason}",
                    request.remote_addr,
                )
                deleted_ids.append(row["certificate_id"])
                deleted_serials.append(int(row["serial_number"]))
            db.commit()
        except Exception as exc:
            db.rollback()
            return jsonify({"error": f"Serial delete failed: {exc}"}), 500

        return jsonify(
            {
                "deleted_count": len(deleted_ids),
                "deleted_ids": deleted_ids,
                "deleted_serials": deleted_serials,
            }
        ), 200

    @app.route("/admin/api/certificates/refresh-urls", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_refresh_verification_urls():
        """Update outdated/localhost QR verification URLs and regenerate PDFs without altering signatures."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        base_url = _get_public_base_url(app)
        db = get_db()
        rows = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                   COALESCE(e.event_date, c.issue_date) AS event_date
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            ORDER BY c.id ASC
            """
        ).fetchall()

        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if active_template else None

        updated_count = 0
        for row in rows:
            expected_url = f"{base_url}/verify/{row['certificate_id']}"
            current_qr = (row["qr_data"] or "").strip()
            needs_update = (
                not current_qr
                or _is_localhost_url(current_qr)
                or current_qr != expected_url
            )
            if not needs_update:
                continue

            pdf_file = Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
            generate_certificate_pdf(
                cert_data=dict(row),
                event_name=row["event_name"],
                verification_url=expected_url,
                output_path=str(pdf_file),
                template_config=active_template,
                prepared_template=prepared_tpl,
            )
            db.execute(
                """
                UPDATE certificates
                SET qr_data = ?, pdf_path = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (expected_url, str(pdf_file), row["id"]),
            )
            updated_count += 1

        if updated_count > 0:
            _record_audit_log(
                db,
                g.admin["id"],
                "VERIFICATION_URLS_REFRESHED",
                "certificate",
                f"{updated_count}_records",
                f"Refreshed QR verification URLs to {base_url} for {updated_count} certificate(s)",
                request.remote_addr,
            )
        db.commit()
        return jsonify({"updated_count": updated_count, "base_url": base_url}), 200

    @app.route("/admin/api/certificates/<certificate_id>/status", methods=["POST"])
    @admin_required
    def admin_update_certificate_status(certificate_id: str):
        """Revoke or restore a certificate and record an audit log entry."""
        data = request.get_json(silent=True) or {}
        new_status = (data.get("status") or "").strip().lower()
        reason = (data.get("reason") or "").strip()

        if new_status not in ("valid", "revoked"):
            return jsonify({"error": "Invalid status. Expected 'valid' or 'revoked'."}), 400

        db = get_db()
        cert = db.execute(
            "SELECT id, certificate_id FROM certificates WHERE certificate_id = ?",
            (certificate_id,),
        ).fetchone()
        if not cert:
            return jsonify({"error": "Certificate not found."}), 404

        if new_status == "revoked":
            db.execute(
                """
                UPDATE certificates
                SET status = 'revoked',
                    revocation_reason = ?,
                    revoked_at = CURRENT_TIMESTAMP,
                    revoked_by = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (reason or "Revoked by administrator", g.admin["id"], cert["id"]),
            )
        else:
            db.execute(
                """
                UPDATE certificates
                SET status = 'valid',
                    revocation_reason = NULL,
                    revoked_at = NULL,
                    revoked_by = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (cert["id"],),
            )

        _record_audit_log(
            db,
            g.admin["id"],
            f"CERTIFICATE_{new_status.upper()}",
            "certificate",
            cert["certificate_id"],
            reason or f"Status changed to {new_status}",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"certificate_id": cert["certificate_id"], "status": new_status}), 200

    @app.route("/admin/api/certificates/<certificate_id>/reissue", methods=["POST"])
    @admin_required
    def admin_reissue_certificate(certificate_id: str):
        """Revoke an existing certificate and reissue a new one with an unpredictable ID and active signing key."""
        db = get_db()
        old = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                   COALESCE(e.event_date, c.issue_date) AS event_date
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,),
        ).fetchone()
        if not old:
            return jsonify({"error": "Certificate not found."}), 404

        new_cert_id = _reissue_certificate_record(db, old, g.admin["id"], request.remote_addr)
        db.commit()
        return jsonify(
            {
                "old_certificate_id": old["certificate_id"],
                "new_certificate_id": new_cert_id,
                "status": "valid",
            }
        ), 201

    @app.route("/admin/logout", methods=["POST", "GET"])
    def admin_logout():
        """Clear admin session and redirect to Admin Login."""
        session.clear()
        return redirect(url_for("admin_login"))

    # ==========================================================
    # PAGE 4: CERTIFICATE GENERATION
    # ==========================================================
    MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

    def _generate_unpredictable_cert_id(db) -> str:
        """Generate a unique, unpredictable Certificate ID using a CSPRNG."""
        for _ in range(20):
            candidate = f"CTH2027-{secrets.token_hex(4).upper()}"
            exists = db.execute(
                "SELECT 1 FROM certificates WHERE certificate_id = ?",
                (candidate,),
            ).fetchone()
            if not exists:
                return candidate
        raise RuntimeError("Unable to allocate unique certificate ID.")

    def _default_layout_elements(page_w: float, page_h: float, tpl: dict | None = None) -> list[dict]:
        """Return default normalised layout elements for a template."""
        if tpl:
            nx = round(float(tpl.get("name_x", page_w * 0.18)) / page_w, 5)
            ny = round(float(tpl.get("name_y", page_h * 0.42)) / page_h, 5)
            nw = round(float(tpl.get("name_width", page_w * 0.64)) / page_w, 5)
            nh = round(float(tpl.get("name_height", 56.0)) / page_h, 5)
            font_family = tpl.get("font_family", "Helvetica")
            font_size = float(tpl.get("font_size", 28.0))
            font_color = tpl.get("font_color", "#0F2942")
            text_align = tpl.get("text_align", "center")
            auto_shrink = bool(tpl.get("auto_shrink", True))
        else:
            nx, ny, nw, nh = 0.18, 0.42, 0.64, 0.10
            font_family, font_size, font_color, text_align, auto_shrink = (
                "Helvetica",
                28.0,
                "#0F2942",
                "center",
                True,
            )

        qr_size_norm_w = round(min(72.0, page_h * 0.13) / page_w, 5)
        qr_size_norm_h = round(min(72.0, page_h * 0.13) / page_h, 5)

        return [
            {
                "id": "el_participant_name",
                "type": "participant_name",
                "label": "Participant Name",
                "nx": nx,
                "ny": ny,
                "nw": nw,
                "nh": nh,
                "font_family": font_family,
                "font_weight": "bold",
                "font_size": font_size,
                "font_color": font_color,
                "text_align": text_align,
                "auto_shrink": auto_shrink,
            },
            {
                "id": "el_certificate_id",
                "type": "certificate_id",
                "label": "Certificate ID",
                "nx": 0.06,
                "ny": 0.86,
                "nw": 0.28,
                "nh": 0.05,
                "font_family": "Courier",
                "font_weight": "bold",
                "font_size": 11.0,
                "font_color": "#0F2942",
                "text_align": "left",
                "auto_shrink": True,
            },
            {
                "id": "el_issue_date",
                "type": "issue_date",
                "label": "Issue Date",
                "nx": 0.06,
                "ny": 0.91,
                "nw": 0.22,
                "nh": 0.045,
                "font_family": "Helvetica",
                "font_weight": "normal",
                "font_size": 10.0,
                "font_color": "#475569",
                "text_align": "left",
                "auto_shrink": True,
            },
            {
                "id": "el_qr_code",
                "type": "qr_code",
                "label": "QR Code",
                "nx": round(1.0 - 0.04 - qr_size_norm_w, 5),
                "ny": round(1.0 - 0.05 - qr_size_norm_h, 5),
                "nw": qr_size_norm_w,
                "nh": qr_size_norm_h,
            },
        ]

    def _serialize_template_public(tpl: dict | None) -> dict | None:
        if not tpl:
            return None
        page_w = float(tpl["page_width_pt"])
        page_h = float(tpl["page_height_pt"])
        elements = None
        if tpl.get("layout_json"):
            try:
                parsed = json.loads(tpl["layout_json"])
                if isinstance(parsed, list):
                    elements = parsed
            except (ValueError, TypeError):
                elements = None
        if elements is None:
            elements = _default_layout_elements(page_w, page_h, tpl)
        return {
            "name": tpl["name"],
            "file_type": tpl["file_type"],
            "page_width_pt": page_w,
            "page_height_pt": page_h,
            "name_x": tpl["name_x"],
            "name_y": tpl["name_y"],
            "name_width": tpl["name_width"],
            "name_height": tpl["name_height"],
            "font_family": tpl["font_family"],
            "font_size": tpl["font_size"],
            "font_color": tpl["font_color"],
            "text_align": tpl["text_align"],
            "auto_shrink": bool(tpl["auto_shrink"]),
            "is_cleaned": bool(tpl.get("is_cleaned", 0)),
            "elements": elements,
        }

    @app.route("/admin/generate", methods=["GET"])
    @admin_required
    def admin_generate():
        """Render Page 4: Certificate Generation with interactive drag-and-drop layout editor."""
        db = get_db()
        event = _get_active_event(db)
        tpl = _get_active_template(db)
        return render_template(
            "admin_generate.html",
            admin=g.admin,
            event_name=event["event_name"],
            csrf_token=_get_csrf_token(),
            active_page="generate",
            active_template=_serialize_template_public(tpl),
        )

    @app.route("/admin/api/templates/upload", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_upload_template():
        """Upload a PDF, PNG, or JPG certificate template preserving original artwork."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        file = request.files.get("template_file")
        if not file or not file.filename:
            return jsonify({"error": "No template file selected."}), 400

        filename = secure_filename(file.filename)
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if ext not in ("pdf", "png", "jpg", "jpeg"):
            return jsonify({"error": "Only PDF, PNG, and JPG templates are supported."}), 400

        file_type = "jpg" if ext == "jpeg" else ext
        max_tpl_bytes = 10 * 1024 * 1024
        content = file.read(max_tpl_bytes + 1)
        if len(content) > max_tpl_bytes:
            return jsonify({"error": "Template file exceeds 10 MB limit."}), 400

        stored_name = f"tpl_{secrets.token_hex(8)}.{file_type}"
        os.makedirs(app.config["TEMPLATES_UPLOAD_DIR"], exist_ok=True)
        dest_path = Path(app.config["TEMPLATES_UPLOAD_DIR"]) / stored_name
        with open(dest_path, "wb") as f:
            f.write(content)

        try:
            if file_type == "pdf":
                reader = PdfReader(str(dest_path))
                if len(reader.pages) == 0:
                    raise ValueError("Uploaded PDF has no pages.")
                page = reader.pages[0]
                page_w = float(page.mediabox.width)
                page_h = float(page.mediabox.height)
            else:
                with Image.open(dest_path) as img:
                    w_px, h_px = img.size
                if w_px <= 0 or h_px <= 0:
                    raise ValueError("Invalid image dimensions.")
                # Normalize width to 842pt (A4 landscape width) while keeping exact aspect ratio
                page_w = 842.0
                page_h = round(842.0 * (h_px / w_px), 2)
        except Exception as exc:
            if dest_path.exists():
                dest_path.unlink()
            return jsonify({"error": f"Invalid template file: {exc}"}), 400

        default_x = round(page_w * 0.18, 1)
        default_y = round(page_h * 0.42, 1)
        default_w = round(page_w * 0.64, 1)
        default_h = round(min(64.0, page_h * 0.12), 1)
        default_elements = _default_layout_elements(page_w, page_h)

        db = get_db()
        db.execute("UPDATE certificate_templates SET is_active = 0 WHERE is_active = 1")
        db.execute(
            """
            INSERT INTO certificate_templates (
                name, file_path, original_file_path, is_cleaned, file_type, page_width_pt, page_height_pt,
                name_x, name_y, name_width, name_height,
                font_family, font_size, font_color, text_align, auto_shrink,
                layout_json, is_active, updated_by
            )
            VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 'Helvetica', 28.0, '#0F2942', 'center', 1, ?, 1, ?)
            """,
            (
                filename,
                str(dest_path),
                str(dest_path),
                file_type,
                page_w,
                page_h,
                default_x,
                default_y,
                default_w,
                default_h,
                json.dumps(default_elements),
                g.admin["id"],
            ),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "TEMPLATE_UPLOADED",
            "certificate_template",
            filename,
            f"Uploaded {file_type.upper()} template ({page_w}x{page_h} pt)",
            request.remote_addr,
        )
        db.commit()

        return jsonify(
            {
                "template": {
                    "name": filename,
                    "file_type": file_type,
                    "page_width_pt": page_w,
                    "page_height_pt": page_h,
                    "name_x": default_x,
                    "name_y": default_y,
                    "name_width": default_w,
                    "name_height": default_h,
                    "font_family": "Helvetica",
                    "font_size": 28.0,
                    "font_color": "#0F2942",
                    "text_align": "center",
                    "auto_shrink": True,
                    "is_cleaned": False,
                    "elements": default_elements,
                }
            }
        ), 201

    @app.route("/admin/api/templates/file", methods=["GET"])
    @admin_required
    def admin_get_template_file():
        """Serve the active template file (cleaned or original when ?version=original)."""
        db = get_db()
        tpl = _get_active_template(db)
        if not tpl:
            abort(404, description="No active certificate template uploaded.")
        version = (request.args.get("version") or "current").lower()
        target_path = (
            tpl["original_file_path"]
            if version == "original" and tpl.get("original_file_path")
            else tpl["file_path"]
        )
        if not target_path or not os.path.exists(target_path):
            abort(404, description="Certificate template file not found.")
        mime_map = {
            "pdf": "application/pdf",
            "png": "image/png",
            "jpg": "image/jpeg",
        }
        return send_file(target_path, mimetype=mime_map.get(tpl["file_type"], "application/octet-stream"))

    @app.route("/admin/api/templates/eraser/apply", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_apply_magic_eraser():
        """Erase only pixels inside the manually painted mask and save a separate cleaned template."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        db = get_db()
        tpl = _get_active_template(db)
        if not tpl:
            return jsonify({"error": "Please upload a certificate template first."}), 400

        if tpl["file_type"].lower() not in ("png", "jpg"):
            return jsonify({"error": "Magic Eraser supports PNG and JPG certificate templates."}), 400

        data = request.get_json(silent=True) or {}
        mask_data_url = data.get("mask_data_url") or ""

        try:
            mask_bytes = decode_mask_data_url(mask_data_url)
            original_path = tpl.get("original_file_path") or tpl["file_path"]
            cleaned_name = f"tpl_cleaned_{secrets.token_hex(8)}.{tpl['file_type']}"
            cleaned_path = str(Path(app.config["TEMPLATES_UPLOAD_DIR"]) / cleaned_name)

            apply_magic_eraser(
                source_image_path=tpl["file_path"],
                mask_png_bytes=mask_bytes,
                output_path=cleaned_path,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Magic Eraser failed: {exc}"}), 500

        db.execute(
            """
            UPDATE certificate_templates
            SET file_path = ?,
                original_file_path = ?,
                is_cleaned = 1,
                updated_by = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (cleaned_path, original_path, g.admin["id"], tpl["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "TEMPLATE_MAGIC_ERASER_APPLIED",
            "certificate_template",
            tpl["name"],
            "Applied manual Magic Eraser reconstruction to separate cleaned template",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"cleaned": True, "is_cleaned": True}), 200

    @app.route("/admin/api/templates/eraser/restore", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_restore_original_template():
        """Restore the untouched original uploaded certificate template."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        db = get_db()
        tpl = _get_active_template(db)
        if not tpl or not tpl.get("original_file_path"):
            return jsonify({"error": "Original template file is unavailable."}), 404

        if not os.path.exists(tpl["original_file_path"]):
            return jsonify({"error": "Original template file missing on disk."}), 404

        db.execute(
            """
            UPDATE certificate_templates
            SET file_path = original_file_path,
                is_cleaned = 0,
                updated_by = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (g.admin["id"], tpl["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "TEMPLATE_ORIGINAL_RESTORED",
            "certificate_template",
            tpl["name"],
            "Restored original uploaded certificate template",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"restored": True, "is_cleaned": False}), 200

    @app.route("/admin/api/templates/layout", methods=["GET"])
    @admin_required
    def admin_get_template_layout():
        """Return the saved normalised layout for the active template."""
        db = get_db()
        tpl = _get_active_template(db)
        if not tpl:
            return jsonify({"error": "No active certificate template uploaded."}), 404
        return jsonify({"template": _serialize_template_public(tpl)}), 200

    @app.route("/admin/api/templates/placement", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_save_template_placement():
        """Save interactive drag-and-drop layout (or legacy single-name placement)."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        db = get_db()
        tpl = _get_active_template(db)
        if not tpl:
            return jsonify({"error": "Please upload a certificate template first."}), 400

        data = request.get_json(silent=True) or {}
        page_w = float(tpl["page_width_pt"])
        page_h = float(tpl["page_height_pt"])

        raw_elements = data.get("elements")
        if isinstance(raw_elements, list):
            allowed_types = {
                "participant_name",
                "certificate_id",
                "certificate_type",
                "qr_code",
                "issue_date",
                "custom_text",
            }
            cleaned_elements = []
            for idx, el in enumerate(raw_elements):
                el_type = el.get("type")
                if el_type not in allowed_types:
                    continue
                try:
                    nx = min(0.98, max(0.0, float(el.get("nx", 0.1))))
                    ny = min(0.98, max(0.0, float(el.get("ny", 0.1))))
                    nw = min(1.0, max(0.02, float(el.get("nw", 0.2))))
                    nh = min(1.0, max(0.02, float(el.get("nh", 0.08))))
                except (TypeError, ValueError):
                    return jsonify({"error": "Invalid normalised element coordinates."}), 400

                bg_mode = str(el.get("bg_mode") or "default").lower()
                if bg_mode not in ("default", "transparent", "custom"):
                    bg_mode = "default"
                bg_color = str(el.get("bg_color") or "#FFFFFF").strip()
                if not bg_color.startswith("#") or len(bg_color) != 7:
                    bg_color = "#FFFFFF"
                try:
                    bg_opacity = min(1.0, max(0.0, float(el.get("bg_opacity", 1.0))))
                except (TypeError, ValueError):
                    bg_opacity = 1.0
                try:
                    bg_radius = min(40.0, max(0.0, float(el.get("bg_radius", 0.0))))
                except (TypeError, ValueError):
                    bg_radius = 0.0
                try:
                    bg_padding = min(30.0, max(0.0, float(el.get("bg_padding", 0.0))))
                except (TypeError, ValueError):
                    bg_padding = 0.0

                bg_width = el.get("bg_width")
                try:
                    bg_width = round(min(page_w, max(0.0, float(bg_width))), 2) if bg_width not in (None, "", 0, "0") else None
                except (TypeError, ValueError):
                    bg_width = None

                bg_height = el.get("bg_height")
                try:
                    bg_height = round(min(page_h, max(0.0, float(bg_height))), 2) if bg_height not in (None, "", 0, "0") else None
                except (TypeError, ValueError):
                    bg_height = None

                bg_h_align = str(el.get("bg_h_align") or "center").lower()
                if bg_h_align not in ("left", "center", "right"):
                    bg_h_align = "center"
                bg_v_align = str(el.get("bg_v_align") or "middle").lower()
                if bg_v_align not in ("top", "middle", "bottom"):
                    bg_v_align = "middle"

                item = {
                    "id": str(el.get("id") or f"el_{idx}"),
                    "type": el_type,
                    "label": str(el.get("label") or el_type.replace("_", " ").title())[:40],
                    "nx": round(nx, 5),
                    "ny": round(ny, 5),
                    "nw": round(nw, 5),
                    "nh": round(nh, 5),
                    "bg_mode": bg_mode,
                    "bg_color": bg_color,
                    "bg_opacity": round(bg_opacity, 2),
                    "bg_radius": round(bg_radius, 1),
                    "bg_padding": round(bg_padding, 1),
                    "bg_width": bg_width,
                    "bg_height": bg_height,
                    "bg_h_align": bg_h_align,
                    "bg_v_align": bg_v_align,
                }
                if el_type != "qr_code":
                    ff = el.get("font_family") or "Helvetica"
                    if ff not in ("Helvetica", "Times-Roman", "Courier"):
                        ff = "Helvetica"
                    fw = (el.get("font_weight") or "normal").lower()
                    if fw not in ("bold", "normal"):
                        fw = "normal"
                    try:
                        fs = min(120.0, max(6.0, float(el.get("font_size", 24.0))))
                    except (TypeError, ValueError):
                        fs = 24.0
                    fc = str(el.get("font_color") or "#0F2942").strip()
                    if not fc.startswith("#") or len(fc) != 7:
                        fc = "#0F2942"
                    ta = str(el.get("text_align") or "center").lower()
                    if ta not in ("left", "center", "right"):
                        ta = "center"
                    item.update(
                        {
                            "font_family": ff,
                            "font_weight": fw,
                            "font_size": fs,
                            "font_color": fc,
                            "text_align": ta,
                            "auto_shrink": bool(el.get("auto_shrink", True)),
                        }
                    )
                    if el_type == "custom_text":
                        item["text_template"] = str(el.get("text_template") or "")[:120]
                cleaned_elements.append(item)

            name_el = next((e for e in cleaned_elements if e["type"] == "participant_name"), None)
            if name_el:
                name_x = round(name_el["nx"] * page_w, 2)
                name_y = round(name_el["ny"] * page_h, 2)
                name_width = round(name_el["nw"] * page_w, 2)
                name_height = round(name_el["nh"] * page_h, 2)
                font_family = name_el["font_family"]
                font_size = name_el["font_size"]
                font_color = name_el["font_color"]
                text_align = name_el["text_align"]
                auto_shrink = 1 if name_el["auto_shrink"] else 0
            else:
                name_x, name_y, name_width, name_height = tpl["name_x"], tpl["name_y"], tpl["name_width"], tpl["name_height"]
                font_family, font_size, font_color, text_align, auto_shrink = (
                    tpl["font_family"],
                    tpl["font_size"],
                    tpl["font_color"],
                    tpl["text_align"],
                    tpl["auto_shrink"],
                )

            db.execute(
                """
                UPDATE certificate_templates
                SET name_x = ?, name_y = ?, name_width = ?, name_height = ?,
                    font_family = ?, font_size = ?, font_color = ?, text_align = ?,
                    auto_shrink = ?, layout_json = ?, updated_by = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    name_x,
                    name_y,
                    name_width,
                    name_height,
                    font_family,
                    font_size,
                    font_color,
                    text_align,
                    auto_shrink,
                    json.dumps(cleaned_elements),
                    g.admin["id"],
                    tpl["id"],
                ),
            )
            _record_audit_log(
                db,
                g.admin["id"],
                "TEMPLATE_LAYOUT_SAVED",
                "certificate_template",
                tpl["name"],
                f"Saved interactive layout with {len(cleaned_elements)} element(s)",
                request.remote_addr,
            )
            db.commit()
            return jsonify({"saved": True, "elements": cleaned_elements}), 200

        # Legacy single-name fallback
        try:
            name_x = float(data.get("name_x"))
            name_y = float(data.get("name_y"))
            name_width = float(data.get("name_width"))
            name_height = float(data.get("name_height"))
            font_size = float(data.get("font_size"))
        except (TypeError, ValueError):
            return jsonify({"error": "Numeric values required for X, Y, Width, Height, and Font Size."}), 400

        if name_width < 40 or name_height < 16 or font_size < 8 or font_size > 120:
            return jsonify({"error": "Invalid placement box dimensions or font size."}), 400

        font_family = data.get("font_family") or "Helvetica"
        if font_family not in ("Helvetica", "Times-Roman", "Courier"):
            font_family = "Helvetica"

        font_color = (data.get("font_color") or "#0F2942").strip()
        if not font_color.startswith("#") or len(font_color) != 7:
            font_color = "#0F2942"

        text_align = (data.get("text_align") or "center").lower()
        if text_align not in ("left", "center", "right"):
            text_align = "center"

        auto_shrink = 1 if data.get("auto_shrink") else 0
        updated_elements = _default_layout_elements(
            page_w,
            page_h,
            {
                "name_x": name_x,
                "name_y": name_y,
                "name_width": name_width,
                "name_height": name_height,
                "font_family": font_family,
                "font_size": font_size,
                "font_color": font_color,
                "text_align": text_align,
                "auto_shrink": auto_shrink,
            },
        )

        db.execute(
            """
            UPDATE certificate_templates
            SET name_x = ?, name_y = ?, name_width = ?, name_height = ?,
                font_family = ?, font_size = ?, font_color = ?, text_align = ?,
                auto_shrink = ?, layout_json = ?, updated_by = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                name_x,
                name_y,
                name_width,
                name_height,
                font_family,
                font_size,
                font_color,
                text_align,
                auto_shrink,
                json.dumps(updated_elements),
                g.admin["id"],
                tpl["id"],
            ),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "TEMPLATE_PLACEMENT_SAVED",
            "certificate_template",
            tpl["name"],
            f"Saved placement ({name_x},{name_y},{name_width}x{name_height}) {font_family} {font_size}pt {text_align}",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"saved": True, "elements": updated_elements}), 200

    @app.route("/admin/api/templates/preview-pdf", methods=["GET"])
    @admin_required
    def admin_preview_template_pdf():
        """Generate a temporary sample PDF using the active template and saved placement."""
        db = get_db()
        tpl = _get_active_template(db)
        if not tpl:
            abort(404, description="No active template uploaded.")

        sample_name = (request.args.get("sample_name") or "Participant Name").strip()[:80]
        event = _get_active_event(db)
        preview_path = Path(app.instance_path) / "preview_sample.pdf"
        generate_certificate_pdf(
            cert_data={
                "certificate_id": "CTH2027-PREVIEW",
                "participant_name": sample_name,
                "category": "Participation",
                "issue_date": date.today().isoformat(),
                "event_date": event["event_date"],
            },
            event_name=event["event_name"],
            verification_url=_build_verification_url(app, "CTH2027-PREVIEW"),
            output_path=str(preview_path),
            template_config=tpl,
        )
        return send_file(str(preview_path), mimetype="application/pdf")

    @app.route("/admin/generate/sample-template", methods=["GET"])
    @admin_required
    def download_sample_template():
        """Download a sample Excel (.xlsx) participant upload template."""
        buf = build_sample_excel()
        return send_file(
            buf,
            as_attachment=True,
            download_name="CertiTrust_Participants_Template.xlsx",
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    @app.route("/admin/api/generate/upload", methods=["POST"])
    @admin_required
    def admin_upload_participants():
        """Parse and validate uploaded .xlsx or .csv participant list."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        file = request.files.get("file")
        if not file or not file.filename:
            return jsonify({"error": "No file uploaded."}), 400

        filename = secure_filename(file.filename)
        if not filename.lower().endswith((".xlsx", ".csv")):
            return jsonify({"error": "Only .xlsx and .csv files are supported."}), 400

        content = file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            return jsonify({"error": "File exceeds the 5 MB maximum size limit."}), 400

        try:
            raw_rows = parse_participant_file(filename, content)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:
            return jsonify({"error": "Unable to read the uploaded file. Please check its format."}), 400

        if not raw_rows:
            return jsonify({"error": "No participant rows found in the uploaded file."}), 400

        db = get_db()
        existing_rows = db.execute(
            "SELECT DISTINCT LOWER(participant_email) AS email FROM certificates"
        ).fetchall()
        existing_emails = {r["email"] for r in existing_rows}

        result = validate_participant_rows(raw_rows, existing_emails)
        result["existing_emails"] = sorted(existing_emails)
        return jsonify(result), 200

    @app.route("/admin/api/generate/batch", methods=["POST"])
    @admin_required
    def admin_generate_batch():
        """Atomically generate unique IDs, SHA-256 hashes, Ed25519 signatures, and PDFs."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        records = payload.get("records")
        if not isinstance(records, list) or len(records) == 0:
            return jsonify({"error": "No participant records provided."}), 400

        raw_tuples = [
            (
                str(r.get("participant_name") or ""),
                str(r.get("participant_email") or ""),
                str(r.get("certificate_type") or ""),
            )
            for r in records
        ]

        db = get_db()
        existing_emails = {
            r["email"]
            for r in db.execute(
                "SELECT DISTINCT LOWER(participant_email) AS email FROM certificates"
            ).fetchall()
        }
        validation = validate_participant_rows(raw_tuples, existing_emails)
        if validation["invalid_count"] > 0:
            return jsonify(
                {
                    "error": f"{validation['invalid_count']} invalid record(s) found. Fix all errors before generating.",
                    "validation": validation,
                }
            ), 400

        event = _get_active_event(db)
        event_id = event["id"]
        if event_id is None:
            cur_evt = db.execute(
                """
                INSERT INTO events (event_name, event_date, organizer, description)
                VALUES (?, ?, ?, ?)
                """,
                (
                    event["event_name"],
                    event["event_date"],
                    event["organizer"],
                    "Official CertiTrust Hackathon Event",
                ),
            )
            event_id = cur_evt.lastrowid

        issue_date = date.today().isoformat()
        active_key = _get_active_signing_key(app, db)
        signing_key_obj = load_private_key(active_key["private_key_path"])
        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if active_template else None
        created_pdfs: list[Path] = []
        generated_certs: list[dict] = []

        try:
            for rec in validation["records"]:
                cert_id = _generate_unpredictable_cert_id(db)

                payload_hash = compute_payload_hash(
                    certificate_id=cert_id,
                    participant_name=rec["participant_name"],
                    participant_email=rec["participant_email"],
                    category=rec["certificate_type"],
                    issue_date=issue_date,
                    event_id=event_id,
                )
                signature = sign_payload_hash_with_key(payload_hash, signing_key_obj)
                verify_url = (
                    _build_verification_url(app, cert_id)
                )
                pdf_path = Path(app.config["CERTIFICATES_DIR"]) / f"{cert_id}.pdf"

                cert_dict = {
                    "certificate_id": cert_id,
                    "participant_name": rec["participant_name"],
                    "participant_email": rec["participant_email"],
                    "category": rec["certificate_type"],
                    "issue_date": issue_date,
                    "event_date": event["event_date"],
                    "payload_hash": payload_hash,
                }
                generate_certificate_pdf(
                    cert_data=cert_dict,
                    event_name=event["event_name"],
                    verification_url=verify_url,
                    output_path=str(pdf_path),
                    template_config=active_template,
                    prepared_template=prepared_tpl,
                )
                created_pdfs.append(pdf_path)

                serial_num = _next_serial_number(db)
                db.execute(
                    """
                    INSERT INTO certificates (
                        serial_number, certificate_id, event_id, participant_name, participant_email,
                        category, issue_date, payload_hash, digital_signature, key_id,
                        pdf_path, qr_data, status, issued_by
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', ?)
                    """,
                    (
                        serial_num,
                        cert_id,
                        event_id,
                        rec["participant_name"],
                        rec["participant_email"].lower(),
                        rec["certificate_type"],
                        issue_date,
                        payload_hash,
                        signature,
                        active_key["key_id"],
                        str(pdf_path),
                        verify_url,
                        g.admin["id"],
                    ),
                )

                generated_certs.append(
                    {
                        "certificate_id": cert_id,
                        "participant_name": rec["participant_name"],
                        "participant_email": rec["participant_email"],
                        "category": rec["certificate_type"],
                        "issue_date": issue_date,
                        "download_url": url_for(
                            "admin_download_certificate", certificate_id=cert_id
                        ),
                        "verify_url": url_for("verify_via_qr", certificate_id=cert_id),
                    }
                )

            _record_audit_log(
                db,
                g.admin["id"],
                "BATCH_CERTIFICATE_GENERATION",
                "certificate_batch",
                f"{generated_certs[0]['certificate_id']}..{generated_certs[-1]['certificate_id']}",
                f"Generated {len(generated_certs)} certificates with key {active_key['key_id']}",
                request.remote_addr,
            )

            # Detect suspicious bulk-generation activity (>= 100 in a single batch or >= 3 batches in 5 min)
            recent_batches = db.execute(
                """
                SELECT COUNT(*) AS cnt FROM audit_logs
                WHERE action = 'BATCH_CERTIFICATE_GENERATION'
                  AND admin_id = ?
                  AND created_at >= datetime('now', '-5 minutes')
                """,
                (g.admin["id"],),
            ).fetchone()["cnt"]
            if len(generated_certs) >= 100 or int(recent_batches) >= 3:
                _record_audit_log(
                    db,
                    g.admin["id"],
                    "BULK_GENERATION_ALERT",
                    "certificate_batch",
                    str(len(generated_certs)),
                    f"High-volume issuance detected ({len(generated_certs)} certs, {recent_batches} batches in 5m)",
                    request.remote_addr,
                )

            db.commit()
        except Exception as exc:
            db.rollback()
            for p in created_pdfs:
                if p.exists():
                    try:
                        p.unlink()
                    except OSError:
                        pass
            return jsonify({"error": f"Batch generation rolled back: {exc}"}), 500

        return jsonify(
            {
                "generated_count": len(generated_certs),
                "failed_count": 0,
                "certificates": generated_certs,
            }
        ), 201

    @app.route("/admin/api/generate/jobs", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_create_generation_job():
        """Create a persistent SQLite generation job for chunked timeout-safe execution."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        payload = request.get_json(silent=True) or {}
        records = payload.get("records")
        if not isinstance(records, list) or len(records) == 0:
            return jsonify({"error": "No participant records provided."}), 400

        raw_tuples = [
            (
                str(r.get("participant_name") or ""),
                str(r.get("participant_email") or ""),
                str(r.get("certificate_type") or ""),
            )
            for r in records
        ]

        db = get_db()
        existing_emails = {
            r["email"]
            for r in db.execute(
                "SELECT DISTINCT LOWER(participant_email) AS email FROM certificates"
            ).fetchall()
        }
        validation = validate_participant_rows(raw_tuples, existing_emails)
        if validation["invalid_count"] > 0:
            return jsonify(
                {
                    "error": f"{validation['invalid_count']} invalid record(s) found. Fix all errors before generating.",
                    "validation": validation,
                }
            ), 400

        job_id = f"JOB-{secrets.token_hex(6).upper()}"
        cleaned_records = [
            {
                "participant_name": r["participant_name"],
                "participant_email": r["participant_email"],
                "certificate_type": r["certificate_type"],
            }
            for r in validation["records"]
        ]
        db.execute(
            """
            INSERT INTO generation_jobs (
                job_id, admin_id, total_count, processed_count, success_count, failed_count,
                status, records_json, results_json, errors_json
            )
            VALUES (?, ?, ?, 0, 0, 0, 'running', ?, '[]', '[]')
            """,
            (job_id, g.admin["id"], len(cleaned_records), json.dumps(cleaned_records)),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "GENERATION_JOB_CREATED",
            "generation_job",
            job_id,
            f"Created generation job for {len(cleaned_records)} participant(s)",
            request.remote_addr,
        )
        db.commit()
        return jsonify(
            {
                "job_id": job_id,
                "total_count": len(cleaned_records),
                "processed_count": 0,
                "remaining_count": len(cleaned_records),
                "success_count": 0,
                "failed_count": 0,
                "progress_percent": 0,
                "status": "running",
            }
        ), 201

    @app.route("/admin/api/generate/jobs/<job_id>", methods=["GET"])
    @admin_required
    def admin_get_generation_job(job_id: str):
        """Return persistent progress and results for a generation job."""
        db = get_db()
        job = db.execute(
            "SELECT * FROM generation_jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
        if not job:
            return jsonify({"error": "Generation job not found."}), 404

        total = int(job["total_count"])
        processed = int(job["processed_count"])
        pct = round((processed / total) * 100) if total > 0 else 100
        return jsonify(
            {
                "job_id": job["job_id"],
                "total_count": total,
                "processed_count": processed,
                "remaining_count": max(0, total - processed),
                "success_count": int(job["success_count"]),
                "failed_count": int(job["failed_count"]),
                "progress_percent": pct,
                "status": job["status"],
                "certificates": json.loads(job["results_json"] or "[]"),
                "errors": json.loads(job["errors_json"] or "[]"),
            }
        ), 200

    @app.route("/admin/api/generate/jobs/<job_id>/process", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_process_generation_job_chunk(job_id: str):
        """Process the next chunk of a persistent generation job using PreparedTemplate."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        try:
            chunk_size = min(50, max(1, int(data.get("chunk_size", 25))))
        except (TypeError, ValueError):
            chunk_size = 25

        db = get_db()
        job = db.execute(
            "SELECT * FROM generation_jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
        if not job:
            return jsonify({"error": "Generation job not found."}), 404

        all_records = json.loads(job["records_json"] or "[]")
        results = json.loads(job["results_json"] or "[]")
        errors = json.loads(job["errors_json"] or "[]")
        start_idx = int(job["processed_count"])
        total = len(all_records)

        if start_idx >= total:
            return jsonify(
                {
                    "job_id": job_id,
                    "total_count": total,
                    "processed_count": start_idx,
                    "remaining_count": 0,
                    "success_count": int(job["success_count"]),
                    "failed_count": int(job["failed_count"]),
                    "progress_percent": 100,
                    "status": job["status"],
                    "new_certificates": [],
                    "errors": errors,
                }
            ), 200

        event = _get_active_event(db)
        event_id = event["id"]
        if event_id is None:
            cur_evt = db.execute(
                "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
                (event["event_name"], event["event_date"], event["organizer"]),
            )
            event_id = cur_evt.lastrowid

        issue_date = date.today().isoformat()
        active_key = _get_active_signing_key(app, db)
        signing_key_obj = load_private_key(active_key["private_key_path"])
        active_template = _get_active_template(db)
        prepared_tpl = PreparedTemplate(active_template) if active_template else None

        chunk = all_records[start_idx : start_idx + chunk_size]
        new_certs = []

        for rec in chunk:
            email_low = rec["participant_email"].strip().lower()
            try:
                existing = db.execute(
                    "SELECT certificate_id FROM certificates WHERE LOWER(participant_email) = ?",
                    (email_low,),
                ).fetchone()
                if existing:
                    raise ValueError(f"Already issued ({existing['certificate_id']})")

                cert_id = _generate_unpredictable_cert_id(db)
                payload_hash = compute_payload_hash(
                    certificate_id=cert_id,
                    participant_name=rec["participant_name"],
                    participant_email=email_low,
                    category=rec["certificate_type"],
                    issue_date=issue_date,
                    event_id=event_id,
                )
                signature = sign_payload_hash_with_key(payload_hash, signing_key_obj)
                verify_url = _build_verification_url(app, cert_id)
                pdf_path = Path(app.config["CERTIFICATES_DIR"]) / f"{cert_id}.pdf"

                generate_certificate_pdf(
                    cert_data={
                        "certificate_id": cert_id,
                        "participant_name": rec["participant_name"],
                        "participant_email": email_low,
                        "category": rec["certificate_type"],
                        "issue_date": issue_date,
                        "event_date": event["event_date"],
                    },
                    event_name=event["event_name"],
                    verification_url=verify_url,
                    output_path=str(pdf_path),
                    template_config=active_template,
                    prepared_template=prepared_tpl,
                )
                serial_num = _next_serial_number(db)
                db.execute(
                    """
                    INSERT INTO certificates (
                        serial_number, certificate_id, event_id, participant_name, participant_email,
                        category, issue_date, payload_hash, digital_signature, key_id,
                        pdf_path, qr_data, status, issued_by
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', ?)
                    """,
                    (
                        serial_num,
                        cert_id,
                        event_id,
                        rec["participant_name"],
                        email_low,
                        rec["certificate_type"],
                        issue_date,
                        payload_hash,
                        signature,
                        active_key["key_id"],
                        str(pdf_path),
                        verify_url,
                        g.admin["id"],
                    ),
                )
                cert_item = {
                    "certificate_id": cert_id,
                    "participant_name": rec["participant_name"],
                    "participant_email": rec["participant_email"],
                    "category": rec["certificate_type"],
                    "issue_date": issue_date,
                    "download_url": url_for("admin_download_certificate", certificate_id=cert_id),
                    "verify_url": url_for("verify_via_qr", certificate_id=cert_id),
                }
                results.append(cert_item)
                new_certs.append(cert_item)
            except Exception as exc:
                errors.append(
                    {
                        "participant_name": rec.get("participant_name"),
                        "participant_email": rec.get("participant_email"),
                        "certificate_type": rec.get("certificate_type"),
                        "error": str(exc),
                    }
                )

        new_processed = start_idx + len(chunk)
        success_cnt = len(results)
        failed_cnt = len(errors)
        if new_processed >= total:
            new_status = "completed_with_errors" if failed_cnt > 0 else "completed"
            _record_audit_log(
                db,
                g.admin["id"],
                "BATCH_CERTIFICATE_GENERATION",
                "generation_job",
                job_id,
                f"Completed job {job_id}: {success_cnt} succeeded, {failed_cnt} failed",
                request.remote_addr,
            )
            if success_cnt >= 100:
                _record_audit_log(
                    db,
                    g.admin["id"],
                    "BULK_GENERATION_ALERT",
                    "generation_job",
                    job_id,
                    f"High-volume issuance ({success_cnt} certs)",
                    request.remote_addr,
                )
        else:
            new_status = "running"

        db.execute(
            """
            UPDATE generation_jobs
            SET processed_count = ?, success_count = ?, failed_count = ?,
                status = ?, results_json = ?, errors_json = ?, updated_at = CURRENT_TIMESTAMP
            WHERE job_id = ?
            """,
            (new_processed, success_cnt, failed_cnt, new_status, json.dumps(results), json.dumps(errors), job_id),
        )
        db.commit()

        pct = round((new_processed / total) * 100) if total > 0 else 100
        return jsonify(
            {
                "job_id": job_id,
                "total_count": total,
                "processed_count": new_processed,
                "remaining_count": max(0, total - new_processed),
                "success_count": success_cnt,
                "failed_count": failed_cnt,
                "progress_percent": pct,
                "status": new_status,
                "new_certificates": new_certs,
                "errors": errors,
            }
        ), 200

    @app.route("/admin/api/generate/jobs/<job_id>/retry", methods=["POST"])
    @admin_required
    @role_required("student_admin", "admin", "super_admin")
    def admin_retry_generation_job(job_id: str):
        """Retry only failed participants in a generation job without regenerating successful ones."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        db = get_db()
        job = db.execute(
            "SELECT * FROM generation_jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
        if not job:
            return jsonify({"error": "Generation job not found."}), 404

        errors = json.loads(job["errors_json"] or "[]")
        if not errors:
            return jsonify({"error": "No failed records to retry."}), 400

        retry_records = [
            {
                "participant_name": e["participant_name"],
                "participant_email": e["participant_email"],
                "certificate_type": e["certificate_type"],
            }
            for e in errors
        ]
        retry_job_id = f"JOB-{secrets.token_hex(6).upper()}"
        db.execute(
            """
            INSERT INTO generation_jobs (
                job_id, admin_id, total_count, processed_count, success_count, failed_count,
                status, records_json, results_json, errors_json
            )
            VALUES (?, ?, ?, 0, 0, 0, 'running', ?, '[]', '[]')
            """,
            (retry_job_id, g.admin["id"], len(retry_records), json.dumps(retry_records)),
        )
        db.commit()
        return jsonify({"retry_job_id": retry_job_id, "total_count": len(retry_records)}), 201

    @app.route("/admin/generate/download/<certificate_id>", methods=["GET"])
    @admin_required
    def admin_download_certificate(certificate_id: str):
        """Download an individual generated certificate PDF as an authenticated admin."""
        db = get_db()
        row = db.execute(
            """
            SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                   COALESCE(e.event_date, c.issue_date) AS event_date
            FROM certificates c
            LEFT JOIN events e ON c.event_id = e.id
            WHERE c.certificate_id = ?
            """,
            (certificate_id,),
        ).fetchone()
        if not row:
            abort(404, description="Certificate not found.")

        pdf_file = Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
        verify_url = _build_verification_url(app, row["certificate_id"])
        generate_certificate_pdf(
            cert_data=dict(row),
            event_name=row["event_name"],
            verification_url=verify_url,
            output_path=str(pdf_file),
            template_config=_get_active_template(db),
        )

        return send_file(
            str(pdf_file),
            as_attachment=True,
            download_name=f"CertiTrust_{row['certificate_id']}.pdf",
            mimetype="application/pdf",
        )

    @app.route("/admin/generate/download-zip", methods=["GET"])
    @admin_required
    def admin_download_zip():
        """Download generated certificates as a ZIP archive."""
        ids_param = (request.args.get("ids") or "").strip()
        db = get_db()

        if ids_param:
            requested_ids = [i.strip() for i in ids_param.split(",") if i.strip()]
            placeholders = ",".join("?" for _ in requested_ids)
            rows = db.execute(
                f"""
                SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                       COALESCE(e.event_date, c.issue_date) AS event_date
                FROM certificates c
                LEFT JOIN events e ON c.event_id = e.id
                WHERE c.certificate_id IN ({placeholders})
                ORDER BY c.id ASC
                """,
                tuple(requested_ids),
            ).fetchall()
        else:
            rows = db.execute(
                """
                SELECT c.*, COALESCE(e.event_name, 'JANUS 2027') AS event_name,
                       COALESCE(e.event_date, c.issue_date) AS event_date
                FROM certificates c
                LEFT JOIN events e ON c.event_id = e.id
                WHERE c.status = 'valid'
                ORDER BY c.id ASC
                """
            ).fetchall()

        if not rows:
            abort(404, description="No certificates available to download.")

        active_template = _get_active_template(db)
        prepared_tpl = None
        zip_buf = BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for row in rows:
                pdf_file = (
                    Path(app.config["CERTIFICATES_DIR"]) / f"{row['certificate_id']}.pdf"
                )
                if not pdf_file.exists():
                    if active_template and prepared_tpl is None:
                        prepared_tpl = PreparedTemplate(active_template)
                    verify_url = _build_verification_url(app, row["certificate_id"])
                    generate_certificate_pdf(
                        cert_data=dict(row),
                        event_name=row["event_name"],
                        verification_url=verify_url,
                        output_path=str(pdf_file),
                        template_config=active_template,
                        prepared_template=prepared_tpl,
                    )
                zf.write(str(pdf_file), arcname=f"CertiTrust_{row['certificate_id']}.pdf")

        zip_buf.seek(0)
        return send_file(
            zip_buf,
            as_attachment=True,
            download_name="CertiTrust_Certificates.zip",
            mimetype="application/zip",
        )

    # ==========================================================
    # SECURITY, MFA, KEY ROTATION & IMMUTABLE AUDIT LOGS
    # ==========================================================
    @app.route("/admin/security", methods=["GET"])
    @admin_required
    def admin_security_page():
        """Render Security & Audit page (MFA, signing key lifecycle, audit chain, alerts)."""
        db = get_db()
        event = _get_active_event(db)
        admin_row = db.execute(
            "SELECT mfa_enabled FROM admins WHERE id = ?",
            (g.admin["id"],),
        ).fetchone()
        # Never select or return private_key_path or private PEM to templates/APIs
        keys = db.execute(
            """
            SELECT key_id, status, revocation_reason, created_at, rotated_at, revoked_at
            FROM signing_keys
            ORDER BY id DESC
            """
        ).fetchall()
        logs = db.execute(
            """
            SELECT a.id, COALESCE(ad.username, 'system') AS actor, a.action, a.target_type,
                   a.target_id, a.details, a.ip_address, a.created_at
            FROM audit_logs a
            LEFT JOIN admins ad ON a.admin_id = ad.id
            ORDER BY a.id DESC
            LIMIT 50
            """
        ).fetchall()
        alerts = db.execute(
            """
            SELECT a.id, COALESCE(ad.username, 'unknown') AS actor, a.action, a.target_id,
                   a.details, a.ip_address, a.created_at
            FROM audit_logs a
            LEFT JOIN admins ad ON a.admin_id = ad.id
            WHERE a.action IN ('SUSPICIOUS_LOGIN_ACTIVITY', 'BULK_GENERATION_ALERT')
            ORDER BY a.id DESC
            LIMIT 20
            """
        ).fetchall()
        chain_status = _verify_audit_log_chain(db)

        return render_template(
            "admin_security.html",
            admin=g.admin,
            event_name=event["event_name"],
            mfa_enabled=bool(admin_row and admin_row["mfa_enabled"] == 1),
            signing_keys=[dict(k) for k in keys],
            audit_logs=[dict(l) for l in logs],
            security_alerts=[dict(al) for al in alerts],
            chain_status=chain_status,
            csrf_token=_get_csrf_token(),
            active_page="security",
        )

    @app.route("/admin/api/security/mfa/setup", methods=["POST"])
    @admin_required
    def admin_mfa_setup():
        """Generate a TOTP MFA secret and QR code for the authenticated admin."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        secret = generate_totp_secret()
        session["pending_mfa_setup_secret"] = secret
        otpauth_uri = (
            f"otpauth://totp/CertiTrust:{g.admin['username']}"
            f"?secret={secret}&issuer=CertiTrust"
        )
        qr_buf = generate_qr_buffer(otpauth_uri)
        qr_b64 = base64.b64encode(qr_buf.getvalue()).decode("ascii")
        return jsonify(
            {
                "secret": secret,
                "qr_data_uri": f"data:image/png;base64,{qr_b64}",
            }
        ), 200

    @app.route("/admin/api/security/mfa/enable", methods=["POST"])
    @admin_required
    def admin_mfa_enable():
        """Verify TOTP code and enable MFA for the authenticated admin."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        code = (data.get("totp_code") or "").strip()
        secret = session.get("pending_mfa_setup_secret")
        if not secret:
            return jsonify({"error": "Start MFA setup first."}), 400

        if not verify_totp_code(secret, code):
            return jsonify({"error": "Invalid 6-digit TOTP code."}), 400

        db = get_db()
        db.execute(
            "UPDATE admins SET mfa_enabled = 1, mfa_secret = ? WHERE id = ?",
            (encrypt_sensitive_data(secret, app.config["SECRET_KEY"]), g.admin["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "ADMIN_MFA_ENABLED",
            "admin",
            g.admin["username"],
            "Enabled TOTP MFA",
            request.remote_addr,
        )
        db.commit()
        session.pop("pending_mfa_setup_secret", None)
        return jsonify({"mfa_enabled": True}), 200

    @app.route("/admin/api/security/mfa/disable", methods=["POST"])
    @admin_required
    def admin_mfa_disable():
        """Verify current TOTP code and disable MFA for the authenticated admin."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        code = (data.get("totp_code") or "").strip()
        db = get_db()
        row = db.execute(
            "SELECT mfa_secret FROM admins WHERE id = ?",
            (g.admin["id"],),
        ).fetchone()
        if not row or not row["mfa_secret"] or not verify_totp_code(
            decrypt_sensitive_data(row["mfa_secret"], app.config["SECRET_KEY"]), code
        ):
            return jsonify({"error": "Valid 6-digit TOTP code required to disable MFA."}), 400

        db.execute(
            "UPDATE admins SET mfa_enabled = 0, mfa_secret = NULL WHERE id = ?",
            (g.admin["id"],),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "ADMIN_MFA_DISABLED",
            "admin",
            g.admin["username"],
            "Disabled TOTP MFA",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"mfa_enabled": False}), 200

    @app.route("/admin/api/security/keys/rotate", methods=["POST"])
    @admin_required
    def admin_rotate_signing_key():
        """Rotate the server-side Ed25519 signing key without exposing private key material."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        db = get_db()
        next_idx = db.execute("SELECT COUNT(*) + 1 AS n FROM signing_keys").fetchone()["n"]
        new_key_id = f"ed25519-v{next_idx}"
        priv_path = str(Path(app.config["KEYS_DIR"]) / f"{new_key_id}_private.pem")
        pub_path = str(Path(app.config["KEYS_DIR"]) / f"{new_key_id}_public.pem")
        pub_pem = generate_ed25519_keypair(priv_path, pub_path)

        db.execute(
            """
            UPDATE signing_keys
            SET status = 'rotated', rotated_at = CURRENT_TIMESTAMP
            WHERE status = 'active'
            """
        )
        db.execute(
            """
            INSERT INTO signing_keys (key_id, public_key_pem, private_key_path, status, created_by)
            VALUES (?, ?, ?, 'active', ?)
            """,
            (new_key_id, pub_pem, priv_path, g.admin["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "SIGNING_KEY_ROTATED",
            "signing_key",
            new_key_id,
            f"Rotated active signing key to {new_key_id}",
            request.remote_addr,
        )
        db.commit()
        return jsonify({"key_id": new_key_id, "status": "active"}), 201

    @app.route("/admin/api/security/keys/<key_id>/revoke", methods=["POST"])
    @admin_required
    def admin_revoke_signing_key(key_id: str):
        """Revoke a signing key so certificates signed by it fail verification."""
        if not _validate_csrf():
            return jsonify({"error": "Invalid or expired security token."}), 400

        data = request.get_json(silent=True) or {}
        reason = (data.get("reason") or "").strip() or "Signing key revoked by administrator"

        db = get_db()
        target = db.execute(
            "SELECT id, key_id, status FROM signing_keys WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        if not target:
            return jsonify({"error": "Signing key not found."}), 404

        db.execute(
            """
            UPDATE signing_keys
            SET status = 'revoked',
                revocation_reason = ?,
                revoked_at = CURRENT_TIMESTAMP,
                revoked_by = ?
            WHERE id = ?
            """,
            (reason, g.admin["id"], target["id"]),
        )
        _record_audit_log(
            db,
            g.admin["id"],
            "SIGNING_KEY_REVOKED",
            "signing_key",
            target["key_id"],
            reason,
            request.remote_addr,
        )
        db.commit()
        return jsonify({"key_id": target["key_id"], "status": "revoked"}), 200

    @app.errorhandler(413)
    def handle_request_entity_too_large(e):
        if request.path.startswith("/admin/api/") or request.path.startswith("/api/"):
            return jsonify({"error": "Uploaded file is too large (maximum 16 MB)."}), 413
        return ("Uploaded file is too large.", 413)

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug, host=host, port=port)
