import os
import sqlite3
from pathlib import Path
import click
from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db() -> sqlite3.Connection:
    """Get a SQLite connection for the current request context."""
    if "db" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(e=None) -> None:
    """Close the database connection at the end of the request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Initialize the SQLite database using schema.sql and apply safe column migrations."""
    db = get_db()
    schema_path = Path(__file__).resolve().parent / "schema.sql"
    with open(schema_path, "r", encoding="utf-8") as f:
        db.executescript(f.read())

    # Safe migration for existing databases
    cert_cols = {
        row["name"]
        for row in db.execute("PRAGMA table_info(certificates)").fetchall()
    }
    if "download_count" not in cert_cols:
        db.execute(
            "ALTER TABLE certificates ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0"
        )
    if "last_downloaded_at" not in cert_cols:
        db.execute(
            "ALTER TABLE certificates ADD COLUMN last_downloaded_at TIMESTAMP"
        )
    if "reissued_from" not in cert_cols:
        db.execute(
            "ALTER TABLE certificates ADD COLUMN reissued_from TEXT"
        )
    if "serial_number" not in cert_cols:
        db.execute(
            "ALTER TABLE certificates ADD COLUMN serial_number INTEGER"
        )

    # Backfill stable serial numbers for any existing rows that do not have one yet
    missing_serials = db.execute(
        "SELECT id FROM certificates WHERE serial_number IS NULL ORDER BY id ASC"
    ).fetchall()
    if missing_serials:
        max_row = db.execute(
            "SELECT COALESCE(MAX(serial_number), 0) AS max_sn FROM certificates"
        ).fetchone()
        next_sn = int(max_row["max_sn"]) + 1
        for r in missing_serials:
            db.execute(
                "UPDATE certificates SET serial_number = ? WHERE id = ?",
                (next_sn, r["id"]),
            )
            next_sn += 1

    db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_certificates_serial_number ON certificates(serial_number)"
    )

    admin_cols = {
        row["name"]
        for row in db.execute("PRAGMA table_info(admins)").fetchall()
    }
    if "mfa_enabled" not in admin_cols:
        db.execute(
            "ALTER TABLE admins ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0"
        )
    if "mfa_secret" not in admin_cols:
        db.execute(
            "ALTER TABLE admins ADD COLUMN mfa_secret TEXT"
        )

    audit_cols = {
        row["name"]
        for row in db.execute("PRAGMA table_info(audit_logs)").fetchall()
    }
    if "prev_hash" not in audit_cols:
        db.execute(
            "ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
        )
    if "entry_hash" not in audit_cols:
        db.execute(
            "ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
        )

    tpl_cols = {
        row["name"]
        for row in db.execute("PRAGMA table_info(certificate_templates)").fetchall()
    }
    if "layout_json" not in tpl_cols:
        db.execute(
            "ALTER TABLE certificate_templates ADD COLUMN layout_json TEXT"
        )
    if "original_file_path" not in tpl_cols:
        db.execute(
            "ALTER TABLE certificate_templates ADD COLUMN original_file_path TEXT"
        )
        db.execute(
            "UPDATE certificate_templates SET original_file_path = file_path WHERE original_file_path IS NULL"
        )
    if "is_cleaned" not in tpl_cols:
        db.execute(
            "ALTER TABLE certificate_templates ADD COLUMN is_cleaned INTEGER NOT NULL DEFAULT 0"
        )

    db.commit()


def init_app(app) -> None:
    """Register database teardown and CLI commands with the Flask app."""
    app.teardown_appcontext(close_db)

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize the database tables."""
        init_db()
        print("Initialized the CertiTrust SQLite database.")

    @app.cli.command("create-admin")
    def create_admin_command():
        """Create an initial admin user from environment variables or secure prompt."""
        init_db()
        username = os.environ.get("ADMIN_USERNAME") or click.prompt("Admin username")
        email = os.environ.get("ADMIN_EMAIL") or click.prompt("Admin email")
        full_name = os.environ.get("ADMIN_FULL_NAME") or click.prompt("Admin full name")
        password = os.environ.get("ADMIN_PASSWORD") or click.prompt(
            "Admin password", hide_input=True, confirmation_prompt=True
        )

        if len(password) < 8:
            raise click.ClickException("Password must be at least 8 characters long.")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM admins WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username.strip(), email.strip()),
        ).fetchone()
        if existing:
            raise click.ClickException("An admin with that username or email already exists.")

        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'admin', 1)
            """,
            (
                username.strip(),
                email.strip().lower(),
                generate_password_hash(password),
                full_name.strip(),
            ),
        )
        db.commit()
        click.echo(f"Admin account '{username.strip()}' created successfully.")
