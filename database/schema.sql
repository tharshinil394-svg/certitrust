-- CertiTrust SQLite Database Schema
-- Enforces foreign key constraints
PRAGMA foreign_keys = ON;

-- 1. Admins table for secure authentication, MFA, and certificate issuance/revocation
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'student_admin',
    is_active INTEGER NOT NULL DEFAULT 1,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP
);

-- 1b. Signing keys table supporting Ed25519 key rotation and revocation
CREATE TABLE IF NOT EXISTS signing_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL UNIQUE,
    public_key_pem TEXT NOT NULL,
    private_key_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked')),
    revocation_reason TEXT,
    created_by INTEGER,
    revoked_by INTEGER,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rotated_at TIMESTAMP,
    revoked_at TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES admins(id) ON DELETE SET NULL,
    FOREIGN KEY (revoked_by) REFERENCES admins(id) ON DELETE SET NULL
);

-- 2. Events table for hackathon / batch metadata
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_name TEXT NOT NULL,
    event_date TEXT NOT NULL,
    organizer TEXT NOT NULL DEFAULT 'CertiTrust',
    description TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 3. Certificates table storing participant details, SHA-256 hash, Ed25519 signature, and revocation state
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    serial_number INTEGER UNIQUE,
    certificate_id TEXT NOT NULL UNIQUE,
    event_id INTEGER,
    participant_name TEXT NOT NULL,
    participant_email TEXT NOT NULL,
    team_name TEXT,
    project_title TEXT,
    category TEXT NOT NULL DEFAULT 'Participation',
    issue_date TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    digital_signature TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT 'ed25519-v1',
    pdf_path TEXT,
    qr_data TEXT,
    status TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid', 'revoked')),
    revocation_reason TEXT,
    revoked_at TIMESTAMP,
    revoked_by INTEGER,
    issued_by INTEGER,
    reissued_from TEXT,
    download_count INTEGER NOT NULL DEFAULT 0,
    last_downloaded_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE SET NULL,
    FOREIGN KEY (revoked_by) REFERENCES admins(id) ON DELETE SET NULL,
    FOREIGN KEY (issued_by) REFERENCES admins(id) ON DELETE SET NULL
);

-- 4. Verification logs table to track QR / ID verification attempts
CREATE TABLE IF NOT EXISTS verification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT NOT NULL,
    verification_result TEXT NOT NULL CHECK (
        verification_result IN ('valid', 'revoked', 'tampered', 'not_found')
    ),
    ip_address TEXT,
    user_agent TEXT,
    verified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 5. Tamper-evident hash-chained audit logs table for sensitive admin actions
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    details TEXT,
    ip_address TEXT,
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE SET NULL
);

-- 6. Certificate templates table storing uploaded template & manual name placement settings
CREATE TABLE IF NOT EXISTS certificate_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    original_file_path TEXT,
    is_cleaned INTEGER NOT NULL DEFAULT 0,
    file_type TEXT NOT NULL CHECK (file_type IN ('pdf', 'png', 'jpg')),
    page_width_pt REAL NOT NULL,
    page_height_pt REAL NOT NULL,
    name_x REAL NOT NULL DEFAULT 170.0,
    name_y REAL NOT NULL DEFAULT 250.0,
    name_width REAL NOT NULL DEFAULT 500.0,
    name_height REAL NOT NULL DEFAULT 56.0,
    font_family TEXT NOT NULL DEFAULT 'Helvetica',
    font_size REAL NOT NULL DEFAULT 28.0,
    font_color TEXT NOT NULL DEFAULT '#0F2942',
    text_align TEXT NOT NULL DEFAULT 'center' CHECK (text_align IN ('left', 'center', 'right')),
    auto_shrink INTEGER NOT NULL DEFAULT 1,
    layout_json TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (updated_by) REFERENCES admins(id) ON DELETE SET NULL
);

-- 7. Persistent certificate generation jobs (survives worker restarts)
CREATE TABLE IF NOT EXISTS generation_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL UNIQUE,
    admin_id INTEGER,
    total_count INTEGER NOT NULL DEFAULT 0,
    processed_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'completed_with_errors', 'failed')),
    records_json TEXT NOT NULL,
    results_json TEXT NOT NULL DEFAULT '[]',
    errors_json TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE SET NULL
);

-- Indexes for fast lookup and verification
CREATE INDEX IF NOT EXISTS idx_certificates_certificate_id ON certificates(certificate_id);
CREATE INDEX IF NOT EXISTS idx_certificates_email ON certificates(participant_email);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_verification_logs_cert_id ON verification_logs(certificate_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_id ON audit_logs(admin_id);
