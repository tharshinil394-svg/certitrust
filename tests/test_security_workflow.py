import re
import time
import pytest
from werkzeug.security import generate_password_hash

from app import _verify_audit_log_chain, create_app
from config import Config
from database.db import get_db
from utils.crypto_utils import _totp_at


@pytest.fixture()
def sec_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_sec.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-sec-secret"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'student_admin', 1)
            """,
            ("student_admin", "student@certitrust.edu.in", generate_password_hash("StudentPass!2027"), "Student Lead"),
        )
        db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("JANUS 2027", "2027-01-15", "JANUS 2027 Organizing Committee"),
        )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        yield client


def _get_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m2 = re.search(r"window\.CERTITRUST_CSRF_TOKEN\s*=\s*\"([^\"]+)\"", html)
    assert m2 is not None
    return m2.group(1)


def test_mfa_flow_and_suspicious_login_detection(sec_client):
    login_html = sec_client.get("/admin/login").get_data(as_text=True)
    csrf = _get_csrf(login_html)

    # Trigger 5 failed logins -> SUSPICIOUS_LOGIN_ACTIVITY logged
    for _ in range(5):
        resp = sec_client.post(
            "/admin/login",
            data={"csrf_token": csrf, "identifier": "student_admin", "password": "WrongPassword"},
        )
        assert resp.status_code == 401

    with sec_client.app.app_context():
        db = get_db()
        alerts = db.execute(
            "SELECT action FROM audit_logs WHERE action = 'SUSPICIOUS_LOGIN_ACTIVITY'"
        ).fetchall()
        assert len(alerts) >= 1
        assert _verify_audit_log_chain(db)["intact"] is True

    # Valid login -> enable MFA
    sec_client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "student_admin", "password": "StudentPass!2027"},
    )
    sec_page = sec_client.get("/admin/security")
    assert sec_page.status_code == 200
    sec_html = sec_page.get_data(as_text=True)
    assert "BEGIN PRIVATE KEY" not in sec_html
    sec_csrf = _get_csrf(sec_html)

    setup_resp = sec_client.post("/admin/api/security/mfa/setup", headers={"X-CSRF-Token": sec_csrf})
    assert setup_resp.status_code == 200
    secret = setup_resp.get_json()["secret"]
    valid_code = _totp_at(secret, int(time.time()) // 30)

    en_resp = sec_client.post(
        "/admin/api/security/mfa/enable",
        headers={"X-CSRF-Token": sec_csrf},
        json={"totp_code": valid_code},
    )
    assert en_resp.status_code == 200

    # Logout and login again -> redirected to /admin/mfa
    sec_client.post("/admin/logout")
    login2_csrf = _get_csrf(sec_client.get("/admin/login").get_data(as_text=True))
    res_pw = sec_client.post(
        "/admin/login",
        data={"csrf_token": login2_csrf, "identifier": "student_admin", "password": "StudentPass!2027"},
    )
    assert res_pw.status_code == 302
    assert "/admin/mfa" in res_pw.headers["Location"]
    assert sec_client.get("/admin/dashboard").status_code == 302

    # Wrong TOTP fails, valid TOTP succeeds
    mfa_csrf = _get_csrf(sec_client.get("/admin/mfa").get_data(as_text=True))
    bad_mfa = sec_client.post("/admin/mfa", data={"csrf_token": mfa_csrf, "totp_code": "000000"})
    assert bad_mfa.status_code == 401

    good_mfa = sec_client.post(
        "/admin/mfa",
        data={"csrf_token": mfa_csrf, "totp_code": _totp_at(secret, int(time.time()) // 30)},
    )
    assert good_mfa.status_code == 302
    assert "/admin/dashboard" in good_mfa.headers["Location"]


def test_key_rotation_revocation_reissuance_and_audit_tamper_detection(sec_client):
    csrf = _get_csrf(sec_client.get("/admin/login").get_data(as_text=True))
    sec_client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "student_admin", "password": "StudentPass!2027"},
    )
    sec_csrf = _get_csrf(sec_client.get("/admin/security").get_data(as_text=True))

    # Issue certificate under ed25519-v1
    b1 = sec_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": sec_csrf},
        json={"records": [{"participant_name": "Kiran Rao", "participant_email": "kiran@edu.in", "certificate_type": "Participation"}]},
    )
    assert b1.status_code == 201
    cert1_id = b1.get_json()["certificates"][0]["certificate_id"]
    assert sec_client.get(f"/api/verify/{cert1_id}").get_json()["status"] == "VALID"

    # Rotate signing key to ed25519-v2 -> cert1 remains VALID
    rot = sec_client.post("/admin/api/security/keys/rotate", headers={"X-CSRF-Token": sec_csrf})
    assert rot.status_code == 201
    assert rot.get_json()["key_id"] == "ed25519-v2"
    assert sec_client.get(f"/api/verify/{cert1_id}").get_json()["status"] == "VALID"

    # Reissue cert1 under ed25519-v2 -> cert1 becomes REVOKED, new cert2 is VALID
    reissue = sec_client.post(
        f"/admin/api/certificates/{cert1_id}/reissue",
        headers={"X-CSRF-Token": sec_csrf},
    )
    assert reissue.status_code == 201
    cert2_id = reissue.get_json()["new_certificate_id"]
    assert cert2_id != cert1_id
    assert sec_client.get(f"/api/verify/{cert1_id}").get_json()["status"] == "REVOKED"
    assert sec_client.get(f"/api/verify/{cert2_id}").get_json()["status"] == "VALID"

    # Revoke ed25519-v2 -> cert2 now reports REVOKED
    rev_k = sec_client.post(
        "/admin/api/security/keys/ed25519-v2/revoke",
        headers={"X-CSRF-Token": sec_csrf},
        json={"reason": "Key compromise drill"},
    )
    assert rev_k.status_code == 200
    assert sec_client.get(f"/api/verify/{cert2_id}").get_json()["status"] == "REVOKED"

    # Audit chain intact before tampering, broken if an audit row is altered
    with sec_client.app.app_context():
        db = get_db()
        assert _verify_audit_log_chain(db)["intact"] is True
        db.execute("UPDATE audit_logs SET details = 'tampered' WHERE id = (SELECT MAX(id) FROM audit_logs)")
        db.commit()
        assert _verify_audit_log_chain(db)["intact"] is False
