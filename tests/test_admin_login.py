import re
import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.db import get_db


@pytest.fixture()
def login_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_login.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-login-secret"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'admin', 1)
            """,
            (
                "admin1",
                "admin1@certitrust.edu.in",
                generate_password_hash("SecurePass!2027"),
                "Dr. Kavitha R",
            ),
        )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        yield client


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_login_page_renders_and_unauth_dashboard_redirects(login_client):
    resp = login_client.get("/admin/login")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "CertiTrust" in html
    assert "Admin Login" in html
    assert 'type="password"' in html
    assert "Show" in html

    unauth = login_client.get("/admin/dashboard")
    assert unauth.status_code == 302
    assert "/admin/login" in unauth.headers["Location"]


def test_empty_fields_and_invalid_csrf_rejected(login_client):
    page = login_client.get("/admin/login").get_data(as_text=True)
    csrf = _extract_csrf(page)

    # Empty fields
    resp_empty = login_client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "", "password": ""},
    )
    assert resp_empty.status_code == 400
    assert "Both username/email and password are required." in resp_empty.get_data(as_text=True)

    # Invalid CSRF
    resp_csrf = login_client.post(
        "/admin/login",
        data={"csrf_token": "bad-token", "identifier": "admin1", "password": "SecurePass!2027"},
    )
    assert resp_csrf.status_code == 400
    assert "Invalid or expired security token" in resp_csrf.get_data(as_text=True)


def test_incorrect_password_rejected(login_client):
    page = login_client.get("/admin/login").get_data(as_text=True)
    csrf = _extract_csrf(page)

    resp = login_client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "admin1", "password": "WrongPassword"},
    )
    assert resp.status_code == 401
    assert "Invalid username/email or password." in resp.get_data(as_text=True)
    assert login_client.get("/admin/dashboard").status_code == 302


def test_valid_login_session_fixation_protection_and_logout(login_client):
    page = login_client.get("/admin/login").get_data(as_text=True)
    initial_csrf = _extract_csrf(page)

    # Login via email
    resp = login_client.post(
        "/admin/login",
        data={
            "csrf_token": initial_csrf,
            "identifier": "admin1@certitrust.edu.in",
            "password": "SecurePass!2027",
        },
    )
    assert resp.status_code == 302
    assert "/admin/dashboard" in resp.headers["Location"]

    # Session fixation protection: CSRF token rotated & admin_id set
    with login_client.session_transaction() as sess:
        assert sess.get("admin_id") is not None
        assert sess.get("csrf_token") != initial_csrf

    # Authenticated dashboard access succeeds
    dash = login_client.get("/admin/dashboard")
    assert dash.status_code == 200
    assert "Dr. Kavitha R" in dash.get_data(as_text=True)

    # Logout clears session and blocks dashboard
    logout = login_client.post("/admin/logout")
    assert logout.status_code == 302
    assert "/admin/login" in logout.headers["Location"]
    assert login_client.get("/admin/dashboard").status_code == 302
