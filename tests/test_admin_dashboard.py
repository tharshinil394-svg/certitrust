import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.db import get_db
from utils.crypto_utils import compute_payload_hash, sign_payload_hash


@pytest.fixture()
def admin_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_admin.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-admin-secret"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        cur_admin = db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'admin', 1)
            """,
            ("admin1", "admin1@certitrust.edu.in", generate_password_hash("StrongPass!1"), "Dr. Kavitha R"),
        )
        admin_id = cur_admin.lastrowid

        cur_inactive = db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'admin', 0)
            """,
            ("inactive", "inactive@certitrust.edu.in", generate_password_hash("Pass!1"), "Inactive User"),
        )
        inactive_id = cur_inactive.lastrowid

        cur_evt = db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("SKCT National Hackathon 2027", "2027-01-15", "SKCT Committee"),
        )
        event_id = cur_evt.lastrowid

        for cert_id, name, email, status in [
            ("CT-2027-0001", "Aarav Sharma", "aarav@skct.edu.in", "valid"),
            ("CT-2027-0002", "Priya Nair", "priya@skct.edu.in", "revoked"),
        ]:
            h = compute_payload_hash(cert_id, name, email, "Participation", "2027-01-16", event_id)
            sig = sign_payload_hash(h, test_app.config["PRIVATE_KEY_PATH"])
            db.execute(
                """
                INSERT INTO certificates (
                    certificate_id, event_id, participant_name, participant_email,
                    category, issue_date, payload_hash, digital_signature, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cert_id, event_id, name, email, "Participation", "2027-01-16", h, sig, status),
            )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        client.admin_id = admin_id
        client.inactive_id = inactive_id
        yield client


def test_unauthenticated_and_inactive_access_blocked(admin_client):
    for path in ["/admin/dashboard", "/admin/generate", "/admin/certificates", "/admin/participants", "/admin/downloads"]:
        resp = admin_client.get(path)
        assert resp.status_code == 302
        assert "/admin/login" in resp.headers["Location"]

    assert admin_client.get("/admin/api/stats").status_code == 401
    assert admin_client.get("/admin/api/certificates").status_code == 401
    assert admin_client.post("/admin/api/certificates/CT-2027-0001/status", json={"status": "revoked"}).status_code == 401
    assert admin_client.post("/admin/api/participants/CT-2027-0001", json={"participant_name": "X", "participant_email": "x@y.com"}).status_code == 401

    with admin_client.session_transaction() as sess:
        sess["admin_id"] = admin_client.inactive_id
    resp_inactive = admin_client.get("/admin/dashboard")
    assert resp_inactive.status_code == 302
    assert "/admin/login" in resp_inactive.headers["Location"]


def test_authenticated_dashboard_stats_recent_search_and_logout(admin_client):
    with admin_client.session_transaction() as sess:
        sess["admin_id"] = admin_client.admin_id

    # 1. Dashboard Overview only (no full cert/participant management tables)
    resp = admin_client.get("/admin/dashboard")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    assert "CertiTrust" in html
    assert "Admin Dashboard" in html
    assert "Dr. Kavitha R" in html
    for label in [
        "Total Participants",
        "Certificates Generated",
        "Valid Certificates",
        "Revoked Certificates",
        "Pending Certificates",
        "Generate New Certificates",
        "View All Certificates",
        "Manage Participants",
        "Recent Activity",
    ]:
        assert label in html

    assert 'href="/admin/dashboard"' in html
    assert 'href="/admin/generate"' in html
    assert 'href="/admin/certificates"' in html
    assert 'href="/admin/participants"' in html
    assert 'href="/admin/downloads"' in html
    assert "id=\"cert-search-form\"" not in html
    assert "id=\"participant-search-form\"" not in html
    assert "id=\"downloaded-certs-tbody\"" not in html
    assert "password_hash" not in html
    assert "PRIVATE KEY" not in html

    # 2. Separate Manage Certificates page
    certs_page = admin_client.get("/admin/certificates")
    assert certs_page.status_code == 200
    certs_html = certs_page.get_data(as_text=True)
    assert "All Certificates" in certs_html
    assert 'id="cert-search-form"' in certs_html
    assert "/admin/generate/download/CT-2027-0001" in certs_html

    # 3. Separate Manage Participants page + participant update keeps signature valid
    part_page = admin_client.get("/admin/participants")
    assert part_page.status_code == 200
    part_html = part_page.get_data(as_text=True)
    assert "Participant Records" in part_html
    assert 'id="participant-search-form"' in part_html

    upd_part = admin_client.post(
        "/admin/api/participants/CT-2027-0001",
        json={"participant_name": "Aarav S.", "participant_email": "aarav@skct.edu.in", "team_name": "Alpha"},
    )
    assert upd_part.status_code == 200
    assert admin_client.get("/api/verify/CT-2027-0001").get_json()["status"] == "VALID"

    # 4. Separate Generate Certificates page (no dashboard stats)
    gen_page = admin_client.get("/admin/generate")
    assert gen_page.status_code == 200
    assert "Upload Participant List" in gen_page.get_data(as_text=True)
    assert "id=\"stat-total-participants\"" not in gen_page.get_data(as_text=True)

    # Stats & Recent Certificates API
    stats_payload = admin_client.get("/admin/api/stats").get_json()
    stats = stats_payload["stats"]
    assert stats["total_participants"] == 2
    assert stats["certificates_generated"] == 2
    assert stats["valid_certificates"] == 1
    assert stats["revoked_certificates"] == 1
    assert stats["pending_certificates"] == 398

    recent = stats_payload["recent_certificates"]
    assert len(recent) == 2

    # Search by Certificate ID, Participant Name, and Email
    assert len(admin_client.get("/admin/api/certificates?q=CT-2027-0001").get_json()["certificates"]) == 1
    assert len(admin_client.get("/admin/api/certificates?q=Priya").get_json()["certificates"]) == 1
    assert len(admin_client.get("/admin/api/certificates?q=aarav@skct.edu.in").get_json()["certificates"]) == 1
    assert len(admin_client.get("/admin/api/certificates?status=revoked").get_json()["certificates"]) == 1

    # Participant download tracking: initially 0
    assert stats["certificates_downloaded"] == 0
    assert stats_payload["downloaded_certificates"] == []

    # Participant looks up and downloads CT-2027-0001 on the public portal
    lookup = admin_client.post(
        "/api/certificates/lookup",
        json={"participant_name": "Aarav S.", "participant_email": "aarav@skct.edu.in"},
    ).get_json()
    dl = admin_client.get(lookup["certificate"]["download_url"])
    assert dl.status_code == 200

    after_dl = admin_client.get("/admin/api/stats").get_json()
    assert after_dl["stats"]["certificates_downloaded"] == 1
    assert len(after_dl["downloaded_certificates"]) == 1
    assert after_dl["downloaded_certificates"][0]["certificate_id"] == "CT-2027-0001"
    assert after_dl["downloaded_certificates"][0]["download_count"] == 1

    dl_page = admin_client.get("/admin/downloads")
    assert dl_page.status_code == 200
    dl_html = dl_page.get_data(as_text=True)
    assert "Download Records" in dl_html
    assert "Aarav S." in dl_html
    assert "CT-2027-0001" in dl_html

    dl_search = admin_client.get("/admin/api/downloads?q=Aarav").get_json()["downloaded_certificates"]
    assert len(dl_search) == 1
    assert dl_search[0]["download_count"] == 1

    # Revoke CT-2027-0001 and verify stats update
    upd_resp = admin_client.post(
        "/admin/api/certificates/CT-2027-0001/status",
        json={"status": "revoked", "reason": "Test revocation"},
    )
    assert upd_resp.status_code == 200
    updated_stats = admin_client.get("/admin/api/stats").get_json()["stats"]
    assert updated_stats["valid_certificates"] == 0
    assert updated_stats["revoked_certificates"] == 2

    # Logout clears session and redirects to login
    logout_resp = admin_client.post("/admin/logout")
    assert logout_resp.status_code == 302
    assert "/admin/login" in logout_resp.headers["Location"]
    assert admin_client.get("/admin/dashboard").status_code == 302
