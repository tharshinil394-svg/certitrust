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


def test_certificate_and_participant_management_crud_and_bulk(admin_client):
    from io import BytesIO
    from pathlib import Path
    import re

    login_html = admin_client.get("/admin/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
    admin_client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "admin1", "password": "StrongPass!1"},
    )
    certs_html = admin_client.get("/admin/certificates").get_data(as_text=True)
    api_csrf = re.search(r'window\.CERTITRUST_CSRF_TOKEN\s*=\s*"([^"]+)"', certs_html).group(1)

    # 1. View certificate details (no private key / signature exposed)
    detail_resp = admin_client.get("/admin/api/certificates/CT-2027-0001")
    assert detail_resp.status_code == 200
    detail = detail_resp.get_json()["certificate"]
    assert detail["participant_name"] == "Aarav Sharma"
    assert "digital_signature" not in detail
    assert "payload_hash" not in detail

    # 2. Edit participant name, email, and certificate type with controlled reissue
    reissue_edit = admin_client.post(
        "/admin/api/participants/CT-2027-0001",
        headers={"X-CSRF-Token": api_csrf},
        json={
            "participant_name": "Aarav Updated",
            "participant_email": "aarav.new@skct.edu.in",
            "certificate_type": "Winner",
            "team_name": "Team Quantum",
            "project_title": "AI Certs",
            "reissue_certificate": True,
        },
    )
    assert reissue_edit.status_code == 200
    re_data = reissue_edit.get_json()
    assert re_data["reissued"] is True
    new_cid = re_data["certificate_id"]
    assert new_cid != "CT-2027-0001"

    # Old certificate is REVOKED, new certificate is VALID and downloadable
    assert admin_client.get("/api/verify/CT-2027-0001").get_json()["status"] == "REVOKED"
    assert admin_client.get(f"/api/verify/{new_cid}").get_json()["status"] == "VALID"
    dl_new = admin_client.get(f"/admin/generate/download/{new_cid}")
    assert dl_new.status_code == 200
    assert dl_new.data.startswith(b"%PDF-")

    # 3. Search & filter by team and category
    team_search = admin_client.get("/admin/api/certificates?q=Team Quantum").get_json()["certificates"]
    assert len(team_search) == 1
    assert team_search[0]["certificate_id"] == new_cid
    cat_search = admin_client.get("/admin/api/certificates?category=Winner").get_json()["certificates"]
    assert len(cat_search) == 1

    # 4. Add a new participant via Manage Participants
    add_resp = admin_client.post(
        "/admin/api/participants",
        headers={"X-CSRF-Token": api_csrf},
        json={
            "participant_name": "Karthik Raj",
            "participant_email": "karthik@skct.edu.in",
            "team_name": "Team Nova",
            "certificate_type": "Participation",
        },
    )
    assert add_resp.status_code == 201
    karthik_cid = add_resp.get_json()["certificate_id"]

    # 5. CSV bulk import preview + bulk update
    csv_data = (
        "Certificate ID,Participant Name,Email Address,Certificate Type,Team\n"
        f"{new_cid},Aarav Bulk,aarav.bulk@skct.edu.in,Winner,Team Quantum\n"
        f"{karthik_cid},Karthik Bulk,karthik.bulk@skct.edu.in,Runner-Up,Team Nova\n"
    ).encode("utf-8")
    prev_resp = admin_client.post(
        "/admin/api/participants/bulk-import-preview",
        headers={"X-CSRF-Token": api_csrf},
        data={"file": (BytesIO(csv_data), "updates.csv")},
        content_type="multipart/form-data",
    )
    assert prev_resp.status_code == 200
    prev_json = prev_resp.get_json()
    assert prev_json["matched_count"] == 2

    bulk_upd = admin_client.post(
        "/admin/api/participants/bulk-update",
        headers={"X-CSRF-Token": api_csrf},
        json={
            "updates": [
                {
                    "certificate_id": u["certificate_id"],
                    "participant_name": u["new_name"],
                    "participant_email": u["new_email"],
                    "certificate_type": u["new_type"],
                    "team_name": u["team_name"],
                }
                for u in prev_json["updates"]
            ],
            "reissue_certificate": False,
        },
    )
    assert bulk_upd.status_code == 200
    assert bulk_upd.get_json()["updated_count"] == 2
    assert admin_client.get(f"/api/verify/{new_cid}").get_json()["status"] == "VALID"
    assert admin_client.get(f"/api/verify/{karthik_cid}").get_json()["status"] == "VALID"

    # 6. Delete one certificate -> PDF removed, audit retained, verification INVALID
    pdf_path = Path(admin_client.app.config["CERTIFICATES_DIR"]) / f"{karthik_cid}.pdf"
    assert pdf_path.exists()
    del_one = admin_client.delete(
        f"/admin/api/certificates/{karthik_cid}",
        headers={"X-CSRF-Token": api_csrf},
        json={"reason": "Test single delete"},
    )
    assert del_one.status_code == 200
    assert not pdf_path.exists()
    assert admin_client.get(f"/api/verify/{karthik_cid}").get_json()["status"] == "INVALID"

    # 7. Bulk delete remaining certificates -> dashboard deleted count reflects all deletions
    bulk_del = admin_client.post(
        "/admin/api/certificates/bulk-delete",
        headers={"X-CSRF-Token": api_csrf},
        json={"certificate_ids": [new_cid, "CT-2027-0001"], "reason": "Test bulk delete"},
    )
    assert bulk_del.status_code == 200
    assert bulk_del.get_json()["deleted_count"] == 2
    assert admin_client.get(f"/api/verify/{new_cid}").get_json()["status"] == "INVALID"

    stats = admin_client.get("/admin/api/stats").get_json()["stats"]
    assert stats["deleted_certificates"] == 3
    assert stats["certificates_generated"] == 1  # Only CT-2027-0002 remains


def test_serial_number_100_participants_and_range_assignment(tmp_path):
    import re

    class SerialConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_serial_100.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-serial-secret"

    test_app = create_app(SerialConfig)
    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'student_admin', 1)
            """,
            ("sadmin", "sadmin@skct.edu.in", generate_password_hash("StrongPass!1"), "Student Admin"),
        )
        db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("JANUS 2027", "2027-01-15", "SKCT Committee"),
        )
        db.commit()

    with test_app.test_client() as client:
        login_html = client.get("/admin/login").get_data(as_text=True)
        csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
        client.post(
            "/admin/login",
            data={"csrf_token": csrf, "identifier": "sadmin", "password": "StrongPass!1"},
        )
        part_html = client.get("/admin/participants").get_data(as_text=True)
        api_csrf = re.search(r'window\.CERTITRUST_CSRF_TOKEN\s*=\s*"([^"]+)"', part_html).group(1)

        # Generate 100 dummy participants via chunked job (serial numbers 1..100)
        records = [
            {
                "participant_name": f"Dummy Participant {i:03d}",
                "participant_email": f"dummy{i:03d}@skct.edu.in",
                "certificate_type": "Participation",
            }
            for i in range(1, 101)
        ]
        job_resp = client.post(
            "/admin/api/generate/jobs",
            headers={"X-CSRF-Token": api_csrf},
            json={"records": records},
        )
        assert job_resp.status_code == 201
        job_id = job_resp.get_json()["job_id"]
        for _ in range(4):
            proc = client.post(
                f"/admin/api/generate/jobs/{job_id}/process",
                headers={"X-CSRF-Token": api_csrf},
                json={"chunk_size": 25},
            )
            assert proc.status_code == 200

        all_certs = client.get("/admin/api/certificates").get_json()["certificates"]
        assert len(all_certs) == 100
        assert [c["serial_number"] for c in all_certs] == list(range(1, 101))

        # Overlap detection warning
        overlap_resp = client.post(
            "/admin/api/participants/range-preview",
            headers={"X-CSRF-Token": api_csrf},
            json={
                "ranges": [
                    {"start_serial": 1, "end_serial": 10, "certificate_type": "Winner"},
                    {"start_serial": 8, "end_serial": 15, "certificate_type": "Runner-up"},
                ]
            },
        )
        assert overlap_resp.status_code == 200
        assert overlap_resp.get_json()["has_overlaps"] is True

        # Non-overlapping multiple ranges for all 100 participants
        ranges = [
            {"start_serial": 1, "end_serial": 10, "certificate_type": "Winner"},
            {"start_serial": 11, "end_serial": 19, "certificate_type": "Runner-up"},
            {"start_serial": 20, "end_serial": 30, "certificate_type": "Participation"},
            {"start_serial": 31, "end_serial": 50, "certificate_type": "Volunteer"},
            {"start_serial": 51, "end_serial": 100, "certificate_type": "Participant"},
        ]
        prev = client.post(
            "/admin/api/participants/range-preview",
            headers={"X-CSRF-Token": api_csrf},
            json={"ranges": ranges},
        )
        assert prev.status_code == 200
        prev_data = prev.get_json()
        assert prev_data["has_overlaps"] is False
        assert prev_data["total_matched"] == 100

        apply_resp = client.post(
            "/admin/api/participants/range-apply",
            headers={"X-CSRF-Token": api_csrf},
            json={"ranges": ranges, "regenerate_pdfs": True, "reissue_certificate": False},
        )
        assert apply_resp.status_code == 200
        assert apply_resp.get_json()["updated_count"] == 100

        # Verify every range assignment
        updated_certs = client.get("/admin/api/certificates").get_json()["certificates"]
        by_sn = {c["serial_number"]: c for c in updated_certs}
        for sn in range(1, 11):
            assert by_sn[sn]["category"] == "Winner"
        for sn in range(11, 20):
            assert by_sn[sn]["category"] == "Runner-up"
        for sn in range(20, 31):
            assert by_sn[sn]["category"] == "Participation"
        for sn in range(31, 51):
            assert by_sn[sn]["category"] == "Volunteer"
        for sn in range(51, 101):
            assert by_sn[sn]["category"] == "Participant"

        # Search by serial number & filter by certificate type
        sn_search = client.get("/admin/api/certificates?q=15").get_json()["certificates"]
        assert any(c["serial_number"] == 15 for c in sn_search)
        winners = client.get("/admin/api/certificates?category=Winner").get_json()["certificates"]
        assert len(winners) == 10

        # Generate PDFs for selected serial range 1..10 without duplicating records
        gen_range = client.post(
            "/admin/api/generate/by-serial",
            headers={"X-CSRF-Token": api_csrf},
            json={"start_serial": 1, "end_serial": 10},
        )
        assert gen_range.status_code == 200
        assert gen_range.get_json()["generated_count"] == 10
        assert len(client.get("/admin/api/certificates").get_json()["certificates"]) == 100

        # Delete serial #5 and verify remaining serial numbers are NOT renumbered
        cid_5 = by_sn[5]["certificate_id"]
        del_5 = client.delete(
            f"/admin/api/certificates/{cid_5}",
            headers={"X-CSRF-Token": api_csrf},
            json={"reason": "Serial stability check"},
        )
        assert del_5.status_code == 200
        remaining = client.get("/admin/api/certificates").get_json()["certificates"]
        remaining_sns = [c["serial_number"] for c in remaining]
        assert 5 not in remaining_sns
        assert 6 in remaining_sns
        assert 100 in remaining_sns
        assert len(remaining) == 99

        # Spot-check verification of updated certificates
        assert client.get(f"/api/verify/{by_sn[1]['certificate_id']}").get_json()["status"] == "VALID"
        assert client.get(f"/api/verify/{by_sn[55]['certificate_id']}").get_json()["status"] == "VALID"
        assert client.get(f"/api/verify/{cid_5}").get_json()["status"] == "INVALID"

        # Individual serials (with duplicate 13 and non-existing 999)
        ind_prev = client.post(
            "/admin/api/participants/range-preview",
            headers={"X-CSRF-Token": api_csrf},
            json={
                "ranges": [
                    {"serial_expression": "6, 13, 15, 13, 999", "certificate_type": "First Prize"}
                ]
            },
        )
        assert ind_prev.status_code == 200
        ind_data = ind_prev.get_json()
        assert ind_data["total_matched"] == 3
        assert 13 in ind_data["duplicate_serials"]
        assert 999 in ind_data["missing_serials"]

        ind_apply = client.post(
            "/admin/api/participants/range-apply",
            headers={"X-CSRF-Token": api_csrf},
            json={
                "ranges": [{"serial_numbers": [6, 13, 15], "certificate_type": "First Prize"}],
                "reissue_certificate": True,
            },
        )
        assert ind_apply.status_code == 200
        assert ind_apply.get_json()["reissued_count"] == 3

        # Old IDs are REVOKED, new IDs for #6, #13, #15 are First Prize and VALID, #7 stays Winner
        assert client.get(f"/api/verify/{by_sn[6]['certificate_id']}").get_json()["status"] == "REVOKED"
        valid_after = client.get("/admin/api/certificates?status=valid").get_json()["certificates"]
        valid_by_sn = {c["serial_number"]: c for c in valid_after}
        assert valid_by_sn[6]["category"] == "First Prize"
        assert valid_by_sn[13]["category"] == "First Prize"
        assert valid_by_sn[15]["category"] == "First Prize"
        assert valid_by_sn[7]["category"] == "Winner"
        assert client.get(f"/api/verify/{valid_by_sn[6]['certificate_id']}").get_json()["status"] == "VALID"

        # Mixed selection (ranges + individual serials) with custom type
        mixed_prev = client.post(
            "/admin/api/participants/range-preview",
            headers={"X-CSRF-Token": api_csrf},
            json={
                "ranges": [
                    {"serial_expression": "1-3, 13, 30-32", "certificate_type": "Special Award"}
                ]
            },
        )
        assert mixed_prev.status_code == 200
        assert mixed_prev.get_json()["total_matched"] == 7

        mixed_apply = client.post(
            "/admin/api/participants/range-apply",
            headers={"X-CSRF-Token": api_csrf},
            json={
                "ranges": [{"serial_expression": "1-3, 13, 30-32", "certificate_type": "Special Award"}],
                "reissue_certificate": True,
            },
        )
        assert mixed_apply.status_code == 200
        assert mixed_apply.get_json()["updated_count"] == 7

        specials = client.get("/admin/api/certificates?status=valid&category=Special Award").get_json()["certificates"]
        assert sorted(c["serial_number"] for c in specials) == [1, 2, 3, 13, 30, 31, 32]

        # Delete by range (20-22) and individual serial numbers (40, 42)
        del_range = client.post(
            "/admin/api/certificates/delete-by-serial",
            headers={"X-CSRF-Token": api_csrf},
            json={"ranges": [{"start_serial": 20, "end_serial": 22}], "reason": "Delete range test"},
        )
        assert del_range.status_code == 200
        assert del_range.get_json()["deleted_serials"] == [20, 21, 22]

        del_ind = client.post(
            "/admin/api/certificates/delete-by-serial",
            headers={"X-CSRF-Token": api_csrf},
            json={"ranges": [{"serial_expression": "40, 42"}], "reason": "Delete individual test"},
        )
        assert del_ind.status_code == 200
        assert del_ind.get_json()["deleted_serials"] == [40, 42]

        # Deleted serials cannot be verified and remaining serials stay unchanged
        for sn in (20, 21, 22, 40, 42):
            assert client.get(f"/api/verify/{by_sn[sn]['certificate_id']}").get_json()["status"] == "INVALID"
        valid_after_del = client.get("/admin/api/certificates?status=valid").get_json()["certificates"]
        remaining_sns_2 = {c["serial_number"] for c in valid_after_del}
        for sn in (20, 21, 22, 40, 42):
            assert sn not in remaining_sns_2
        assert 19 in remaining_sns_2
        assert 23 in remaining_sns_2
        assert 41 in remaining_sns_2
