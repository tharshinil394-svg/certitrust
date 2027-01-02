from io import BytesIO
import re
import zipfile
import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.db import get_db


@pytest.fixture()
def gen_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_gen.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-gen-secret"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'admin', 1)
            """,
            ("admin1", "admin1@certitrust.edu.in", generate_password_hash("StrongPass!1"), "Dr. Kavitha R"),
        )
        db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("SKCT National Hackathon 2027", "2027-01-15", "SKCT Committee"),
        )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        yield client


def _login_admin(client) -> str:
    login_html = client.get("/admin/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
    client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "admin1", "password": "StrongPass!1"},
    )
    gen_html = client.get("/admin/generate").get_data(as_text=True)
    return re.search(r"window\.CERTITRUST_CSRF_TOKEN\s*=\s*\"([^\"]+)\"", gen_html).group(1)


def test_unauthenticated_generate_blocked(gen_client):
    assert gen_client.get("/admin/generate").status_code == 302
    assert gen_client.get("/admin/generate/sample-template").status_code == 302
    assert gen_client.post("/admin/api/generate/upload").status_code == 401
    assert gen_client.post("/admin/api/generate/batch", json={"records": []}).status_code == 401
    assert gen_client.get("/admin/generate/download-zip").status_code == 302


def test_sample_template_and_upload_validation(gen_client):
    csrf = _login_admin(gen_client)

    # Download sample Excel template
    tpl_resp = gen_client.get("/admin/generate/sample-template")
    assert tpl_resp.status_code == 200
    assert tpl_resp.data[:2] == b"PK"  # .xlsx zip signature

    # Reject unsupported extension
    bad_ext = gen_client.post(
        "/admin/api/generate/upload",
        headers={"X-CSRF-Token": csrf},
        data={"file": (BytesIO(b"hello"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    # Upload CSV with valid + invalid + duplicate rows
    csv_bytes = (
        "Participant Name,Email Address,Certificate Type\n"
        "Aarav Sharma,aarav@college.edu,Participation\n"
        "Diya Menon,diya@college.edu,Winner\n"
        "Duplicate Email,aarav@college.edu,Participation\n"
        ",bad-email,\n"
    ).encode("utf-8")

    up_resp = gen_client.post(
        "/admin/api/generate/upload",
        headers={"X-CSRF-Token": csrf},
        data={"file": (BytesIO(csv_bytes), "participants.csv")},
        content_type="multipart/form-data",
    )
    assert up_resp.status_code == 200
    up_data = up_resp.get_json()
    assert up_data["total_count"] == 4
    assert up_data["valid_count"] == 1
    assert up_data["invalid_count"] == 3


def test_batch_generation_verification_revocation_and_zip(gen_client):
    csrf = _login_admin(gen_client)

    records = [
        {"participant_name": "Aarav Sharma", "participant_email": "aarav@college.edu", "certificate_type": "Participation"},
        {"participant_name": "Diya Menon", "participant_email": "diya@college.edu", "certificate_type": "Winner"},
    ]
    batch_resp = gen_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": records},
    )
    assert batch_resp.status_code == 201
    data = batch_resp.get_json()
    assert data["generated_count"] == 2
    ids = [c["certificate_id"] for c in data["certificates"]]
    assert len(set(ids)) == 2
    assert all(re.match(r"^CTH2027-[A-F0-9]{8}$", cid) for cid in ids)

    # Individual PDF download
    pdf_resp = gen_client.get(data["certificates"][0]["download_url"])
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF-")

    # QR Verification -> VALID
    ver_resp = gen_client.get(f"/api/verify/{ids[0]}").get_json()
    assert ver_resp["status"] == "VALID"

    # ZIP download contains both PDFs
    zip_resp = gen_client.get(f"/admin/generate/download-zip?ids={','.join(ids)}")
    assert zip_resp.status_code == 200
    with zipfile.ZipFile(BytesIO(zip_resp.data), "r") as zf:
        assert sorted(zf.namelist()) == sorted(f"CertiTrust_{cid}.pdf" for cid in ids)

    # Duplicate issuance blocked
    dup_resp = gen_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": [records[0]]},
    )
    assert dup_resp.status_code == 400

    # Revoke and re-verify -> REVOKED
    gen_client.post(
        f"/admin/api/certificates/{ids[0]}/status",
        json={"status": "revoked", "reason": "Audit check"},
    )
    assert gen_client.get(f"/api/verify/{ids[0]}").get_json()["status"] == "REVOKED"


def test_400_participants_end_to_end(gen_client):
    csrf = _login_admin(gen_client)

    lines = ["Participant Name,Email Address,Certificate Type"]
    for i in range(1, 401):
        lines.append(f"Participant {i:03d},participant{i:03d}@hackathon.edu,Participation")
    csv_bytes = "\n".join(lines).encode("utf-8")

    up_resp = gen_client.post(
        "/admin/api/generate/upload",
        headers={"X-CSRF-Token": csrf},
        data={"file": (BytesIO(csv_bytes), "400_participants.csv")},
        content_type="multipart/form-data",
    )
    assert up_resp.status_code == 200
    up_data = up_resp.get_json()
    assert up_data["total_count"] == 400
    assert up_data["valid_count"] == 400
    assert up_data["invalid_count"] == 0

    batch_resp = gen_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": up_data["records"]},
    )
    assert batch_resp.status_code == 201
    batch_data = batch_resp.get_json()
    assert batch_data["generated_count"] == 400

    ids = [c["certificate_id"] for c in batch_data["certificates"]]
    assert len(set(ids)) == 400
    assert all(re.match(r"^CTH2027-[A-F0-9]{8}$", cid) for cid in ids)

    # Verify first and last via public portal verification endpoint
    assert gen_client.get(f"/api/verify/{ids[0]}").get_json()["status"] == "VALID"
    assert gen_client.get(f"/api/verify/{ids[-1]}").get_json()["status"] == "VALID"

    # Dashboard stats reflect all 400 generated and 0 pending
    stats = gen_client.get("/admin/api/stats").get_json()["stats"]
    assert stats["certificates_generated"] == 400
    assert stats["pending_certificates"] == 0

    # ZIP archive contains all 400 PDFs
    zip_resp = gen_client.get("/admin/generate/download-zip")
    assert zip_resp.status_code == 200
    with zipfile.ZipFile(BytesIO(zip_resp.data), "r") as zf:
        assert len(zf.namelist()) == 400


def test_persistent_generation_job_and_retry(gen_client):
    csrf = _login_admin(gen_client)

    records = [
        {"participant_name": "Kiran Rao", "participant_email": "kiran@college.edu", "certificate_type": "Participation"},
        {"participant_name": "Meera Nair", "participant_email": "meera@college.edu", "certificate_type": "Winner"},
        {"participant_name": "Vikram Das", "participant_email": "vikram@college.edu", "certificate_type": "Runner-Up"},
    ]

    create_resp = gen_client.post(
        "/admin/api/generate/jobs",
        headers={"X-CSRF-Token": csrf},
        json={"records": records},
    )
    assert create_resp.status_code == 201
    job_id = create_resp.get_json()["job_id"]

    status_resp = gen_client.get(f"/admin/api/generate/jobs/{job_id}")
    assert status_resp.status_code == 200
    assert status_resp.get_json()["status"] == "running"
    assert status_resp.get_json()["total_count"] == 3

    # Chunk 1: 2 of 3
    p1 = gen_client.post(
        f"/admin/api/generate/jobs/{job_id}/process",
        headers={"X-CSRF-Token": csrf},
        json={"chunk_size": 2},
    )
    assert p1.status_code == 200
    d1 = p1.get_json()
    assert d1["processed_count"] == 2
    assert d1["remaining_count"] == 1
    assert d1["success_count"] == 2
    assert d1["status"] == "running"

    # Chunk 2: remaining 1 of 3
    p2 = gen_client.post(
        f"/admin/api/generate/jobs/{job_id}/process",
        headers={"X-CSRF-Token": csrf},
        json={"chunk_size": 2},
    )
    assert p2.status_code == 200
    d2 = p2.get_json()
    assert d2["processed_count"] == 3
    assert d2["remaining_count"] == 0
    assert d2["success_count"] == 3
    assert d2["progress_percent"] == 100
    assert d2["status"] == "completed"
    assert len(d2["new_certificates"]) == 1

    final_job = gen_client.get(f"/admin/api/generate/jobs/{job_id}").get_json()
    assert len(final_job["certificates"]) == 3

    for cert in final_job["certificates"]:
        assert gen_client.get(f"/api/verify/{cert['certificate_id']}").get_json()["status"] == "VALID"
        assert gen_client.get(cert["download_url"]).data.startswith(b"%PDF-")

    # Retry failed-only records without regenerating successful ones
    with gen_client.app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO generation_jobs (
                job_id, admin_id, total_count, processed_count, success_count, failed_count,
                status, records_json, results_json, errors_json
            )
            VALUES (?, 1, 2, 2, 1, 1, 'completed_with_errors', '[]', '[]', ?)
            """,
            (
                "JOB-RETRYTEST1",
                '[{"participant_name":"Sneha Iyer","participant_email":"sneha@college.edu","certificate_type":"Participation","error":"Simulated failure"}]',
            ),
        )
        db.commit()

    retry_resp = gen_client.post(
        "/admin/api/generate/jobs/JOB-RETRYTEST1/retry",
        headers={"X-CSRF-Token": csrf},
    )
    assert retry_resp.status_code == 201
    retry_data = retry_resp.get_json()
    assert retry_data["total_count"] == 1

    retry_proc = gen_client.post(
        f"/admin/api/generate/jobs/{retry_data['retry_job_id']}/process",
        headers={"X-CSRF-Token": csrf},
        json={"chunk_size": 25},
    )
    assert retry_proc.status_code == 200
    rp = retry_proc.get_json()
    assert rp["success_count"] == 1
    assert rp["status"] == "completed"
    assert rp["new_certificates"][0]["participant_name"] == "Sneha Iyer"
