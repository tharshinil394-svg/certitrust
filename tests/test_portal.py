import sqlite3
from pathlib import Path
import base64
import re
import zlib
import pytest

from app import create_app
from config import Config
from database.db import get_db
from utils.crypto_utils import compute_payload_hash, sign_payload_hash


@pytest.fixture()
def client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_certitrust.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-secret-key"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        cur = db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("JANUS 2027", "2027-01-15", "JANUS 2027 Organizing Committee"),
        )
        event_id = cur.lastrowid

        for cert_id, name, email, status, reason in [
            ("CT-2027-0001", "Aarav Sharma", "aarav@skct.edu.in", "valid", None),
            ("CT-2027-0002", "Priya Nair", "priya@skct.edu.in", "revoked", "Audit revocation"),
        ]:
            h = compute_payload_hash(cert_id, name, email, "Participation", "2027-01-16", event_id)
            sig = sign_payload_hash(h, test_app.config["PRIVATE_KEY_PATH"])
            db.execute(
                """
                INSERT INTO certificates (
                    certificate_id, event_id, participant_name, participant_email,
                    category, issue_date, payload_hash, digital_signature, status, revocation_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cert_id, event_id, name, email, "Participation", "2027-01-16", h, sig, status, reason),
            )
        db.commit()

    with test_app.test_client() as c:
        c.app = test_app
        yield c


def test_portal_page_renders_without_admin_controls_or_crypto_details(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "CertiTrust" in html
    assert "JANUS 2027" in html
    assert "Your Achievement, Digitally Verified" in html
    assert "Find My Certificate" in html
    assert "Verify Certificate" in html
    assert "PRIVATE KEY" not in html
    assert "SHA-256" not in html
    assert "Ed25519" not in html
    assert "SKCT National Hackathon 2027" not in html


def test_lookup_validation_and_isolation(client):
    # Invalid input
    resp = client.post("/api/certificates/lookup", json={"participant_name": "A", "participant_email": "bad"})
    assert resp.status_code == 400

    # Wrong email for Aarav
    resp = client.post(
        "/api/certificates/lookup",
        json={"participant_name": "Aarav Sharma", "participant_email": "priya@skct.edu.in"},
    )
    assert resp.status_code == 404

    # Correct match
    resp = client.post(
        "/api/certificates/lookup",
        json={"participant_name": "  aarav sharma ", "participant_email": "AARAV@skct.edu.in"},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["found"] is True
    assert data["certificate"]["certificate_id"] == "CT-2027-0001"
    assert "payload_hash" not in data["certificate"]
    assert "digital_signature" not in data["certificate"]

    # Download blocked without token
    assert client.get("/certificates/download/CT-2027-0001").status_code == 403

    # Download succeeds with issued token and produces valid PDF without crypto text
    dl_resp = client.get(data["certificate"]["download_url"])
    assert dl_resp.status_code == 200
    assert dl_resp.mimetype == "application/pdf"
    assert dl_resp.data.startswith(b"%PDF-")

    # Decompress ReportLab ASCII85 + FlateDecode streams to inspect actual rendered PDF text
    decompressed_parts = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", dl_resp.data, re.DOTALL):
        raw_stream = match.group(1).strip()
        try:
            decompressed_parts.append(zlib.decompress(raw_stream).decode("latin-1", errors="ignore"))
            continue
        except zlib.error:
            pass
        try:
            a85_decoded = base64.a85decode(raw_stream.rstrip(b"~>"), adobe=False)
            decompressed_parts.append(zlib.decompress(a85_decoded).decode("latin-1", errors="ignore"))
        except Exception:
            pass
    pdf_text = "\n".join(decompressed_parts)
    assert "JANUS 2027" in pdf_text
    assert "SHA-256" not in pdf_text
    assert "Ed25519" not in pdf_text
    assert "SKCT National Hackathon 2027" not in pdf_text


def test_verification_valid_revoked_invalid_and_tampered(client):
    # Valid
    r_valid = client.get("/api/verify/CT-2027-0001").get_json()
    assert r_valid["status"] == "VALID"
    assert r_valid["message"] == "Certificate Verified."
    assert "cryptographic_check" not in r_valid

    # Revoked
    r_rev = client.get("/api/verify/CT-2027-0002").get_json()
    assert r_rev["status"] == "REVOKED"
    assert "This certificate has been revoked." in r_rev["message"]
    assert r_rev["certificate"] is None

    # Non-existent
    r_missing = client.get("/api/verify/CT-2027-9999").get_json()
    assert r_missing["status"] == "INVALID"
    assert "Certificate could not be verified." in r_missing["message"]

    # QR route renders portal with initial verification result and no crypto details
    qr_resp = client.get("/verify/CT-2027-0001")
    assert qr_resp.status_code == 200
    qr_html = qr_resp.get_data(as_text=True)
    assert "Certificate Verified." in qr_html
    assert "SHA-256" not in qr_html
    assert "Ed25519" not in qr_html

    # Tamper record in DB -> must fail cryptographic integrity check in backend
    with client.app.app_context():
        db = get_db()
        db.execute("UPDATE certificates SET participant_name = 'Tampered Name' WHERE certificate_id = 'CT-2027-0001'")
        db.commit()

    r_tampered = client.get("/api/verify/CT-2027-0001").get_json()
    assert r_tampered["status"] == "INVALID"
    assert "Certificate could not be verified." in r_tampered["message"]
