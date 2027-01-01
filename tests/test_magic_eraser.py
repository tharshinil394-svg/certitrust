import base64
from io import BytesIO
import re
import numpy as np
from PIL import Image, ImageDraw
from pypdf import PdfReader
import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.db import get_db


@pytest.fixture()
def eraser_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_eraser.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-eraser-secret"

    test_app = create_app(TestConfig)

    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'student_admin', 1)
            """,
            ("student_lead", "lead@certitrust.edu.in", generate_password_hash("StrongPass!1"), "Student Lead"),
        )
        db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("JANUS 2027", "2027-01-15", "JANUS 2027 Organizing Committee"),
        )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        yield client


def _login_and_get_csrf(client) -> str:
    login_html = client.get("/admin/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
    client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": "student_lead", "password": "StrongPass!1"},
    )
    gen_html = client.get("/admin/generate").get_data(as_text=True)
    assert "Magic Eraser" in gen_html
    return re.search(r'window\.CERTITRUST_CSRF_TOKEN\s*=\s*"([^"]+)"', gen_html).group(1)


def test_magic_eraser_erases_only_masked_area_and_preserves_original(eraser_client):
    csrf = _login_and_get_csrf(eraser_client)

    # Build a synthetic template with border, logo block, signature block, and sample name "Rahul Singh"
    w, h = 842, 595
    tpl_img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(tpl_img)
    draw.rectangle([12, 12, w - 12, h - 12], outline=(15, 41, 66), width=8)
    draw.rectangle([40, 40, 140, 110], fill=(37, 99, 235))  # Logo placeholder
    draw.rectangle([60, 480, 220, 530], fill=(15, 41, 66))  # Signature block
    # Sample name "Rahul Singh" painted inside (240, 260, 600, 310)
    draw.rectangle([280, 272, 540, 298], fill=(15, 41, 66))

    tpl_buf = BytesIO()
    tpl_img.save(tpl_buf, format="PNG")
    orig_bytes = tpl_buf.getvalue()

    up = eraser_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(orig_bytes), "sample_cert.png")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201

    # Paint manual brush mask ONLY over the name area (260..560, 260..310)
    mask_img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    m_draw = ImageDraw.Draw(mask_img)
    m_draw.rectangle([260, 260, 560, 310], fill=(239, 68, 68, 160))
    mask_buf = BytesIO()
    mask_img.save(mask_buf, format="PNG")
    mask_data_url = "data:image/png;base64," + base64.b64encode(mask_buf.getvalue()).decode("ascii")

    apply_resp = eraser_client.post(
        "/admin/api/templates/eraser/apply",
        headers={"X-CSRF-Token": csrf},
        json={"mask_data_url": mask_data_url},
    )
    assert apply_resp.status_code == 200
    assert apply_resp.get_json()["is_cleaned"] is True

    # Compare original vs cleaned pixels
    orig_file_resp = eraser_client.get("/admin/api/templates/file?version=original")
    cleaned_file_resp = eraser_client.get("/admin/api/templates/file")
    assert orig_file_resp.data == orig_bytes  # Original untouched

    orig_arr = np.array(Image.open(BytesIO(orig_file_resp.data)).convert("RGB"))
    cleaned_arr = np.array(Image.open(BytesIO(cleaned_file_resp.data)).convert("RGB"))

    # Pixels outside the painted mask (logo, border, signature) are 100% identical
    outside_mask = np.ones((h, w), dtype=bool)
    outside_mask[260:311, 260:561] = False
    assert np.array_equal(orig_arr[outside_mask], cleaned_arr[outside_mask])

    # Pixels inside the painted name area were reconstructed to white background
    assert np.mean(cleaned_arr[272:298, 280:540]) > 245

    # Generate certificate for Arun Kumar using cleaned template
    batch = eraser_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={
            "records": [
                {
                    "participant_name": "Arun Kumar",
                    "participant_email": "arun@janus2027.edu",
                    "certificate_type": "Participation",
                }
            ]
        },
    )
    assert batch.status_code == 201
    cert = batch.get_json()["certificates"][0]
    dl = eraser_client.get(cert["download_url"])
    assert dl.status_code == 200
    pdf_txt = PdfReader(BytesIO(dl.data)).pages[0].extract_text() or ""
    assert "Arun Kumar" in pdf_txt
    assert cert["certificate_id"] in pdf_txt
    assert eraser_client.get(f"/api/verify/{cert['certificate_id']}").get_json()["status"] == "VALID"

    # Restore original template
    rest = eraser_client.post(
        "/admin/api/templates/eraser/restore",
        headers={"X-CSRF-Token": csrf},
    )
    assert rest.status_code == 200
    assert rest.get_json()["is_cleaned"] is False
    assert eraser_client.get("/admin/api/templates/file").data == orig_bytes


def test_certificate_id_label_erase_and_three_participants(eraser_client):
    csrf = _login_and_get_csrf(eraser_client)

    # Create a template with a blue-and-gold Certificate ID label containing old text
    w, h = 842, 595
    tpl_img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(tpl_img)
    # Gold border + dark blue interior label at x=280..562, y=395..430
    draw.rectangle([276, 391, 566, 434], fill=(212, 175, 55))
    draw.rectangle([280, 395, 562, 430], fill=(15, 41, 66))
    # Old Certificate ID text in white inside the blue label (x=315..525, y=405..420)
    draw.rectangle([315, 405, 525, 420], fill=(255, 255, 255))

    tpl_buf = BytesIO()
    tpl_img.save(tpl_buf, format="PNG")
    orig_bytes = tpl_buf.getvalue()

    up = eraser_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(orig_bytes), "cert_with_id_label.png")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201

    # Manually brush ONLY over the old text inside the blue label (leaving gold border & blue edges intact)
    mask_img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(mask_img).rectangle([310, 401, 530, 424], fill=(239, 68, 68, 160))
    mbuf = BytesIO()
    mask_img.save(mbuf, format="PNG")
    mask_url = "data:image/png;base64," + base64.b64encode(mbuf.getvalue()).decode("ascii")

    er = eraser_client.post(
        "/admin/api/templates/eraser/apply",
        headers={"X-CSRF-Token": csrf},
        json={"mask_data_url": mask_url},
    )
    assert er.status_code == 200

    # Verify gold border (pixel 278, 393) and outer blue label are 100% preserved, and inner text is reconstructed to dark blue
    cleaned_arr = np.array(
        Image.open(BytesIO(eraser_client.get("/admin/api/templates/file").data)).convert("RGB")
    )
    assert tuple(cleaned_arr[393, 278]) == (212, 175, 55)
    assert tuple(cleaned_arr[397, 285]) == (15, 41, 66)
    assert np.mean(cleaned_arr[405:420, 315:525, 0]) < 40  # Reconstructed to dark blue, not white

    # Place dynamic Certificate ID centred inside the cleaned blue-and-gold label
    layout_elements = [
        {
            "id": "el_participant_name",
            "type": "participant_name",
            "label": "Participant Name",
            "nx": 0.18,
            "ny": 0.42,
            "nw": 0.64,
            "nh": 0.10,
            "font_family": "Helvetica",
            "font_weight": "bold",
            "font_size": 28,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
        },
        {
            "id": "el_certificate_id",
            "type": "certificate_id",
            "label": "Certificate ID",
            "nx": round(280 / w, 5),
            "ny": round(395 / h, 5),
            "nw": round(282 / w, 5),
            "nh": round(35 / h, 5),
            "font_family": "Courier",
            "font_weight": "bold",
            "font_size": 14,
            "font_color": "#FFFFFF",
            "text_align": "center",
            "auto_shrink": True,
        },
        {
            "id": "el_qr_code",
            "type": "qr_code",
            "label": "QR Code",
            "nx": 0.84,
            "ny": 0.72,
            "nw": 0.12,
            "nh": 0.16,
        },
    ]
    save_resp = eraser_client.post(
        "/admin/api/templates/placement",
        headers={"X-CSRF-Token": csrf},
        json={"elements": layout_elements},
    )
    assert save_resp.status_code == 200

    # Generate PDFs for Arun Kumar, Priya Sharma, and Rahul Singh
    participants = [
        {"participant_name": "Arun Kumar", "participant_email": "arun.id@janus2027.edu", "certificate_type": "Participation"},
        {"participant_name": "Priya Sharma", "participant_email": "priya.id@janus2027.edu", "certificate_type": "Participation"},
        {"participant_name": "Rahul Singh", "participant_email": "rahul.id@janus2027.edu", "certificate_type": "Participation"},
    ]
    batch = eraser_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": participants},
    )
    assert batch.status_code == 201
    certs = batch.get_json()["certificates"]
    assert len(certs) == 3
    assert len({c["certificate_id"] for c in certs}) == 3

    for cert in certs:
        dl = eraser_client.get(cert["download_url"])
        assert dl.status_code == 200
        pdf_txt = PdfReader(BytesIO(dl.data)).pages[0].extract_text() or ""
        assert cert["participant_name"] in pdf_txt
        assert cert["certificate_id"] in pdf_txt
        assert "SKCTH-2027-0001" not in pdf_txt
        assert "SHA-256" not in pdf_txt
        assert "Ed25519" not in pdf_txt
        ver = eraser_client.get(f"/api/verify/{cert['certificate_id']}").get_json()
        assert ver["status"] == "VALID"
        assert ver["certificate"]["participant_name"] == cert["participant_name"]
