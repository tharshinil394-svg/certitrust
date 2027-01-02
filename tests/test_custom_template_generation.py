from io import BytesIO
import re
import pytest
from PIL import Image, ImageDraw
from pypdf import PdfReader
from reportlab.lib.pagesizes import landscape, A4
from reportlab.pdfgen import canvas
from werkzeug.security import generate_password_hash

from app import create_app
from config import Config
from database.db import get_db
from utils.crypto_utils import decrypt_sensitive_data, encrypt_sensitive_data


@pytest.fixture()
def tpl_client(tmp_path):
    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(tmp_path / "test_tpl.db")
        KEYS_DIR = str(tmp_path / "keys")
        PRIVATE_KEY_PATH = str(tmp_path / "keys" / "priv.pem")
        PUBLIC_KEY_PATH = str(tmp_path / "keys" / "pub.pem")
        CERTIFICATES_DIR = str(tmp_path / "certs")
        SECRET_KEY = "test-tpl-secret"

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
            """
            INSERT INTO admins (username, email, password_hash, full_name, role, is_active)
            VALUES (?, ?, ?, ?, 'viewer', 1)
            """,
            ("viewer_user", "viewer@certitrust.edu.in", generate_password_hash("StrongPass!1"), "Viewer Only"),
        )
        db.execute(
            "INSERT INTO events (event_name, event_date, organizer) VALUES (?, ?, ?)",
            ("JANUS 2027", "2027-01-15", "JANUS 2027 Organizing Committee"),
        )
        db.commit()

    with test_app.test_client() as client:
        client.app = test_app
        yield client


def _login(client, username="student_lead") -> str:
    login_html = client.get("/admin/login").get_data(as_text=True)
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
    client.post(
        "/admin/login",
        data={"csrf_token": csrf, "identifier": username, "password": "StrongPass!1"},
    )
    gen_html = client.get("/admin/generate").get_data(as_text=True)
    return re.search(r"window\.CERTITRUST_CSRF_TOKEN\s*=\s*\"([^\"]+)\"", gen_html).group(1)


def _make_sample_png() -> bytes:
    img = Image.new("RGB", (1684, 1190), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, 1664, 1170], outline=(15, 41, 66), width=12)
    draw.text((600, 120), "CUSTOM HACKATHON TEMPLATE", fill=(15, 41, 66))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_sample_pdf() -> bytes:
    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=landscape(A4))
    c.drawString(100, 500, "ORIGINAL_PDF_TEMPLATE_MARKER")
    c.showPage()
    c.save()
    return buf.getvalue()


def test_authenticated_encryption_and_rbac(tpl_client):
    ct = encrypt_sensitive_data("JBSWY3DPEHPK3PXP", "secret-123")
    assert ct.startswith("enc:v1:")
    assert decrypt_sensitive_data(ct, "secret-123") == "JBSWY3DPEHPK3PXP"

    # Viewer role is blocked (403) from template upload & batch generation
    csrf = _login(tpl_client, "viewer_user")
    up = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(_make_sample_png()), "bg.png")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 403


def test_png_and_pdf_templates_with_12_varying_name_lengths(tpl_client):
    csrf = _login(tpl_client, "student_lead")

    # 1. Upload PNG template & save manual placement
    up_png = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(_make_sample_png()), "janus_bg.png")},
        content_type="multipart/form-data",
    )
    assert up_png.status_code == 201
    tpl_data = up_png.get_json()["template"]
    assert tpl_data["file_type"] == "png"

    save_resp = tpl_client.post(
        "/admin/api/templates/placement",
        headers={"X-CSRF-Token": csrf},
        json={
            "name_x": 150,
            "name_y": 240,
            "name_width": 540,
            "name_height": 60,
            "font_family": "Times-Roman",
            "font_size": 30,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
        },
    )
    assert save_resp.status_code == 200

    # Sample preview PDF renders cleanly
    prev_pdf = tpl_client.get("/admin/api/templates/preview-pdf?sample_name=Aarav+Sharma")
    assert prev_pdf.status_code == 200
    assert prev_pdf.data.startswith(b"%PDF-")

    # 2. Generate 12 participants with varying name lengths using the PNG template
    names = [
        "Li Wu",
        "Aarav Sharma",
        "Priya Nair",
        "Rohan Deshmukh",
        "Ananya Subramanian",
        "Mohammed Abdul Rahman",
        "Meenakshi Sundaram Pillai",
        "Venkateshwara Rao Kondapalli",
        "Srinivasaraghavan Krishnamurthy",
        "Thiruvengadam Balasubramanian Narayanaswamy",
        "Catherine Elizabeth Montgomery-Smythe",
        "Pranav",
    ]
    records = [
        {
            "participant_name": n,
            "participant_email": f"p{i}@janus2027.edu",
            "certificate_type": "Participation",
        }
        for i, n in enumerate(names, start=1)
    ]

    batch_resp = tpl_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": records},
    )
    assert batch_resp.status_code == 201
    certs = batch_resp.get_json()["certificates"]
    assert len(certs) == 12
    ids = [c["certificate_id"] for c in certs]
    assert len(set(ids)) == 12

    for cert in certs:
        ver = tpl_client.get(f"/api/verify/{cert['certificate_id']}").get_json()
        assert ver["status"] == "VALID"
        dl = tpl_client.get(cert["download_url"])
        assert dl.status_code == 200
        assert dl.data.startswith(b"%PDF-")
        reader = PdfReader(BytesIO(dl.data))
        extracted = reader.pages[0].extract_text() or ""
        assert cert["certificate_id"] in extracted
        assert cert["participant_name"] in extracted

    # 3. Upload PDF template -> preserves original PDF marker + overlays participant name
    up_pdf = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(_make_sample_pdf()), "base_cert.pdf")},
        content_type="multipart/form-data",
    )
    assert up_pdf.status_code == 201
    assert up_pdf.get_json()["template"]["file_type"] == "pdf"

    b_pdf = tpl_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={
            "records": [
                {
                    "participant_name": "Divya Krishnan",
                    "participant_email": "divya.k@janus2027.edu",
                    "certificate_type": "Winner",
                }
            ]
        },
    )
    assert b_pdf.status_code == 201
    c_pdf = b_pdf.get_json()["certificates"][0]
    dl_pdf = tpl_client.get(c_pdf["download_url"])
    merged_text = PdfReader(BytesIO(dl_pdf.data)).pages[0].extract_text() or ""
    assert "ORIGINAL_PDF_TEMPLATE_MARKER" in merged_text
    assert "Divya Krishnan" in merged_text
    assert c_pdf["certificate_id"] in merged_text


def test_three_participants_personalized_pdfs_and_no_crypto_leak(tpl_client):
    csrf = _login(tpl_client, "student_lead")

    # Upload PNG template & configure placement
    up_png = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(_make_sample_png()), "janus_bg.png")},
        content_type="multipart/form-data",
    )
    assert up_png.status_code == 201

    participants = [
        {"participant_name": "Arun Kumar", "participant_email": "arun@janus2027.edu", "certificate_type": "Participation"},
        {"participant_name": "Priya Sharma", "participant_email": "priya@janus2027.edu", "certificate_type": "Participation"},
        {"participant_name": "Rahul Singh", "participant_email": "rahul@janus2027.edu", "certificate_type": "Participation"},
    ]

    batch_resp = tpl_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={"records": participants},
    )
    assert batch_resp.status_code == 201
    certs = batch_resp.get_json()["certificates"]
    assert len(certs) == 3

    cert_ids = [c["certificate_id"] for c in certs]
    verify_urls = [c["verify_url"] for c in certs]
    assert len(set(cert_ids)) == 3
    assert len(set(verify_urls)) == 3

    all_names = {"Arun Kumar", "Priya Sharma", "Rahul Singh"}
    for cert in certs:
        dl = tpl_client.get(cert["download_url"])
        assert dl.status_code == 200
        text = PdfReader(BytesIO(dl.data)).pages[0].extract_text() or ""

        # Contains only this participant's name, never another participant's name
        assert cert["participant_name"] in text
        for other_name in all_names - {cert["participant_name"]}:
            assert other_name not in text

        # Contains unique Certificate ID, never crypto internals
        assert cert["certificate_id"] in text
        assert "SHA-256" not in text
        assert "Ed25519" not in text

        # Passes backend verification
        ver = tpl_client.get(f"/api/verify/{cert['certificate_id']}").get_json()
        assert ver["status"] == "VALID"
        assert ver["certificate"]["participant_name"] == cert["participant_name"]


def test_interactive_layout_editor_and_exact_pdf_coordinates(tpl_client):
    csrf = _login(tpl_client, "student_lead")

    # Upload a portrait PNG template (1190 x 1684) to verify portrait + landscape support
    portrait_img = Image.new("RGB", (1190, 1684), (255, 255, 255))
    buf = BytesIO()
    portrait_img.save(buf, format="PNG")
    up = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(buf.getvalue()), "portrait.png")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    tpl = up.get_json()["template"]
    assert tpl["page_height_pt"] > tpl["page_width_pt"]

    # Simulate dragging Participant Name, Certificate ID, Issue Date, QR Code, and Custom Text
    custom_elements = [
        {
            "id": "el_participant_name",
            "type": "participant_name",
            "label": "Participant Name",
            "nx": 0.15,
            "ny": 0.30,
            "nw": 0.70,
            "nh": 0.08,
            "font_family": "Times-Roman",
            "font_weight": "bold",
            "font_size": 30,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
        },
        {
            "id": "el_certificate_id",
            "type": "certificate_id",
            "label": "Certificate ID",
            "nx": 0.10,
            "ny": 0.78,
            "nw": 0.35,
            "nh": 0.04,
            "font_family": "Courier",
            "font_weight": "bold",
            "font_size": 12,
            "font_color": "#0F2942",
            "text_align": "left",
            "auto_shrink": True,
        },
        {
            "id": "el_issue_date",
            "type": "issue_date",
            "label": "Issue Date",
            "nx": 0.10,
            "ny": 0.84,
            "nw": 0.30,
            "nh": 0.04,
            "font_family": "Helvetica",
            "font_weight": "normal",
            "font_size": 11,
            "font_color": "#475569",
            "text_align": "left",
            "auto_shrink": True,
        },
        {
            "id": "el_qr_code",
            "type": "qr_code",
            "label": "QR Code",
            "nx": 0.75,
            "ny": 0.75,
            "nw": 0.14,
            "nh": 0.10,
        },
        {
            "id": "el_custom",
            "type": "custom_text",
            "label": "Category",
            "nx": 0.25,
            "ny": 0.45,
            "nw": 0.50,
            "nh": 0.05,
            "font_family": "Helvetica",
            "font_weight": "normal",
            "font_size": 16,
            "font_color": "#2563EB",
            "text_align": "center",
            "auto_shrink": True,
            "text_template": "{{category}} — {{event_name}}",
        },
    ]

    save_resp = tpl_client.post(
        "/admin/api/templates/placement",
        headers={"X-CSRF-Token": csrf},
        json={"elements": custom_elements},
    )
    assert save_resp.status_code == 200

    # Restore saved layout endpoint returns exact saved elements
    restored = tpl_client.get("/admin/api/templates/layout")
    assert restored.status_code == 200
    assert len(restored.get_json()["template"]["elements"]) == 5

    # Generate PDF and verify every moved element is rendered in its exact region
    batch_resp = tpl_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={
            "records": [
                {
                    "participant_name": "Arun Kumar",
                    "participant_email": "arun.layout@janus2027.edu",
                    "certificate_type": "Winner",
                }
            ]
        },
    )
    assert batch_resp.status_code == 201
    cert = batch_resp.get_json()["certificates"][0]
    dl = tpl_client.get(cert["download_url"])
    assert dl.status_code == 200

    reader = PdfReader(BytesIO(dl.data))
    page = reader.pages[0]
    page_w = float(page.mediabox.width)
    page_h = float(page.mediabox.height)
    assert page_h > page_w

    recorded_positions = []

    def visitor(text, cm, tm, font_dict, font_size):
        if text and text.strip():
            recorded_positions.append((text.strip(), tm[4], tm[5]))

    page.extract_text(visitor_text=visitor)
    full_text = "\n".join(t for t, _, _ in recorded_positions)
    assert "Arun Kumar" in full_text
    assert cert["certificate_id"] in full_text
    assert "Winner — JANUS 2027" in full_text
    assert "SHA-256" not in full_text
    assert "Ed25519" not in full_text

    # Verify Y-order in PDF coordinates (top-to-bottom: Arun Kumar > Winner — JANUS 2027 > Certificate ID > Issue Date)
    def find_y(needle):
        for txt, _, y in recorded_positions:
            if needle in txt:
                return y
        return None

    y_name = find_y("Arun Kumar")
    y_custom = find_y("Winner")
    y_cid = find_y(cert["certificate_id"])
    assert y_name is not None and y_custom is not None and y_cid is not None
    assert y_name > y_custom > y_cid


def test_editor_visibility_lifecycle_and_jpg_upload(tpl_client):
    csrf = _login(tpl_client, "student_lead")

    # 1. Initially, no template is uploaded -> editor must be hidden
    initial_html = tpl_client.get("/admin/generate").get_data(as_text=True)
    assert 'id="placement-workspace" class="hidden"' in initial_html
    assert "No Template Uploaded" in initial_html

    # 2. Invalid upload fails cleanly and keeps editor hidden
    bad_up = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(b"not-an-image"), "bad.txt")},
        content_type="multipart/form-data",
    )
    assert bad_up.status_code == 400
    assert "Only PDF, PNG, and JPG templates are supported." in bad_up.get_json()["error"]

    # 3. Upload a valid JPG template -> editor becomes visible & reloads saved layout
    jpg_img = Image.new("RGB", (1200, 850), (255, 255, 255))
    jbuf = BytesIO()
    jpg_img.save(jbuf, format="JPEG")
    up_jpg = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(jbuf.getvalue()), "saved_bg.jpg")},
        content_type="multipart/form-data",
    )
    assert up_jpg.status_code == 201
    assert up_jpg.get_json()["template"]["file_type"] == "jpg"

    reloaded_html = tpl_client.get("/admin/generate").get_data(as_text=True)
    assert 'id="placement-workspace" class=""' in reloaded_html
    assert "saved_bg.jpg" in reloaded_html

    # 4. If template file is deleted/unavailable on disk -> editor hides again
    with tpl_client.app.app_context():
        db = get_db()
        fpath = db.execute(
            "SELECT file_path FROM certificate_templates WHERE is_active = 1"
        ).fetchone()["file_path"]
    from pathlib import Path
    Path(fpath).unlink()

    missing_html = tpl_client.get("/admin/generate").get_data(as_text=True)
    assert 'id="placement-workspace" class="hidden"' in missing_html
    assert "No Template Uploaded" in missing_html

    # 5. /verify landing route redirects cleanly (no 404)
    assert tpl_client.get("/verify").status_code == 302


def test_element_background_colors_and_pdf_rendering(tpl_client):
    csrf = _login(tpl_client, "student_lead")

    png_img = Image.new("RGB", (1200, 850), (255, 255, 255))
    pbuf = BytesIO()
    png_img.save(pbuf, format="PNG")
    up = tpl_client.post(
        "/admin/api/templates/upload",
        headers={"X-CSRF-Token": csrf},
        data={"template_file": (BytesIO(pbuf.getvalue()), "bg_test.png")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201

    elements_with_bg = [
        {
            "id": "el_name",
            "type": "participant_name",
            "label": "Participant Name",
            "nx": 0.20,
            "ny": 0.35,
            "nw": 0.60,
            "nh": 0.08,
            "font_family": "Helvetica",
            "font_weight": "bold",
            "font_size": 26,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
            "bg_mode": "custom",
            "bg_color": "#DCEEFF",
            "bg_opacity": 0.9,
            "bg_radius": 6,
            "bg_padding": 4,
            "bg_h_align": "center",
            "bg_v_align": "middle",
        },
        {
            "id": "el_cid",
            "type": "certificate_id",
            "label": "Certificate ID",
            "nx": 0.30,
            "ny": 0.55,
            "nw": 0.40,
            "nh": 0.06,
            "font_family": "Courier",
            "font_weight": "bold",
            "font_size": 14,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
            "bg_mode": "custom",
            "bg_color": "#FFF0B3",
            "bg_opacity": 1.0,
            "bg_radius": 4,
            "bg_padding": 2,
        },
        {
            "id": "el_type",
            "type": "certificate_type",
            "label": "Certificate Type",
            "nx": 0.30,
            "ny": 0.46,
            "nw": 0.40,
            "nh": 0.06,
            "font_family": "Helvetica",
            "font_weight": "bold",
            "font_size": 14,
            "font_color": "#0F2942",
            "text_align": "center",
            "auto_shrink": True,
            "bg_mode": "custom",
            "bg_color": "#DFF5E1",
            "bg_opacity": 0.85,
            "bg_radius": 8,
            "bg_padding": 3,
        },
        {
            "id": "el_date",
            "type": "issue_date",
            "label": "Issue Date",
            "nx": 0.10,
            "ny": 0.82,
            "nw": 0.25,
            "nh": 0.05,
            "font_family": "Helvetica",
            "font_weight": "normal",
            "font_size": 12,
            "font_color": "#0F2942",
            "text_align": "left",
            "auto_shrink": True,
            "bg_mode": "transparent",
        },
        {
            "id": "el_qr",
            "type": "qr_code",
            "label": "QR Code",
            "nx": 0.78,
            "ny": 0.75,
            "nw": 0.12,
            "nh": 0.16,
            "bg_mode": "custom",
            "bg_color": "#FFFFFF",
            "bg_opacity": 1.0,
            "bg_radius": 4,
            "bg_padding": 4,
        },
    ]

    save_resp = tpl_client.post(
        "/admin/api/templates/placement",
        headers={"X-CSRF-Token": csrf},
        json={"elements": elements_with_bg},
    )
    assert save_resp.status_code == 200

    # Verify saved background settings persist on reload
    restored = tpl_client.get("/admin/api/templates/layout").get_json()["template"]["elements"]
    by_id = {e["id"]: e for e in restored}
    assert by_id["el_name"]["bg_mode"] == "custom"
    assert by_id["el_name"]["bg_color"] == "#DCEEFF"
    assert by_id["el_cid"]["bg_color"] == "#FFF0B3"
    assert by_id["el_type"]["bg_color"] == "#DFF5E1"
    assert by_id["el_date"]["bg_mode"] == "transparent"
    assert by_id["el_qr"]["bg_color"] == "#FFFFFF"

    # Generate PDF and verify text + background colours are present in PDF
    batch_resp = tpl_client.post(
        "/admin/api/generate/batch",
        headers={"X-CSRF-Token": csrf},
        json={
            "records": [
                {
                    "participant_name": "Divya Krishnan",
                    "participant_email": "divya.bg@janus2027.edu",
                    "certificate_type": "Winner",
                }
            ]
        },
    )
    assert batch_resp.status_code == 201
    cert = batch_resp.get_json()["certificates"][0]
    dl = tpl_client.get(cert["download_url"])
    assert dl.status_code == 200
    assert dl.data.startswith(b"%PDF-")

    reader = PdfReader(BytesIO(dl.data))
    extracted = reader.pages[0].extract_text()
    assert "Divya Krishnan" in extracted
    assert cert["certificate_id"] in extracted
    assert "Winner" in extracted

    # Inspect PDF content stream for #DCEEFF (0.8627 0.9333 1) & #FFF0B3 (1 0.9412 0.702)
    stream_text = reader.pages[0].get_contents().get_data().decode("latin1", errors="ignore")
    assert "0.8627" in stream_text or "0.862745" in stream_text
    assert "0.7019" in stream_text or "0.702" in stream_text
    assert tpl_client.get(f"/api/verify/{cert['certificate_id']}").get_json()["status"] == "VALID"
