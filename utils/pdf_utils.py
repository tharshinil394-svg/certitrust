from io import BytesIO
import json
import os
from PIL import Image
from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas

from utils.qr_utils import get_qr_matrix

NAVY = colors.HexColor("#0F2942")
LIGHT_BLUE = colors.HexColor("#2563EB")
SOFT_BLUE_BG = colors.HexColor("#F0F7FF")
BORDER_GRAY = colors.HexColor("#CBD5E1")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")

FONT_STYLE_MAP = {
    ("Helvetica", "bold"): "Helvetica-Bold",
    ("Helvetica", "normal"): "Helvetica",
    ("Times-Roman", "bold"): "Times-Bold",
    ("Times-Roman", "normal"): "Times-Roman",
    ("Courier", "bold"): "Courier-Bold",
    ("Courier", "normal"): "Courier",
}


def _resolve_font_size(
    text: str,
    rl_font: str,
    configured_size: float,
    box_width: float,
    box_height: float,
    auto_shrink: bool,
) -> float:
    """Return configured font size, or shrink proportionally if auto_shrink is enabled."""
    size = max(8.0, float(configured_size))
    if not auto_shrink:
        return size

    # Fit within box_height (leaving 15% vertical breathing room)
    max_h_size = max(8.0, float(box_height) * 0.82)
    if size > max_h_size:
        size = max_h_size

    text_w = stringWidth(text, rl_font, size)
    avail_w = max(20.0, float(box_width) - 8.0)
    if text_w > avail_w and text_w > 0:
        scaled = size * (avail_w / text_w)
        size = max(10.0, scaled)
    return size


def _draw_vector_qr(
    c: canvas.Canvas, data: str, x: float, y: float, size: float
) -> None:
    """Draw a crisp vector QR code directly on a ReportLab canvas without PNG encode/decode."""
    matrix = get_qr_matrix(data)
    n = len(matrix)
    if n == 0:
        return
    cell = size / n
    c.saveState()
    c.setFillColor(colors.white)
    c.rect(x, y, size, size, fill=1, stroke=0)
    c.setFillColor(NAVY)
    for r_idx, row in enumerate(matrix):
        # ReportLab Y increases upward; row 0 is at the top of the QR code
        ry = y + size - (r_idx + 1) * cell
        c_idx = 0
        while c_idx < n:
            if row[c_idx]:
                run_start = c_idx
                while c_idx < n and row[c_idx]:
                    c_idx += 1
                c.rect(x + run_start * cell, ry, (c_idx - run_start) * cell, cell, fill=1, stroke=0)
            else:
                c_idx += 1
    c.restoreState()


def _sample_box_bg_color(
    tpl: dict,
    box_x: float,
    box_y_top: float,
    box_w: float,
    box_h: float,
    page_w: float,
    page_h: float,
) -> colors.Color:
    """Sample interior background color for a text box from a PNG/JPG template."""
    tpl_path = tpl.get("file_path")
    if tpl_path and tpl.get("file_type", "").lower() in ("png", "jpg") and os.path.exists(tpl_path):
        try:
            with Image.open(tpl_path) as im:
                rgb = im.convert("RGB")
                sample_pts = [
                    (box_x + 8.0, box_y_top + box_h * 0.5),
                    (box_x + box_w - 8.0, box_y_top + box_h * 0.5),
                    (box_x + box_w * 0.5, box_y_top + 6.0),
                ]
                samples = []
                for sx, sy in sample_pts:
                    px_x = min(rgb.width - 1, max(0, int(sx / page_w * rgb.width)))
                    px_y = min(rgb.height - 1, max(0, int(sy / page_h * rgb.height)))
                    samples.append(rgb.getpixel((px_x, px_y)))
                samples.sort(key=lambda c3: sum(c3))
                r, g, b = samples[1]
                return colors.Color(r / 255.0, g / 255.0, b / 255.0)
        except Exception:
            pass
    return colors.white


class PreparedTemplate:
    """Pre-compiled template PDF + pre-sampled box colors for fast bulk generation."""

    def __init__(self, tpl: dict):
        self.tpl = tpl
        self.file_path = tpl["file_path"]
        self.file_type = tpl["file_type"].lower()
        self.page_w = float(tpl["page_width_pt"])
        self.page_h = float(tpl["page_height_pt"])

        # Parse layout elements once
        self.elements = None
        layout_raw = tpl.get("layout_json")
        if layout_raw:
            try:
                parsed = json.loads(layout_raw) if isinstance(layout_raw, str) else layout_raw
                if isinstance(parsed, list) and len(parsed) > 0:
                    self.elements = parsed
            except (ValueError, TypeError):
                self.elements = None

        # Pre-sample background colors once for all covered elements
        self.bg_colors: dict[str, colors.Color] = {}
        if self.elements is not None:
            for el in self.elements:
                el_type = el.get("type")
                if el_type in ("participant_name", "certificate_id"):
                    nx = float(el.get("nx", 0.1))
                    ny = float(el.get("ny", 0.1))
                    nw = max(0.02, float(el.get("nw", 0.2)))
                    nh = max(0.02, float(el.get("nh", 0.08)))
                    self.bg_colors[el.get("id", el_type)] = _sample_box_bg_color(
                        tpl,
                        nx * self.page_w,
                        ny * self.page_h,
                        nw * self.page_w,
                        nh * self.page_h,
                        self.page_w,
                        self.page_h,
                    )
        else:
            self.bg_colors["legacy_name"] = _sample_box_bg_color(
                tpl,
                float(tpl.get("name_x", 170.0)),
                float(tpl.get("name_y", 250.0)),
                max(40.0, float(tpl.get("name_width", 500.0))),
                max(16.0, float(tpl.get("name_height", 56.0))),
                self.page_w,
                self.page_h,
            )

        # Pre-render base template into a 1-page PDF byte buffer once per batch
        if self.file_type == "pdf":
            with open(self.file_path, "rb") as f:
                self.base_pdf_bytes = f.read()
        else:
            buf = BytesIO()
            c = canvas.Canvas(buf, pagesize=(self.page_w, self.page_h))
            c.drawImage(
                ImageReader(self.file_path),
                0,
                0,
                width=self.page_w,
                height=self.page_h,
                preserveAspectRatio=False,
            )
            c.showPage()
            c.save()
            self.base_pdf_bytes = buf.getvalue()


def _draw_element_background(
    c: canvas.Canvas,
    page_h: float,
    box_x: float,
    box_y_top: float,
    box_w: float,
    box_h: float,
    el: dict | None = None,
    fallback_cover_color: colors.Color | None = None,
) -> None:
    """Draw element background using saved custom colour/opacity/radius/padding or default cover."""
    el = el or {}
    bg_mode = str(el.get("bg_mode") or "default").lower()
    box_bottom = page_h - box_y_top - box_h

    if bg_mode == "transparent":
        return

    if bg_mode == "default":
        if fallback_cover_color is not None:
            inset_x = 5.0
            inset_y = 4.0
            c.saveState()
            c.setFillColor(fallback_cover_color)
            c.rect(
                box_x + inset_x,
                box_bottom + inset_y,
                max(1.0, box_w - 2 * inset_x),
                max(1.0, box_h - 2 * inset_y),
                fill=1,
                stroke=0,
            )
            c.restoreState()
        return

    # bg_mode == "custom"
    bg_hex = str(el.get("bg_color") or "").strip()
    if not bg_hex:
        return

    try:
        opacity = min(1.0, max(0.0, float(el.get("bg_opacity", 1.0))))
    except (TypeError, ValueError):
        opacity = 1.0
    if opacity <= 0.0:
        return

    try:
        radius = min(40.0, max(0.0, float(el.get("bg_radius", 0.0))))
    except (TypeError, ValueError):
        radius = 0.0
    try:
        padding = min(30.0, max(0.0, float(el.get("bg_padding", 0.0))))
    except (TypeError, ValueError):
        padding = 0.0

    custom_w = el.get("bg_width")
    custom_h = el.get("bg_height")
    draw_w = float(custom_w) if custom_w not in (None, "", 0, "0") else (box_w + 2.0 * padding)
    draw_h = float(custom_h) if custom_h not in (None, "", 0, "0") else (box_h + 2.0 * padding)
    draw_w = max(2.0, draw_w)
    draw_h = max(2.0, draw_h)

    h_align = str(el.get("bg_h_align") or "center").lower()
    v_align = str(el.get("bg_v_align") or "middle").lower()

    if custom_w not in (None, "", 0, "0"):
        if h_align == "left":
            draw_x = box_x - padding
        elif h_align == "right":
            draw_x = box_x + box_w + padding - draw_w
        else:
            draw_x = box_x + (box_w - draw_w) / 2.0
    else:
        draw_x = box_x - padding

    if custom_h not in (None, "", 0, "0"):
        if v_align == "top":
            draw_y = box_bottom + box_h + padding - draw_h
        elif v_align == "bottom":
            draw_y = box_bottom - padding
        else:
            draw_y = box_bottom + (box_h - draw_h) / 2.0
    else:
        draw_y = box_bottom - padding

    c.saveState()
    try:
        c.setFillColor(colors.HexColor(bg_hex))
    except Exception:
        c.restoreState()
        return
    if hasattr(c, "setFillAlpha"):
        c.setFillAlpha(opacity)
    if radius > 0.0:
        c.roundRect(draw_x, draw_y, draw_w, draw_h, min(radius, draw_w / 2.0, draw_h / 2.0), fill=1, stroke=0)
    else:
        c.rect(draw_x, draw_y, draw_w, draw_h, fill=1, stroke=0)
    c.restoreState()


def _draw_text_element(
    c: canvas.Canvas,
    page_w: float,
    page_h: float,
    text: str,
    box_x: float,
    box_y_top: float,
    box_w: float,
    box_h: float,
    font_family: str,
    font_weight: str,
    configured_size: float,
    font_color: str,
    align: str,
    auto_shrink: bool,
    cover_bg_color: colors.Color | None = None,
    el_config: dict | None = None,
) -> None:
    rl_font = FONT_STYLE_MAP.get(
        (font_family, (font_weight or "normal").lower()),
        "Helvetica-Bold" if (font_weight or "").lower() == "bold" else "Helvetica",
    )
    actual_size = _resolve_font_size(
        text=text,
        rl_font=rl_font,
        configured_size=configured_size,
        box_width=box_w,
        box_height=box_h,
        auto_shrink=auto_shrink,
    )

    box_bottom = page_h - box_y_top - box_h
    v_align = str((el_config or {}).get("bg_v_align") or "middle").lower()
    if v_align == "top":
        baseline_y = box_bottom + box_h - actual_size - 2.0
    elif v_align == "bottom":
        baseline_y = box_bottom + actual_size * 0.25 + 2.0
    else:
        baseline_y = box_bottom + (box_h - actual_size) / 2.0 + actual_size * 0.18

    _draw_element_background(
        c=c,
        page_h=page_h,
        box_x=box_x,
        box_y_top=box_y_top,
        box_w=box_w,
        box_h=box_h,
        el=el_config,
        fallback_cover_color=cover_bg_color,
    )

    try:
        c.setFillColor(colors.HexColor(font_color))
    except Exception:
        c.setFillColor(NAVY)
    c.setFont(rl_font, actual_size)

    if align == "left":
        c.drawString(box_x + 4.0, baseline_y, text)
    elif align == "right":
        c.drawRightString(box_x + box_w - 4.0, baseline_y, text)
    else:
        c.drawCentredString(box_x + box_w / 2.0, baseline_y, text)


def _draw_template_overlay(
    c: canvas.Canvas,
    page_w: float,
    page_h: float,
    cert_data: dict,
    verification_url: str,
    prepared: PreparedTemplate,
    event_name: str = "JANUS 2027",
) -> None:
    """Draw all configured dynamic elements (or legacy name + QR) onto the overlay canvas."""
    elements = prepared.elements

    if elements is not None:
        for el in elements:
            el_type = el.get("type")
            nx = float(el.get("nx", 0.1))
            ny = float(el.get("ny", 0.1))
            nw = max(0.02, float(el.get("nw", 0.2)))
            nh = max(0.02, float(el.get("nh", 0.08)))

            box_x = nx * page_w
            box_y_top = ny * page_h
            box_w = nw * page_w
            box_h = nh * page_h

            if el_type == "qr_code":
                qr_size = min(box_w, box_h)
                qr_x = box_x + (box_w - qr_size) / 2.0
                qr_y = page_h - box_y_top - qr_size - (box_h - qr_size) / 2.0
                _draw_element_background(
                    c=c,
                    page_h=page_h,
                    box_x=box_x,
                    box_y_top=box_y_top,
                    box_w=box_w,
                    box_h=box_h,
                    el=el,
                    fallback_cover_color=None,
                )
                _draw_vector_qr(c, verification_url, qr_x, qr_y, qr_size)
                continue

            if el_type == "participant_name":
                text_val = cert_data["participant_name"]
                bg_col = prepared.bg_colors.get(el.get("id", el_type))
            elif el_type == "certificate_id":
                text_val = cert_data["certificate_id"]
                bg_col = prepared.bg_colors.get(el.get("id", el_type))
            elif el_type == "certificate_type":
                text_val = cert_data.get("category", "Participation")
                bg_col = None
            elif el_type == "issue_date":
                text_val = cert_data.get("issue_date", "")
                bg_col = None
            elif el_type == "custom_text":
                raw_txt = str(el.get("text_template") or "")
                text_val = (
                    raw_txt.replace("{{participant_name}}", cert_data.get("participant_name", ""))
                    .replace("{{certificate_id}}", cert_data.get("certificate_id", ""))
                    .replace("{{issue_date}}", cert_data.get("issue_date", ""))
                    .replace("{{category}}", cert_data.get("category", "Participation"))
                    .replace("{{event_name}}", event_name)
                )
                bg_col = None
            else:
                continue

            if not text_val:
                continue

            _draw_text_element(
                c=c,
                page_w=page_w,
                page_h=page_h,
                text=text_val,
                box_x=box_x,
                box_y_top=box_y_top,
                box_w=box_w,
                box_h=box_h,
                font_family=el.get("font_family", "Helvetica"),
                font_weight=el.get("font_weight", "bold" if el_type == "participant_name" else "normal"),
                configured_size=float(el.get("font_size", 24.0)),
                font_color=el.get("font_color", "#0F2942"),
                align=(el.get("text_align") or "center").lower(),
                auto_shrink=bool(el.get("auto_shrink", el_type == "participant_name")),
                cover_bg_color=bg_col,
                el_config=el,
            )
        return

    # Legacy single-name + bottom-right QR fallback
    tpl = prepared.tpl
    _draw_text_element(
        c=c,
        page_w=page_w,
        page_h=page_h,
        text=cert_data["participant_name"],
        box_x=float(tpl.get("name_x", 170.0)),
        box_y_top=float(tpl.get("name_y", 250.0)),
        box_w=max(40.0, float(tpl.get("name_width", 500.0))),
        box_h=max(16.0, float(tpl.get("name_height", 56.0))),
        font_family=tpl.get("font_family", "Helvetica"),
        font_weight="bold",
        configured_size=float(tpl.get("font_size", 28.0)),
        font_color=tpl.get("font_color") or "#0F2942",
        align=(tpl.get("text_align") or "center").lower(),
        auto_shrink=bool(tpl.get("auto_shrink", True)),
        cover_bg_color=prepared.bg_colors.get("legacy_name"),
    )

    qr_size = min(64.0, page_h * 0.12)
    margin = 18.0
    qr_x = page_w - margin - qr_size
    qr_y = margin + 12.0

    c.setFillColor(colors.white)
    c.setStrokeColor(BORDER_GRAY)
    c.setLineWidth(0.6)
    c.roundRect(qr_x - 4.0, qr_y - 12.0, qr_size + 8.0, qr_size + 16.0, 4, fill=1, stroke=1)
    _draw_vector_qr(c, verification_url, qr_x, qr_y, qr_size)

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 6.8)
    c.drawCentredString(qr_x + qr_size / 2.0, qr_y - 8.5, cert_data["certificate_id"])


def _generate_from_prepared_template(
    cert_data: dict,
    verification_url: str,
    output_path: str,
    prepared: PreparedTemplate,
    event_name: str = "JANUS 2027",
) -> str:
    """Merge a lightweight vector overlay onto the pre-rendered template PDF."""
    overlay_buf = BytesIO()
    oc = canvas.Canvas(overlay_buf, pagesize=(prepared.page_w, prepared.page_h))
    _draw_template_overlay(
        oc,
        prepared.page_w,
        prepared.page_h,
        cert_data,
        verification_url,
        prepared,
        event_name=event_name,
    )
    oc.showPage()
    oc.save()
    overlay_buf.seek(0)

    overlay_reader = PdfReader(overlay_buf)
    writer = PdfWriter(clone_from=BytesIO(prepared.base_pdf_bytes))
    writer.pages[0].merge_page(overlay_reader.pages[0])
    with open(output_path, "wb") as f:
        writer.write(f)
    return output_path


def generate_certificate_pdf(
    cert_data: dict,
    event_name: str,
    verification_url: str,
    output_path: str,
    template_config: dict | None = None,
    prepared_template: PreparedTemplate | None = None,
) -> str:
    """Render a landscape PDF certificate using prepared template, custom template, or built-in design."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    if prepared_template is not None:
        return _generate_from_prepared_template(
            cert_data=cert_data,
            verification_url=verification_url,
            output_path=output_path,
            prepared=prepared_template,
            event_name=event_name,
        )

    if template_config and os.path.exists(template_config.get("file_path", "")):
        prepared = PreparedTemplate(template_config)
        return _generate_from_prepared_template(
            cert_data=cert_data,
            verification_url=verification_url,
            output_path=output_path,
            prepared=prepared,
            event_name=event_name,
        )

    page_w, page_h = landscape(A4)
    c = canvas.Canvas(output_path, pagesize=(page_w, page_h))
    c.setTitle(f"CertiTrust Certificate - {cert_data['certificate_id']}")

    # White background
    c.setFillColor(colors.white)
    c.rect(0, 0, page_w, page_h, fill=1, stroke=0)

    # Outer Navy Frame & Inner Light Blue Accent Frame
    margin = 14 * mm
    c.setStrokeColor(NAVY)
    c.setLineWidth(3)
    c.rect(margin, margin, page_w - 2 * margin, page_h - 2 * margin, fill=0, stroke=1)

    inner_margin = 18 * mm
    c.setStrokeColor(LIGHT_BLUE)
    c.setLineWidth(1)
    c.rect(
        inner_margin,
        inner_margin,
        page_w - 2 * inner_margin,
        page_h - 2 * inner_margin,
        fill=0,
        stroke=1,
    )

    # Top Navy Header Band
    band_h = 24 * mm
    c.setFillColor(NAVY)
    c.rect(
        inner_margin,
        page_h - inner_margin - band_h,
        page_w - 2 * inner_margin,
        band_h,
        fill=1,
        stroke=0,
    )

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 18)
    c.drawString(inner_margin + 24 * mm, page_h - inner_margin - 11 * mm, "CertiTrust")
    c.setFont("Helvetica", 9.5)
    c.setFillColor(colors.HexColor("#BAE6FD"))
    c.drawString(
        inner_margin + 24 * mm,
        page_h - inner_margin - 18 * mm,
        "Your Achievement. Our Digital Trust.",
    )

    # College / Organisation Logo Placeholder (Shield Crest)
    logo_x = inner_margin + 8 * mm
    logo_y = page_h - inner_margin - 19 * mm
    c.setStrokeColor(colors.HexColor("#38BDF8"))
    c.setFillColor(colors.HexColor("#1E3A5F"))
    c.setLineWidth(1.4)
    c.roundRect(logo_x, logo_y, 12 * mm, 13 * mm, 2.5, fill=1, stroke=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 7.5)
    c.drawCentredString(logo_x + 6 * mm, logo_y + 5 * mm, "LOGO")

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 12)
    c.drawRightString(
        page_w - inner_margin - 12 * mm,
        page_h - inner_margin - 11.5 * mm,
        event_name,
    )
    event_date = cert_data.get("event_date") or cert_data.get("issue_date", "")
    c.setFillColor(colors.HexColor("#BAE6FD"))
    c.setFont("Helvetica", 9)
    c.drawRightString(
        page_w - inner_margin - 12 * mm,
        page_h - inner_margin - 18 * mm,
        f"Event Date: {event_date}",
    )

    # Certificate Title
    center_x = page_w / 2.0
    c.setFillColor(LIGHT_BLUE)
    c.setFont("Helvetica-Bold", 11)
    c.drawCentredString(center_x, page_h - 56 * mm, "OFFICIAL DIGITAL CERTIFICATE")

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 28)
    c.drawCentredString(center_x, page_h - 68 * mm, "CERTIFICATE OF PARTICIPATION")

    # Divider line
    c.setStrokeColor(BORDER_GRAY)
    c.setLineWidth(1)
    c.line(center_x - 75 * mm, page_h - 74 * mm, center_x + 75 * mm, page_h - 74 * mm)

    # Recipient Section
    c.setFillColor(TEXT_MUTED)
    c.setFont("Helvetica", 12)
    c.drawCentredString(center_x, page_h - 86 * mm, "This is proudly presented to")

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 26)
    c.drawCentredString(center_x, page_h - 99 * mm, cert_data["participant_name"])

    # Underline under name
    c.setStrokeColor(LIGHT_BLUE)
    c.setLineWidth(1.2)
    c.line(center_x - 65 * mm, page_h - 103 * mm, center_x + 65 * mm, page_h - 103 * mm)

    # Achievement details
    category = cert_data.get("category", "Participation")
    team_name = cert_data.get("team_name")
    project_title = cert_data.get("project_title")

    c.setFillColor(TEXT_DARK)
    c.setFont("Helvetica", 12)
    c.drawCentredString(
        center_x,
        page_h - 115 * mm,
        f"for {category} in {event_name}, demonstrating innovation and technical excellence.",
    )

    detail_y = page_h - 124 * mm
    if team_name or project_title:
        parts = []
        if team_name:
            parts.append(f"Team: {team_name}")
        if project_title:
            parts.append(f"Project: {project_title}")
        c.setFillColor(TEXT_MUTED)
        c.setFont("Helvetica-Oblique", 10.5)
        c.drawCentredString(center_x, detail_y, "  |  ".join(parts))

    # Bottom Metadata & QR Code
    bottom_y = inner_margin + 10 * mm

    # Left: Issue Date & Certificate ID box
    c.setFillColor(SOFT_BLUE_BG)
    c.setStrokeColor(BORDER_GRAY)
    c.setLineWidth(0.8)
    c.roundRect(inner_margin + 10 * mm, bottom_y, 95 * mm, 28 * mm, 4, fill=1, stroke=1)

    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(inner_margin + 14 * mm, bottom_y + 20 * mm, f"Certificate ID: {cert_data['certificate_id']}")
    c.setFillColor(TEXT_MUTED)
    c.setFont("Helvetica", 9)
    c.drawString(inner_margin + 14 * mm, bottom_y + 13 * mm, f"Issue Date: {cert_data['issue_date']}")
    c.drawString(inner_margin + 14 * mm, bottom_y + 6 * mm, f"Certificate Type: {category}")

    # Center: Signature block (Student-managed issuance)
    c.setStrokeColor(NAVY)
    c.setLineWidth(1)
    c.line(center_x - 28 * mm, bottom_y + 14 * mm, center_x + 28 * mm, bottom_y + 14 * mm)
    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 10)
    c.drawCentredString(center_x, bottom_y + 8 * mm, "Student Organizing Team")
    c.setFillColor(TEXT_MUTED)
    c.setFont("Helvetica", 8.5)
    c.drawCentredString(center_x, bottom_y + 3 * mm, f"{event_name} | CertiTrust")

    # Right: QR Code (crisp vector)
    qr_size = 28 * mm
    qr_x = page_w - inner_margin - 10 * mm - qr_size
    _draw_vector_qr(c, verification_url, qr_x, bottom_y + 2 * mm, qr_size)

    c.setFillColor(TEXT_MUTED)
    c.setFont("Helvetica", 7.5)
    c.drawCentredString(qr_x + qr_size / 2.0, bottom_y - 2 * mm, "Scan to Verify")

    c.showPage()
    c.save()
    return output_path
