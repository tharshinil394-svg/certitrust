from io import BytesIO
import os
import qrcode
from qrcode.constants import ERROR_CORRECT_M


def get_qr_matrix(data: str) -> list[list[bool]]:
    """Return a compact 2D boolean matrix for fast vector QR rendering in PDFs."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=1,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.get_matrix()


def generate_qr_buffer(data: str) -> BytesIO:
    """Generate a QR code PNG image in memory for embedding in PDFs or responses."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#0F2942", back_color="#FFFFFF")
    buffer = BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    return buffer


def save_qr_image(data: str, output_path: str) -> str:
    """Save a QR code PNG image to disk and return the output path."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    buffer = generate_qr_buffer(data)
    with open(output_path, "wb") as f:
        f.write(buffer.getvalue())
    return output_path
