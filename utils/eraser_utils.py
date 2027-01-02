import base64
from io import BytesIO
import os
from PIL import Image


def decode_mask_data_url(mask_data_url: str) -> bytes:
    """Decode a base64 PNG data URL into raw PNG bytes."""
    if not mask_data_url or "," not in mask_data_url:
        raise ValueError("Invalid mask data.")
    _, b64_part = mask_data_url.split(",", 1)
    return base64.b64decode(b64_part)


def apply_magic_eraser(
    source_image_path: str,
    mask_png_bytes: bytes,
    output_path: str,
    inpaint_radius: int = 5,
) -> None:
    """
    Reconstruct background ONLY inside the manually painted mask area.
    All pixels outside the mask are copied bit-for-bit from source_image_path.
    """
    import cv2
    import numpy as np

    if not os.path.exists(source_image_path):
        raise FileNotFoundError("Source template image not found.")

    src_bgr = cv2.imread(source_image_path, cv2.IMREAD_COLOR)
    if src_bgr is None:
        raise ValueError("Unable to read template image for Magic Eraser.")

    h, w = src_bgr.shape[:2]

    mask_img = Image.open(BytesIO(mask_png_bytes)).convert("RGBA")
    mask_resized = mask_img.resize((w, h), Image.Resampling.NEAREST)
    # Use alpha channel (painted strokes have alpha > 0) or luminance if opaque
    alpha = np.array(mask_resized)[:, :, 3]
    if np.max(alpha) == 0:
        gray = np.array(mask_resized.convert("L"))
        binary_mask = np.where(gray > 127, 255, 0).astype(np.uint8)
    else:
        binary_mask = np.where(alpha > 20, 255, 0).astype(np.uint8)

    if np.count_nonzero(binary_mask) == 0:
        raise ValueError("No area selected. Paint over the area you want to erase first.")

    effective_radius = max(inpaint_radius, int(min(w, h) * 0.008))
    inpainted = cv2.inpaint(src_bgr, binary_mask, effective_radius, cv2.INPAINT_TELEA)

    # Strictly preserve every pixel outside the selected mask
    mask_3ch = binary_mask[:, :, None] == 255
    result_bgr = np.where(mask_3ch, inpainted, src_bgr)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    ok = cv2.imwrite(output_path, result_bgr)
    if not ok:
        raise RuntimeError("Failed to write cleaned template image.")
