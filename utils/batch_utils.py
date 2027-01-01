import csv
from io import BytesIO, StringIO
import re
from openpyxl import Workbook, load_workbook

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def build_sample_excel() -> BytesIO:
    """Create a blank .xlsx participant upload template with required column headers."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Participants"
    ws.append(["Participant Name", "Email Address", "Certificate Type"])

    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf


def _normalize_header(h: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (h or "").strip().lower()).strip("_")


def _extract_fields(raw_row: dict) -> tuple[str, str, str]:
    normalized = {_normalize_header(k): (v or "") for k, v in raw_row.items() if k is not None}
    name = str(
        normalized.get("participant_name")
        or normalized.get("full_name")
        or normalized.get("name")
        or ""
    ).strip()
    email = str(
        normalized.get("email_address")
        or normalized.get("registered_email")
        or normalized.get("email")
        or ""
    ).strip()
    cert_type = str(
        normalized.get("certificate_type")
        or normalized.get("category")
        or normalized.get("type")
        or ""
    ).strip()
    return name, email, cert_type


def parse_participant_file(filename: str, content: bytes) -> list[tuple[str, str, str]]:
    """Parse an uploaded .xlsx or .csv file into (name, email, certificate_type) tuples."""
    lower_name = filename.lower()
    rows: list[tuple[str, str, str]] = []

    if lower_name.endswith(".csv"):
        text = content.decode("utf-8-sig")
        reader = csv.DictReader(StringIO(text))
        if not reader.fieldnames:
            raise ValueError("CSV file is empty or missing header row.")
        for raw in reader:
            name, email, cert_type = _extract_fields(raw)
            if name or email or cert_type:
                rows.append((name, email, cert_type))
        return rows

    if lower_name.endswith(".xlsx"):
        wb = load_workbook(BytesIO(content), read_only=True, data_only=True)
        ws = wb.active
        iter_rows = ws.iter_rows(values_only=True)
        try:
            headers = [str(c) if c is not None else "" for c in next(iter_rows)]
        except StopIteration:
            raise ValueError("Excel file is empty.")

        for values in iter_rows:
            raw = {
                headers[i]: (values[i] if i < len(values) else "")
                for i in range(len(headers))
            }
            name, email, cert_type = _extract_fields(raw)
            if name or email or cert_type:
                rows.append((name, email, cert_type))
        wb.close()
        return rows

    raise ValueError("Unsupported file format. Upload a .xlsx or .csv file.")


def validate_participant_rows(
    raw_rows: list[tuple[str, str, str]],
    existing_emails: set[str],
) -> dict:
    """Validate missing fields, email format, and duplicates across the batch and DB."""
    email_counts: dict[str, int] = {}
    name_counts: dict[str, int] = {}

    for name, email, _ in raw_rows:
        e_low = email.strip().lower()
        n_low = name.strip().lower()
        if e_low:
            email_counts[e_low] = email_counts.get(e_low, 0) + 1
        if n_low:
            name_counts[n_low] = name_counts.get(n_low, 0) + 1

    records = []
    valid_count = 0
    invalid_count = 0

    for idx, (name, email, cert_type) in enumerate(raw_rows, start=1):
        errors: list[str] = []
        n_clean = name.strip()
        e_clean = email.strip()
        e_low = e_clean.lower()
        n_low = n_clean.lower()
        c_clean = cert_type.strip()

        if len(n_clean) < 2:
            errors.append("Missing or short participant name")
        if not EMAIL_REGEX.match(e_clean):
            errors.append("Invalid or missing email")
        if not c_clean:
            errors.append("Missing certificate type")
        if e_low and email_counts.get(e_low, 0) > 1:
            errors.append("Duplicate email in file")
        if n_low and name_counts.get(n_low, 0) > 1:
            errors.append("Duplicate participant name in file")
        if e_low and e_low in existing_emails:
            errors.append("Email already issued in database")

        is_valid = len(errors) == 0
        if is_valid:
            valid_count += 1
        else:
            invalid_count += 1

        records.append(
            {
                "row_number": idx,
                "participant_name": n_clean,
                "participant_email": e_clean,
                "certificate_type": c_clean,
                "is_valid": is_valid,
                "errors": errors,
            }
        )

    return {
        "total_count": len(records),
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "records": records,
    }
