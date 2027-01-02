import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import struct
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_ed25519_keypair(private_key_path: str, public_key_path: str) -> str:
    """Generate and persist a new Ed25519 keypair and return the public key PEM."""
    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)
    os.makedirs(priv_path.parent, exist_ok=True)
    os.makedirs(pub_path.parent, exist_ok=True)

    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(priv_path, "wb") as f:
        f.write(priv_pem)
    with open(pub_path, "wb") as f:
        f.write(pub_pem)

    return pub_pem.decode("utf-8")


def ensure_keypair(private_key_path: str, public_key_path: str) -> str:
    """Ensure an Ed25519 keypair exists on the server and return its public key PEM."""
    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)

    if priv_path.exists() and pub_path.exists():
        return pub_path.read_text(encoding="utf-8")

    return generate_ed25519_keypair(private_key_path, public_key_path)


def verify_signature_with_pem(
    payload_hash: str, signature_b64: str, public_key_pem: str
) -> bool:
    """Verify an Ed25519 signature against a payload hash using a public key PEM string."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            return False
        signature = base64.b64decode(signature_b64.encode("ascii"))
        public_key.verify(signature, payload_hash.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def generate_totp_secret() -> str:
    """Generate a Base32-encoded TOTP secret for admin MFA."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _totp_at(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper(), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit TOTP code within +/- window 30-second steps."""
    cleaned = (code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6 or not secret_b32:
        return False
    current_step = int(time.time()) // 30
    for offset in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret_b32, current_step + offset), cleaned):
            return True
    return False


def compute_audit_entry_hash(
    prev_hash: str,
    admin_id: int | None,
    action: str,
    target_type: str | None,
    target_id: str | None,
    details: str | None,
    created_at: str,
) -> str:
    """Compute a tamper-evident SHA-256 chain hash for an audit log entry."""
    payload = "|".join(
        [
            prev_hash or "",
            str(admin_id if admin_id is not None else ""),
            action or "",
            target_type or "",
            target_id or "",
            details or "",
            created_at or "",
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _derive_aes_key(secret_key: str) -> bytes:
    return hashlib.sha256(f"certitrust-aead:{secret_key}".encode("utf-8")).digest()


def encrypt_sensitive_data(plaintext: str, secret_key: str) -> str:
    """Encrypt sensitive stored data using AES-256-GCM authenticated encryption."""
    if not plaintext:
        return ""
    key = _derive_aes_key(secret_key)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return "enc:v1:" + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_sensitive_data(stored_value: str, secret_key: str) -> str:
    """Decrypt AES-256-GCM authenticated ciphertext (with legacy plaintext fallback)."""
    if not stored_value:
        return ""
    if not stored_value.startswith("enc:v1:"):
        return stored_value
    raw = base64.b64decode(stored_value[len("enc:v1:") :].encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    key = _derive_aes_key(secret_key)
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


def compute_payload_hash(
    certificate_id: str,
    participant_name: str,
    participant_email: str,
    category: str,
    issue_date: str,
    event_id: int | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest of the certificate payload."""
    payload = {
        "certificate_id": certificate_id.strip(),
        "participant_name": participant_name.strip(),
        "participant_email": participant_email.strip().lower(),
        "category": category.strip(),
        "issue_date": issue_date.strip(),
        "event_id": event_id,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_private_key(private_key_path: str) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from disk once for batch reuse."""
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise ValueError("Loaded private key is not an Ed25519 key.")
    return private_key


def sign_payload_hash_with_key(
    payload_hash: str, private_key: ed25519.Ed25519PrivateKey
) -> str:
    """Sign a SHA-256 payload hash using an already-loaded Ed25519 private key."""
    signature = private_key.sign(payload_hash.encode("utf-8"))
    return base64.b64encode(signature).decode("ascii")


def sign_payload_hash(payload_hash: str, private_key_path: str) -> str:
    """Sign a SHA-256 payload hash using the server-side Ed25519 private key."""
    private_key = load_private_key(private_key_path)
    return sign_payload_hash_with_key(payload_hash, private_key)


def verify_signature(
    payload_hash: str, signature_b64: str, public_key_path: str
) -> bool:
    """Verify an Ed25519 signature against a payload hash using the public key."""
    try:
        with open(public_key_path, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            return False

        signature = base64.b64decode(signature_b64.encode("ascii"))
        public_key.verify(signature, payload_hash.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError, OSError):
        return False
