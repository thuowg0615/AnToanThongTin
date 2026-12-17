import hashlib
import hmac
import os

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ph = PasswordHasher()
DUMMY_HASH = _ph.hash("dummy-password")  # để thời gian phản hồi không lộ email có tồn tại hay không
TOTP_INTERVAL = 30


# ---- Mật khẩu: argon2id ----
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(pw_hash: str, password: str) -> bool:
    try:
        return _ph.verify(pw_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# ---- Bảo vệ bí mật TOTP: AES-256-GCM ----
def encrypt_secret(key: bytes, plaintext: str) -> str:
    nonce = os.urandom(12)
    return (nonce + AESGCM(key).encrypt(nonce, plaintext.encode(), None)).hex()


def decrypt_secret(key: bytes, token: str) -> str:
    raw = bytes.fromhex(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], None).decode()


# ---- TOTP có chống dùng lại (replay) ----
def verify_totp(secret: str, code: str, last_step: int, now: float):
    """Trả về step hợp lệ (int) hoặc None. Chấp nhận lệch ±1 bước (±30s),
    và từ chối mọi step <= last_step (mã đã dùng)."""
    code = (code or "").strip()
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    current = int(now // TOTP_INTERVAL)
    for step in (current - 1, current, current + 1):
        if step <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


# ---- Mã khôi phục: sinh ngẫu nhiên mạnh nên chỉ cần SHA-256 ----
def hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()
