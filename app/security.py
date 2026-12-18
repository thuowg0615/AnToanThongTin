"""Các hàm mật mã cho MFA (bám Chương 2: AES-GCM, băm mật khẩu, TOTP).

- Mật khẩu: Argon2id (băm một chiều có salt, chậm có chủ đích).
- Bí mật TOTP: phải khôi phục được -> mã hóa AES-256-GCM, nonce ngẫu nhiên 96 bit,
  AAD gắn với user_id để không hoán đổi ciphertext giữa các tài khoản.
- Recovery code: ngẫu nhiên 50 bit, lưu HMAC-SHA256(pepper, code); dùng một lần.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # chấp nhận lệch ±1 bước (±30s) do sai lệch đồng hồ

_ph = PasswordHasher()  # Argon2id

COMMON = {"password", "123456789012", "qwertyuiopas", "administrator", "matkhau12345"}


def validate_password(pw: str, username: str) -> list:
    errs = []
    if len(pw) < 12:
        errs.append("Mật khẩu tối thiểu 12 ký tự.")
    if len(pw) > 128:
        errs.append("Mật khẩu tối đa 128 ký tự.")
    if username and username.lower() in pw.lower():
        errs.append("Mật khẩu không được chứa tên đăng nhập.")
    if pw.lower() in COMMON or len(set(pw)) < 5:
        errs.append("Mật khẩu quá phổ biến/đơn giản.")
    return errs


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored, pw: str) -> bool:
    try:
        return _ph.verify(stored, pw)
    except (VerificationError, InvalidHashError):
        return False


# Băm giả: thời gian phản hồi không lộ tài khoản có tồn tại hay không.
DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def load_key(b64: str) -> bytes:
    key = base64.b64decode(b64)
    if len(key) != 32:
        raise ValueError("Khóa phải là 32 byte (AES-256) mã hóa base64")
    return key


def encrypt_secret(master_key: bytes, user_id: int, secret_b32: str) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(master_key).encrypt(nonce, secret_b32.encode(), f"totp:{user_id}".encode())
    return b"\x01" + nonce + ct  # byte đầu = phiên bản định dạng (hỗ trợ rotation)


def decrypt_secret(master_key: bytes, user_id: int, blob: bytes) -> str:
    if blob[:1] != b"\x01":
        raise ValueError("Định dạng không hỗ trợ")
    nonce, ct = blob[1:13], blob[13:]
    try:
        return AESGCM(master_key).decrypt(nonce, ct, f"totp:{user_id}".encode()).decode()
    except InvalidTag as e:
        raise ValueError("Bí mật TOTP bị hỏng hoặc bị hoán đổi") from e


def new_totp_secret() -> str:
    return pyotp.random_base32(32)  # 160 bit


def provisioning_uri(secret: str, username: str, issuer: str) -> str:
    return pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_STEP).provisioning_uri(
        name=username, issuer_name=issuer)


def current_step(now: float) -> int:
    return int(now // TOTP_STEP)


def verify_totp(secret: str, code: str, now: float, last_used_step):
    """Trả về time-step hợp lệ hoặc None. Chống replay: chỉ nhận step > last_used_step."""
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_STEP)
    base = current_step(now)
    for step in range(base - TOTP_WINDOW, base + TOTP_WINDOW + 1):
        if hmac.compare_digest(totp.at(step * TOTP_STEP), code):
            if last_used_step is not None and step <= last_used_step:
                return None
            return step
    return None


_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def new_recovery_codes(n: int = 10) -> list:
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def normalize_recovery(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (code or "").upper())


def hash_recovery(pepper: bytes, code: str) -> str:
    return hmac.new(pepper, normalize_recovery(code).encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------ mã hóa dữ liệu nghiệp vụ (at rest)
from cryptography.hazmat.primitives import hashes as _hashes  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402


def derive_key(master: bytes, purpose: str) -> bytes:
    """Tách khóa theo mục đích (HKDF-SHA256): lộ khóa 'grades' không làm lộ khóa 'pii'."""
    return HKDF(algorithm=_hashes.SHA256(), length=32, salt=None,
                info=b"portal:" + purpose.encode()).derive(master)


def encrypt_field(key: bytes, aad: str, text: str) -> bytes:
    nonce = os.urandom(12)
    return b"\x02" + nonce + AESGCM(key).encrypt(nonce, text.encode(), aad.encode())


def decrypt_field(key: bytes, aad: str, blob) -> str:
    blob = bytes(blob)
    if blob[:1] != b"\x02":
        raise ValueError("Định dạng không hỗ trợ")
    try:
        return AESGCM(key).decrypt(blob[1:13], blob[13:], aad.encode()).decode()
    except InvalidTag as e:
        raise ValueError("Dữ liệu bị hỏng hoặc bị hoán đổi") from e
