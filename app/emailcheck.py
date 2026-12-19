"""Kiểm tra và chuẩn hóa địa chỉ email.

Quy tắc:
  1. local-part tối đa 64 ký tự, domain tối đa 255, tổng tối đa 254.
  2. local-part chỉ gồm a-z, 0-9 và . _ - +  (không dấu tiếng Việt).
  3. Dấu chấm không ở đầu, không ở cuối, không đứng liền nhau (..).
  4. Không có khoảng trắng.
  5. Lưu toàn bộ ở dạng chữ thường.
  6. Gmail: dấu chấm trong phần tên không tạo hộp thư khác, nên a.bc@gmail.com == abc@gmail.com.
"""
import re

LOCAL_RE = re.compile(r"^[a-z0-9._+-]+$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}


def canonical(raw):
    """Chuẩn hóa mềm (không báo lỗi): cắt khoảng trắng đầu/cuối, chữ thường, bỏ dấu chấm với Gmail.
    Dùng cho đăng nhập / quên mật khẩu để so khớp với email đã lưu."""
    email = (raw or "").strip().lower()
    local, sep, domain = email.rpartition("@")
    if sep and domain in GMAIL_DOMAINS:
        local = local.replace(".", "")
        return f"{local}@gmail.com"
    return email


def validate_email(raw):
    """Trả về (email_chuẩn_hóa, None) nếu hợp lệ, hoặc (None, thông_báo_lỗi) nếu sai."""
    raw = raw or ""
    if any(ch.isspace() for ch in raw.strip()):
        return None, "Email không được chứa khoảng trắng."
    email = raw.strip().lower()
    if not email.isascii():
        return None, "Email không được chứa dấu tiếng Việt hay ký tự đặc biệt ngoài ASCII."
    if len(email) > 254:
        return None, "Email quá dài (tối đa 254 ký tự)."
    if email.count("@") != 1:
        return None, "Email phải có đúng một ký tự @."
    local, domain = email.split("@")
    if not local or not domain:
        return None, "Email thiếu phần trước hoặc phần sau @."
    if len(local) > 64:
        return None, "Phần trước @ tối đa 64 ký tự."
    if len(domain) > 255:
        return None, "Tên miền tối đa 255 ký tự."
    if not LOCAL_RE.match(local):
        return None, "Phần trước @ chỉ gồm chữ không dấu, số và các ký tự . _ - +"
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None, "Dấu chấm không được ở đầu, ở cuối hoặc đứng liền nhau."
    labels = domain.split(".")
    if len(labels) < 2 or not all(l and len(l) <= 63 and LABEL_RE.match(l) for l in labels):
        return None, "Tên miền không hợp lệ (ví dụ: gmail.com)."
    if not re.match(r"^[a-z]{2,}$", labels[-1]):
        return None, "Đuôi tên miền không hợp lệ."
    email = canonical(email)
    if email.split("@")[0] == "":
        return None, "Email không hợp lệ."
    return email, None